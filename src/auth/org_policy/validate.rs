use super::*;
use crate::auth::session_policy::Subscription;
use bytebase_cel::{CelType, Env, ext};
use std::collections::HashSet;

pub(super) fn feature(plan: &Subscription, name: &str, tier: &str) -> Result<(), ConnectError> {
    if !plan.feature_enabled(name) {
        return Err(ConnectError::permission_denied(format!(
            "feature {name} is a {tier} feature, please upgrade to access it"
        )));
    }
    Ok(())
}
fn invalid(message: impl std::fmt::Display) -> ConnectError {
    ConnectError::invalid_argument(format!("invalid policy: invalid_argument: {message}"))
}
fn entries(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn string(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}
fn number(value: &Value) -> i64 {
    value.as_i64().unwrap_or_default()
}
fn condition(expression: &str, exemption: bool) -> Result<(), String> {
    if exemption && expression.is_empty() {
        return Ok(());
    }
    if expression.chars().take(1_048_577).count() > 1_048_576 {
        return Err("expression exceeds source code point limit".into());
    }
    let mut env = Env::with_standard_library()
        .with_extension(ext::string_extension())
        .with_variable("resource.classification_level", CelType::Int);
    for name in [
        "instance_id",
        "database_name",
        "schema_name",
        "table_name",
        "column_name",
        "semantic_type",
    ] {
        env = env.with_variable(format!("resource.{name}"), CelType::String);
    }
    env = if exemption {
        env.with_variable("request.time", CelType::Timestamp)
    } else {
        env.with_variable("resource.environment_id", CelType::String)
            .with_variable("resource.project_id", CelType::String)
    };
    let ast = env.compile(expression).map_err(|e| e.to_string())?;
    if ast.result_type() != Some(&CelType::Bool) {
        return Err(format!(
            "expression must evaluate to bool, got {}",
            ast.result_type().unwrap_or(&CelType::Dyn)
        ));
    }
    env.program(&ast).map_err(|e| e.to_string())?;
    Ok(())
}
fn algorithm(a: &Value) -> Result<(), ConnectError> {
    if let Some(full) = a.get("fullMask") {
        if string(&full["substitution"]).len() > 16 {
            return Err(invalid("fullMask.substitution exceeds the 16-byte limit"));
        }
    } else if let Some(range) = a.get("rangeMask") {
        let slices = entries(&range["slices"]);
        if slices.is_empty() {
            return Err(invalid("rangeMask has no slices"));
        }
        for (i, slice) in slices.iter().enumerate() {
            let (start, end) = (number(&slice["start"]), number(&slice["end"]));
            if (start >= 0) == (end >= 0) && start >= end {
                return Err(invalid(format!(
                    "rangeMask slice {} must have start ({start}) less than end ({end})",
                    i + 1
                )));
            }
            if start < 0 && end >= 0 {
                return Err(invalid(format!(
                    "rangeMask slice {} cannot have negative start ({start}) with non-negative end ({end})",
                    i + 1
                )));
            }
        }
    } else if let Some(io) = a.get("innerOuterMask") {
        let (prefix, suffix) = (number(&io["prefixLen"]), number(&io["suffixLen"]));
        let kind = string(&io["type"]);
        if !matches!(kind, "INNER" | "OUTER") {
            return Err(invalid("innerOuterMask.type must be INNER or OUTER"));
        }
        if prefix < 0 || suffix < 0 {
            return Err(invalid(
                "innerOuterMask prefixLen and suffixLen must be non-negative",
            ));
        }
        if kind == "OUTER" && prefix == 0 && suffix == 0 {
            return Err(invalid(
                "outer innerOuterMask requires prefixLen or suffixLen greater than 0",
            ));
        }
        match string(&io["substitution"]).len() {
            0 => return Err(invalid("innerOuterMask.substitution cannot be empty")),
            17.. => {
                return Err(invalid(
                    "innerOuterMask.substitution exceeds the 16-byte limit",
                ));
            }
            _ => {}
        }
    } else if a["md5Mask"].is_null() && a["sha256Mask"].is_null() {
        return Err(invalid("has no algorithm"));
    }
    Ok(())
}

fn masking_rules(payload: &Value, old: &Value) -> Result<(), ConnectError> {
    let mut seen = HashSet::new();
    let previous: std::collections::HashMap<_, _> = entries(&old["rules"])
        .iter()
        .map(|r| (string(&r["id"]), &r["algorithm"]))
        .collect();
    for rule in entries(&payload["rules"]) {
        let id = string(&rule["id"]);
        if id.is_empty() {
            return Err(invalid("masking rule must have ID set"));
        }
        if !seen.insert(id) {
            return Err(invalid(format!("duplicate masking rule id {id:?}")));
        }
        if rule["condition"].is_null() {
            return Err(invalid(format!(
                "masking rule {id:?} must have condition set"
            )));
        }
        condition(string(&rule["condition"]["expression"]), false).map_err(|e| {
            invalid(format!(
                "invalid masking rule expression: invalid_argument: {e}"
            ))
        })?;
        if let Some(alg) = rule.get("algorithm") {
            if !string(&rule["semanticType"]).is_empty() {
                return Err(invalid(format!(
                    "masking rule {id:?} cannot set both semantic_type and algorithm"
                )));
            }
            if previous.get(id).copied() != Some(alg) {
                algorithm(alg)?
            }
        }
    }
    Ok(())
}

pub(super) async fn payload(
    kind: Kind,
    policy: &Value,
    old: &Value,
    plan: &Subscription,
) -> Result<Value, ConnectError> {
    if matches!(kind.store, "MASKING_RULE" | "MASKING_EXEMPTION") {
        let (policy, old, plan) = (policy.clone(), old.clone(), plan.clone());
        return crate::auth::projects::iam::on_cel_stack(move || {
            convert_payload(kind, &policy, &old, &plan)
        })
        .await;
    }
    convert_payload(kind, policy, old, plan)
}

fn convert_payload(
    kind: Kind,
    policy: &Value,
    old: &Value,
    plan: &Subscription,
) -> Result<Value, ConnectError> {
    let Some(mut data) = policy.get(kind.field).cloned() else {
        return match kind.store {
            "TAG" | "ROLLOUT" => Err(ConnectError::internal("internal error")),
            "QUERY_DATA" => Ok(json!({})),
            _ => Err(invalid(format!(
                "unmatched policy type {} and policy <nil>",
                kind.store
            ))),
        };
    };
    match kind.store {
        "REVIEW_RULE" => {
            let mut seen = HashSet::new();
            for rule in entries(&data["rules"]) {
                if rule == "REVIEW_RULE_TYPE_UNSPECIFIED" {
                    return Err(invalid("review rule must be specified"));
                }
                if rule.is_number() {
                    return Err(invalid(format!("unknown review rule {rule}")));
                }
                if !seen.insert(rule) {
                    return Err(invalid(format!(
                        "review rule {} is listed twice",
                        string(rule)
                    )));
                }
            }
        }
        "REVIEW_AI" => {
            let content = string(&data["content"]);
            if content.trim().is_empty() {
                return Err(invalid("AI review policy content must not be blank"));
            }
            if content.len() > 65536 {
                return Err(invalid(format!(
                    "AI review policy content is {} bytes, the limit is 65536",
                    content.len()
                )));
            }
        }
        "QUERY_DATA" => {
            if data["disableExport"] == true {
                return Err(ConnectError::invalid_argument(
                    "disable_export is removed. Export requires the bb.sql.export permission; to require approval for export, assign roles without it.",
                ));
            }
            if data["disableCopyData"] == true {
                feature(plan, "FEATURE_RESTRICT_COPYING_DATA", "ENTERPRISE")?
            }
        }
        "MASKING_RULE" => {
            masking_rules(&data, old)?;
            feature(plan, "FEATURE_DATA_MASKING", "ENTERPRISE")?;
        }
        "MASKING_EXEMPTION" => {
            if let Some(items) = data["exemptions"].as_array_mut() {
                for item in items {
                    condition(string(&item["condition"]["expression"]), true).map_err(|e| {
                        invalid(format!(
                            "invalid masking exemption expression: invalid_argument: {e}"
                        ))
                    })?;
                    if let Some(members) = item["members"].as_array_mut() {
                        for member in members {
                            let name = string(member);
                            if name == "allUsers" {
                                continue;
                            }
                            let Some((prefix, email)) =
                                name.split_once(':').filter(|(_, v)| !v.is_empty())
                            else {
                                return Err(ConnectError::invalid_argument(format!(
                                    "invalid policy: invalid member {name}"
                                )));
                            };
                            let collection = match prefix {
                                "user" => "users",
                                "group" => "groups",
                                "serviceAccount" => "serviceAccounts",
                                "workloadIdentity" => "workloadIdentities",
                                _ => {
                                    return Err(ConnectError::invalid_argument(format!(
                                        "invalid policy: invalid member {name}"
                                    )));
                                }
                            };
                            *member = json!(format!("{collection}/{email}"));
                        }
                    }
                }
            }
            feature(plan, "FEATURE_DATA_MASKING", "ENTERPRISE")?;
        }
        _ => {}
    }
    Ok(data)
}
