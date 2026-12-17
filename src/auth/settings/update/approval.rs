use super::{bad, render};
use crate::auth::wire::bytebase::v1::{Setting, UpdateSettingRequest};
use bytebase_cel::{CelType, Env, ext};
use connectrpc::ConnectError;
use serde_json::{Value, json};

// cel-go reports the root identifier when resolution of a qualified
// variable fails. Include its line and caret in the Connect diagnostic.
fn undeclared(expr: &str, message: &str) -> Option<String> {
    let (_, reference) = message.split_once("undeclared reference to '")?;
    let name = reference.split_once('\'')?.0;
    let root = name.split('.').next()?;
    let start = expr.find(root)?;
    let line = expr[..start].bytes().filter(|b| *b == b'\n').count() + 1;
    let text = expr.lines().nth(line - 1)?;
    let column = expr[..start].rsplit('\n').next()?.chars().count();
    Some(format!(
        "ERROR: <input>:{line}:{}: undeclared reference to '{root}' (in container '')\n | {text}\n | {}^",
        column + 1,
        ".".repeat(column)
    ))
}

pub(in crate::auth) fn environment(fallback: bool) -> Env {
    let mut env =
        Env::with_standard_library().with_variable("resource.project_id", CelType::String);
    if !fallback {
        env = env
            .with_extension(ext::string_extension())
            .with_variable("issue.labels", CelType::list(CelType::String));
        for name in [
            "resource.environment_id",
            "resource.instance_id",
            "resource.db_engine",
            "resource.database_name",
            "resource.schema_name",
            "resource.table_name",
            "statement.sql_type",
            "statement.text",
            "request.role",
            "risk.level",
        ] {
            env = env.with_variable(name, CelType::String);
        }
        for name in [
            "statement.affected_rows",
            "statement.table_rows",
            "request.expiration_days",
        ] {
            env = env.with_variable(name, CelType::Int);
        }
        for name in ["request.unmask", "request.data_export"] {
            env = env.with_variable(name, CelType::Bool);
        }
    }
    env
}

fn condition(expr: &str, source: &str) -> Result<(), ConnectError> {
    if expr.is_empty() || expr == "true" {
        return Ok(());
    }
    let fallback = source == "SOURCE_UNSPECIFIED";
    let env = environment(fallback);
    let prefix = if fallback {
        "fallback rules can only use resource.project_id in conditions"
    } else {
        "invalid approval rule condition"
    };
    if expr.chars().take(1_048_577).count() > 1_048_576 {
        return Err(bad(format!(
            "{prefix}: expression exceeds source code point limit"
        )));
    }
    let checked = env.compile(expr).map_err(|error| {
        let message = error.to_string();
        let diagnostic = undeclared(expr, &message).unwrap_or(message);
        bad(format!("{prefix}: {diagnostic}"))
    })?;
    if !fallback
        && source != "CHANGE_DATABASE"
        && checked.type_info().is_some_and(|info| {
            info.reference_map
                .values()
                .any(|r| r.name == "issue.labels")
        })
    {
        return Err(bad(
            "issue.labels is only supported for database change approval rules",
        ));
    }
    Ok(())
}

fn template(t: &Value) -> Result<(), ConnectError> {
    if t.is_null() {
        return Err(bad(
            "invalid approval template: <nil>, err: approval template cannot be nil",
        ));
    }
    let mut fields = Vec::new();
    let roles = t["flow"]["roles"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if !t["flow"].is_null() {
        let parts = roles
            .iter()
            .map(|v| format!("roles:{v}"))
            .collect::<Vec<_>>();
        fields.push(format!("flow:{{{}}}", parts.join(" ")));
    }
    for key in ["title", "description"] {
        if super::configured(t, key) {
            fields.push(format!("{key}:{}", t[key]));
        }
    }
    let error = |detail: &str| {
        bad(format!(
            "invalid approval template: {}, err: {detail}",
            fields.join(" ")
        ))
    };
    if t["flow"].is_null() {
        return Err(error("approval template flow cannot be nil"));
    }
    if let Some(n) = roles
        .iter()
        .position(|v| v.as_str().unwrap_or_default().trim().is_empty())
    {
        return Err(error(&format!(
            "approval template role at position {} cannot be empty",
            n + 1
        )));
    }
    Ok(())
}

pub(super) fn prepare(
    req: &UpdateSettingRequest,
    enabled: bool,
) -> Result<(Setting, String), ConnectError> {
    if !enabled {
        return Err(ConnectError::permission_denied(
            "feature FEATURE_APPROVAL_WORKFLOW is a ENTERPRISE feature, please upgrade to access it",
        ));
    }
    let value = json!(req.setting.value);
    let data = value
        .get("workspaceApproval")
        .cloned()
        .unwrap_or_else(|| json!({}));
    for rule in data["rules"].as_array().into_iter().flatten() {
        if rule["source"] == 3 {
            return Err(bad("EXPORT_DATA approval source is removed from the API"));
        }
        condition(
            rule["condition"]["expression"].as_str().unwrap_or_default(),
            rule["source"].as_str().unwrap_or("SOURCE_UNSPECIFIED"),
        )?;
        template(&rule["template"])?;
    }
    let raw = data.to_string();
    let response = if req.validate_only {
        req.setting
            .as_option()
            .ok_or_else(|| bad("setting is required"))?
            .clone()
    } else {
        render("WORKSPACE_APPROVAL", &raw)?
    };
    Ok((response, raw))
}
