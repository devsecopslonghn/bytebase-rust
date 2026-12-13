use super::{
    filter::{contains_pattern, kind, parse_filter},
    metadata_json,
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};

const RELEASE: &str = "EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec WHERE NULLIF(spec->'changeDatabaseConfig'->>'release','') IS NOT NULL)";
const TASKS:&str="SELECT CASE WHEN (t.payload->>'skipped')::boolean THEN 'SKIPPED'
 WHEN latest.status IS NULL THEN 'NOT_STARTED' WHEN latest.status='AVAILABLE' THEN 'PENDING' ELSE latest.status END AS status
 FROM task t LEFT JOIN LATERAL(SELECT status FROM task_run WHERE project=t.project AND task_id=t.id ORDER BY id DESC LIMIT 1) latest ON true
 WHERE t.project=pl.project AND t.plan_id=pl.id";

pub(crate) fn predicate(input: &str, args: &mut Parameters) -> Result<String, String> {
    if input.is_empty() {
        return Ok("TRUE".into());
    }
    parse_filter(input, |e| visit(e, args, 0))
}

fn literal(v: &Expr) -> Result<&str, String> {
    if let Expr::String(s) = v {
        Ok(s)
    } else {
        Err(format!(
            "expect string, got {}, hint: filter literals should be string",
            kind(v)
        ))
    }
}

fn bind(args: &mut Parameters, value: &str) -> String {
    args.push(Box::new(value.to_owned()));
    format!("${}", args.len())
}

fn visit(e: &Expr, args: &mut Parameters, depth: u32) -> Result<String, String> {
    if depth > 128 {
        return Err("filter too complex".into());
    }
    if let Expr::Call { expr, args: params } = e
        && let Expr::Member { expr, field, .. } = &expr.node
        && field == "contains"
        && let Expr::Ident(key) = &expr.node
    {
        let [v] = params.as_slice() else {
            return Err(format!("invalid args for {key:?}"));
        };
        let value = literal(&v.node)?;
        if key != "title" {
            return Err(format!(
                r#"only "title" supports "contains" operator, but found {key:?}"#
            ));
        }
        return Ok(format!(
            "LOWER(pl.name) LIKE {}",
            bind(args, &contains_pattern(value))
        ));
    }
    let Expr::Binary { op, left, right } = e else {
        return Err("unexpected expr kind 5".into());
    };
    if *op == Op::And {
        return Ok(format!(
            "({} AND {})",
            visit(&left.node, args, depth + 1)?,
            visit(&right.node, args, depth + 1)?
        ));
    }
    if *op == Op::Or {
        return Err("unsupported function _||_".into());
    }
    let (key, v) = match (&left.node, &right.node) {
        (Expr::Ident(k), v) | (v, Expr::Ident(k)) => (k.as_str(), v),
        _ => return Err("expected a filter variable".into()),
    };
    match op {
        Op::In => {
            if key != "task_status" {
                return Err(format!(
                    r#""in" is only supported for "task_status", but found {key:?}"#
                ));
            }
            let Expr::List(items) = v else {
                return Err("invalid list value for filter task_status".into());
            };
            if items.is_empty() {
                return Err("empty list value for filter task_status".into());
            }
            let mut statuses = Vec::new();
            for item in items {
                let Expr::String(status) = &item.expr.node else {
                    return Err("task_status value must be a string".into());
                };
                if !matches!(
                    status.as_str(),
                    "NOT_STARTED"
                        | "PENDING"
                        | "RUNNING"
                        | "DONE"
                        | "FAILED"
                        | "CANCELED"
                        | "SKIPPED"
                ) {
                    return Err(format!("invalid task_status value: {status}"));
                }
                statuses.push(status.clone());
            }
            args.push(Box::new(statuses));
            Ok(format!(
                "EXISTS (SELECT 1 FROM ({TASKS}) t WHERE t.status=ANY(${}))",
                args.len()
            ))
        }
        Op::Le | Op::Ge => {
            let s = literal(v)?;
            if key != "create_time" {
                return Err(r#"">=" and "<=" are only supported for "create_time""#.into());
            }
            metadata_json::decode(
                "google.protobuf.Timestamp",
                &serde_json::json!(s).to_string(),
            )
            .map_err(|e| format!("failed to parse time {s}, error: {e}"))?;
            Ok(format!(
                "pl.created_at {} {}::text::timestamptz",
                if *op == Op::Le { "<=" } else { ">=" },
                bind(args, s)
            ))
        }
        Op::Eq => equal(key, v, args),
        other => Err(format!(
            "unsupported function {}",
            match other {
                Op::Ne => "_!=_",
                Op::Lt => "_<_",
                Op::Gt => "_>_",
                _ => "unknown",
            }
        )),
    }
}

fn equal(key: &str, v: &Expr, args: &mut Parameters) -> Result<String, String> {
    match key {
        "creator" => {
            let s = literal(v)?;
            let email = s.strip_prefix("users/").unwrap_or(s);
            if email.is_empty() {
                return Err("invalid empty creator identifier".into());
            }
            Ok(format!("pl.creator={}", bind(args, email)))
        }
        "title" => Ok(format!("pl.name={}", bind(args, literal(v)?))),
        "has_rollout" => match v {
            Expr::Bool(true) => Ok("pl.config->>'hasRollout'='true'".into()),
            Expr::Bool(false) => Ok("COALESCE(pl.config->>'hasRollout','false')='false'".into()),
            _ => Err(r#""has_rollout" should be bool"#.into()),
        },
        "has_release" => match v {
            Expr::Bool(true) => Ok(RELEASE.into()),
            Expr::Bool(false) => Ok(format!("NOT {RELEASE}")),
            _ => Err(r#""has_release" should be bool"#.into()),
        },
        "release" => {
            let Expr::String(s) = v else {
                return Err("release value must be a string".into());
            };
            let parts = s.split('/').collect::<Vec<_>>();
            if parts.len() != 4 {
                return Err(format!("invalid release {s:?}: invalid request {s:?}"));
            }
            for (i, prefix) in [(0, "projects"), (2, "releases")] {
                if parts[i] != prefix || parts[i + 1].is_empty() {
                    return Err(format!(
                        "invalid release {s:?}: invalid prefix \"{prefix}/\" in request {s:?}"
                    ));
                }
            }
            Ok(format!(
                "EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec WHERE spec->'changeDatabaseConfig'->>'release'={})",
                bind(args, s)
            ))
        }
        "spec_type" => {
            let Expr::String(s) = v else {
                return Err("spec_type value must be a string".into());
            };
            let field = match s.as_str() {
                "create_database_config" => "createDatabaseConfig",
                "change_database_config" => "changeDatabaseConfig",
                _ => {
                    return Err(format!(
                        "invalid spec_type value: {s}, must be one of: create_database_config, change_database_config"
                    ));
                }
            };
            Ok(format!(
                "EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec WHERE spec->>'{field}' IS NOT NULL)"
            ))
        }
        "state" => {
            let Expr::String(s) = v else {
                return Err(format!("state value must be string, got {}", kind(v)));
            };
            match s.as_str() {
                "STATE_UNSPECIFIED" | "ACTIVE" | "STATE_ACTIVE" => Ok("NOT pl.deleted".into()),
                "DELETED" | "STATE_DELETED" => Ok("pl.deleted".into()),
                _ => Err(format!("invalid state filter {s:?}")),
            }
        }
        _ => Err(format!("unsupported variable {key:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_and_creator_are_bound_after_paging_parameters() {
        let mut args: Parameters = vec![Box::new(1_i32), Box::new(0_i32)];
        let clause = predicate(
            r#"title.contains("Test_%") && creator == "users/a@example.com""#,
            &mut args,
        )
        .unwrap();
        assert_eq!(clause, "(LOWER(pl.name) LIKE $3 AND pl.creator=$4)");
        assert_eq!(args.len(), 4);
    }
}
