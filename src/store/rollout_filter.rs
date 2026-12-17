use super::{
    filter::{kind, parse_filter},
    metadata_json,
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};

// Filtering considers all attempts. The returned timestamp uses only each
// task's latest attempt and the plan update timestamp.
const LAST_RUN:&str="COALESCE((SELECT MAX(r.updated_at) FROM task t JOIN task_run r
 ON r.project=t.project AND r.task_id=t.id WHERE t.project=pl.project AND t.plan_id=pl.id),pl.created_at)";

pub(crate) fn predicate(input: &str, args: &mut Parameters) -> Result<String, String> {
    if input.is_empty() {
        return Ok("TRUE".into());
    }
    parse_filter(input, |e| visit(e, args, 0))
}

fn visit(e: &Expr, args: &mut Parameters, depth: usize) -> Result<String, String> {
    if depth > 128 {
        return Err("filter too complex".into());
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
    if !matches!(op, Op::In | Op::Ge | Op::Le) {
        let name = match op {
            Op::Eq => "_==_",
            Op::Ne => "_!=_",
            Op::Or => "_||_",
            Op::Gt => "_>_",
            Op::Lt => "_<_",
            _ => "unknown",
        };
        return Err(format!("unexpected function {name}"));
    }
    let (key, value) = match (&left.node, &right.node) {
        (Expr::Ident(k), v) | (v, Expr::Ident(k)) => (k.as_str(), v),
        _ => return Err("expected a filter variable".into()),
    };
    if *op == Op::In {
        if key != "task_type" {
            return Err(format!("unsupported variable {key:?}"));
        }
        let Expr::List(list) = value else {
            if let Expr::String(v) = value {
                return Err(format!("invalid list value {v:?} for task_type"));
            }
            return Err("invalid list value for task_type".into());
        };
        if list.is_empty() {
            return Err("empty list value for filter task_type".into());
        }
        let mut names = Vec::new();
        for entry in list {
            let Expr::String(name) = &entry.expr.node else {
                return Err("task_type value must be a string".into());
            };
            names.push(match name.as_str() {
                "DATABASE_CREATE" | "DATABASE_MIGRATE" => name.clone(),
                "TYPE_UNSPECIFIED" | "GENERAL" => "TASK_TYPE_UNSPECIFIED".into(),
                _ => return Err(format!("invalid task_type value: {name}")),
            });
        }
        args.push(Box::new(names));
        return Ok(format!(
            "EXISTS (SELECT 1 FROM task t WHERE t.project=pl.project AND t.plan_id=pl.id AND t.type=ANY(${}))",
            args.len()
        ));
    }
    let Expr::String(v) = value else {
        return Err(format!(
            "expect string, got {}, hint: filter literals should be string",
            kind(value)
        ));
    };
    if key != "update_time" {
        return Err(r#"">=" and "<=" are only supported for "update_time""#.into());
    }
    metadata_json::decode(
        "google.protobuf.Timestamp",
        &serde_json::json!(v).to_string(),
    )
    .map_err(|e| format!("failed to parse time {v}, error: {e}"))?;
    args.push(Box::new(v.clone()));
    let compare = if *op == Op::Ge { ">=" } else { "<=" };
    Ok(format!(
        "{LAST_RUN} {compare} ${}::text::timestamptz",
        args.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn type_and_time_are_bound_in_request_order() {
        let mut args = Parameters::new();
        let sql=predicate(r#"task_type in ["DATABASE_CREATE","GENERAL"] && update_time >= "2025-01-01T00:00:00Z""#,&mut args).unwrap();
        assert!(sql.contains("ANY($1)") && sql.contains(">= $2::text::timestamptz"));
        assert_eq!(args.len(), 2);
    }
}
