use super::{
    filter::{contains_pattern, kind, parse_filter, variable},
    metadata_json,
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};
use std::sync::LazyLock;

pub(crate) fn order(input: &str) -> Result<String, String> {
    static KEY: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?-u)(\w+)\s*(asc|desc)?").unwrap());
    let mut keys = vec![];
    for m in KEY.captures_iter(input) {
        let column = match &m[1] {
            "creator" => "creator",
            "expire_time" => "expire_time",
            "create_time" => "created_at",
            k => return Err(format!("invalid order key {k:?}")),
        };
        let dir = if m.get(2).is_some_and(|s| s.as_str() == "desc") {
            "DESC"
        } else {
            "ASC"
        };
        keys.push(format!("{column} {dir}"));
    }
    if keys.is_empty() {
        keys.push("created_at DESC".into())
    }
    keys.push("id DESC".into());
    Ok(keys.join(", "))
}

const CANCELED: &str = "EXISTS(SELECT 1 FROM issue i WHERE i.project=g.project AND i.id=(g.payload->>'issueId')::bigint AND i.status='CANCELED')";
const REJECTED: &str =
    "EXISTS(SELECT 1 FROM issue i,jsonb_array_elements(i.payload->'approval'->'approvers') a
    WHERE i.project=g.project AND i.id=(g.payload->>'issueId')::bigint
    AND (i.payload->'approval'->>'approvalFindingDone')::boolean
    AND i.payload->'approval'->'approvalTemplate' IS NOT NULL AND a->>'status'='REJECTED')";
fn status(value: &Expr) -> Result<String, String> {
    let Expr::String(s) = value else {
        return Err("status value must be a string".into());
    };
    Ok(match s.as_str() {
        "ACTIVE" => "(status='ACTIVE' AND expire_time>now())".into(),
        "EXPIRED" => "(status='ACTIVE' AND expire_time<=now())".into(),
        "REVOKED" => "status='REVOKED'".into(),
        "PENDING" => format!("(status='PENDING' AND NOT {CANCELED} AND NOT {REJECTED})"),
        "CANCELED" => format!("(status='PENDING' AND {CANCELED} AND NOT {REJECTED})"),
        "REJECTED" => format!("(status='PENDING' AND {REJECTED})"),
        _ => return Err(format!("unsupported status {s:?}")),
    })
}
fn bind(args: &mut Parameters, value: &str) -> String {
    args.push(Box::new(value.to_owned()));
    format!("${}", args.len())
}
fn equal(key: &str, val: &Expr, args: &mut Parameters) -> Result<String, String> {
    if key == "status" {
        return status(val);
    }
    if matches!(key, "export" | "unmask") {
        let Expr::Bool(b) = val else {
            return Err(format!("{key} value must be a boolean"));
        };
        return Ok(format!(
            "COALESCE((payload->>'{key}')::boolean,false) = {b}"
        ));
    }
    if key == "query_hash"
        && !matches!(val,Expr::String(s) if s.len()==64&&s.bytes().all(|c|c.is_ascii_hexdigit()&&!c.is_ascii_uppercase()))
    {
        return Err("query_hash must be a lowercase hexadecimal SHA-256 digest".into());
    }
    let Expr::String(s) = val else {
        return Err(format!("{key} value must be a string"));
    };
    Ok(match key {
        "creator" => format!(
            "creator={}",
            bind(
                args,
                s.strip_prefix("users/").ok_or_else(|| format!(
                    "creator must have format \"users/{{email}}\", got {s:?}"
                ))?
            )
        ),
        "schema" | "container" => format!("COALESCE(payload->>'{key}','')={}", bind(args, s)),
        "query_hash" => format!("payload->>'queryHash'={}", bind(args, s)),
        "query" => format!(
            r"btrim(payload->>'query',E' \t\n\r\x0b\f')={}",
            bind(
                args,
                s.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c'])
            )
        ),
        "target" => format!(
            "payload->'targets' @> jsonb_build_array(to_jsonb({}::text))",
            bind(args, s)
        ),
        "name" | "issue" => {
            let (field, label) = if key == "name" {
                ("accessGrants", "access grant")
            } else {
                ("issues", "issue")
            };
            let parts = s.split('/').collect::<Vec<_>>();
            let ["projects", _, resource, id] = parts.as_slice() else {
                return Err(format!("invalid {label} name {s:?}: invalid request {s:?}"));
            };
            if *resource != field {
                return Err(format!("invalid {label} name {s:?}: invalid request {s:?}"));
            }
            if key == "name" {
                format!("id={}", bind(args, id))
            } else {
                let n = id
                    .parse::<i64>()
                    .map_err(|_| format!("invalid issue name {s:?}: invalid issue ID {id:?}"))?;
                args.push(Box::new(n));
                format!("(payload->>'issueId')::bigint=${}", args.len())
            }
        }
        _ => return Err(format!("unsupported variable {key:?}")),
    })
}

pub(crate) fn predicate(input: &str, args: &mut Parameters) -> Result<String, String> {
    if input.is_empty() {
        return Ok("TRUE".into());
    }
    parse_filter(input, |expr| sql(expr, args, 0))
}
fn sql(expr: &Expr, args: &mut Parameters, depth: usize) -> Result<String, String> {
    if depth > 256 {
        return Err("invalid filter expression".into());
    }
    if let Expr::Call { expr, args: params } = expr
        && let Expr::Member { expr, field, .. } = &expr.node
    {
        if field != "contains" {
            return Err(format!("unsupported function {field}"));
        }
        let Expr::Ident(key) = &expr.node else {
            return Err("contains target must be an identifier".into());
        };
        if key != "query" {
            return Err(format!("contains is not supported on field {key:?}"));
        }
        let [param] = params.as_slice() else {
            return Err("contains requires a single string literal argument".into());
        };
        let Expr::String(s) = &param.node else {
            return Err("contains argument must be a string".into());
        };
        let pattern = contains_pattern(&s.split_whitespace().collect::<Vec<_>>().join(" "));
        return Ok(format!(
            r"regexp_replace(payload->>'query','\s+',' ','g') ILIKE {} ESCAPE '\'",
            bind(args, &pattern)
        ));
    }
    let Expr::Binary { op, left, right } = expr else {
        return Err(if matches!(expr, Expr::Ident(_)) {
            "unexpected expr kind 3"
        } else {
            "unexpected expr kind 5"
        }
        .into());
    };
    if matches!(op, Op::And | Op::Or) {
        let a = sql(&left.node, args, depth + 1)?;
        let b = sql(&right.node, args, depth + 1)?;
        let join = if *op == Op::And { "AND" } else { "OR" };
        return Ok(format!("({a} {join} {b})"));
    }
    let (key, val) = if let Some(key) = variable(&left.node) {
        (key, &right.node)
    } else {
        (variable(&right.node).unwrap_or_default(), &left.node)
    };
    match op {
        Op::Eq => equal(&key, val, args),
        Op::In => {
            if key != "status" {
                return Err(format!("unsupported variable {key:?} for \"in\" operator"));
            }
            let Expr::List(items) = val else {
                return Err(format!("invalid list value {val:?} for status"));
            };
            if items.is_empty() {
                return Err("empty list value for filter status".into());
            }
            let conditions = items
                .iter()
                .map(|s| status(&s.expr.node))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!("({})", conditions.join(" OR ")))
        }
        Op::Lt | Op::Le | Op::Ge | Op::Gt => {
            let Expr::String(s) = val else {
                return Err(format!(
                    "expect string, got {}, hint: filter literals should be string",
                    kind(val)
                ));
            };
            let col = match key.as_str() {
                "create_time" => "created_at",
                "expire_time" => "expire_time",
                _ => {
                    return Err(format!(
                        "unsupported variable {key:?} for comparison operator"
                    ));
                }
            };
            metadata_json::decode(
                "google.protobuf.Timestamp",
                &serde_json::json!(s).to_string(),
            )
            .map_err(|e| format!("failed to parse time {s}, error: {e}"))?;
            let cmp = match op {
                Op::Ge => ">=",
                Op::Le => "<=",
                Op::Gt => ">",
                _ => "<",
            };
            Ok(format!("{col} {cmp} {}::text::timestamptz", bind(args, s)))
        }
        _ => Err(format!(
            "unsupported function {}",
            match op {
                Op::Ne => "_!=_",
                Op::Add => "_+_",
                Op::Sub => "_-_",
                Op::Mul => "_*_",
                Op::Div => "_/_",
                Op::Mod => "_%_",
                _ => unreachable!(),
            }
        )),
    }
}
