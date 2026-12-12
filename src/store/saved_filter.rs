//! Saved query filters use bound values and a fixed set of order columns.
use super::{
    filter::{kind, parse_filter, variable},
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};

pub(crate) fn order(input: &str) -> Result<String, String> {
    let mut keys = vec![];
    let mut seen = std::collections::BTreeSet::new();
    let mut direction = "ASC";
    let input = if input.is_empty() { "title" } else { input };
    for entry in input.split(',') {
        let parts: Vec<_> = entry.split_whitespace().collect();
        if parts.is_empty() || parts.len() > 2 {
            return Err(format!("invalid order_by entry {:?}", entry.trim()));
        }
        let column = match parts[0] {
            "title" => "q.name",
            "update_time" => "q.updated_at",
            "create_time" => "q.created_at",
            k => return Err(format!("unsupported order field {k:?}")),
        };
        if !seen.insert(column) {
            return Err(format!("duplicate order field {:?}", parts[0]));
        }
        direction = match parts.get(1).copied().unwrap_or("asc") {
            "asc" => "ASC",
            "desc" => "DESC",
            d => return Err(format!("invalid order direction {d:?}, expect asc or desc")),
        };
        keys.push(format!("{column} {direction}"));
    }
    keys.push(format!("q.resource_id {direction}"));
    Ok(keys.join(", "))
}

pub(crate) fn predicate(input: &str, args: &mut Parameters) -> Result<String, String> {
    if input.is_empty() {
        return Ok("TRUE".into());
    }
    parse_filter(input, |node| sql(node, args, 0))
}
fn sql(expr: &Expr, args: &mut Parameters, depth: usize) -> Result<String, String> {
    if depth > 256 {
        return Err("invalid filter expression".into());
    }
    match expr {
        Expr::Binary { op, left, right } => match op {
            Op::Or | Op::And => {
                let a = sql(&left.node, args, depth + 1)?;
                let b = sql(&right.node, args, depth + 1)?;
                let join = if *op == Op::Or { "OR" } else { "AND" };
                Ok(format!("({a} {join} {b})"))
            }
            Op::Eq | Op::Ne => {
                let (key, value) = if let Some(k) = variable(&left.node) {
                    (k, &right.node)
                } else {
                    (variable(&right.node).unwrap_or_default(), &left.node)
                };
                if key != "creator" {
                    return Err(format!("unsupported variable {key:?}"));
                }
                let Expr::String(name) = value else {
                    let diagnostic = match value {
                        Expr::Bool(b) => format!("%!q(bool={b})"),
                        Expr::Float(n) => format!("%!q(float64={n})"),
                        Expr::Int(i) => format!(
                            "{:?}",
                            u32::try_from(*i)
                                .ok()
                                .and_then(char::from_u32)
                                .unwrap_or(char::REPLACEMENT_CHARACTER)
                        ),
                        _ => format!("%!q({})", kind(value)),
                    };
                    return Err(format!("invalid creator value {diagnostic}"));
                };
                let email = name.strip_prefix("users/").unwrap_or(name);
                if email.is_empty() {
                    return Err("invalid empty creator identifier".into());
                }
                args.push(Box::new(email.to_owned()));
                let cmp = if *op == Op::Eq { "=" } else { "!=" };
                Ok(format!("q.creator {cmp} ${}", args.len()))
            }
            _ => {
                let function = match op {
                    Op::In => "@in",
                    Op::Lt => "_<_",
                    Op::Le => "_<=_",
                    Op::Gt => "_>_",
                    Op::Ge => "_>=_",
                    Op::Add => "_+_",
                    Op::Sub => "_-_",
                    Op::Mul => "_*_",
                    Op::Div => "_/_",
                    Op::Mod => "_%_",
                    _ => unreachable!(),
                };
                Err(format!("unexpected function {function}"))
            }
        },
        Expr::Call { expr, .. } => match &expr.node {
            Expr::Member { field, .. } => Err(format!("unexpected function {field}")),
            _ => Err("invalid filter expression".into()),
        },
        Expr::Ident(_) => Err("unexpected expr kind 3".into()),
        Expr::List(_) => Err("unexpected expr kind 4".into()),
        _ => Err("unexpected expr kind 5".into()),
    }
}
