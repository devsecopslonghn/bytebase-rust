//! Saved query filters use bound values and a fixed set of order columns.
use super::{
    filter::{contains_pattern, kind, parse_filter, variable},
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
    parse_filter(input, |node| sql(node, args, &mut Mode::List, 0))
}
fn sql(
    expr: &Expr,
    args: &mut Parameters,
    mode: &mut Mode,
    depth: usize,
) -> Result<String, String> {
    if depth > 256 {
        return Err("invalid filter expression".into());
    }
    match expr {
        Expr::Binary { op, left, right } => match op {
            Op::Or | Op::And => {
                let a = sql(&left.node, args, mode, depth + 1)?;
                let b = sql(&right.node, args, mode, depth + 1)?;
                let join = if *op == Op::Or { "OR" } else { "AND" };
                Ok(format!("({a} {join} {b})"))
            }
            Op::Eq | Op::Ne => {
                let (key, value) = if let Some(k) = variable(&left.node) {
                    (k, &right.node)
                } else {
                    (variable(&right.node).unwrap_or_default(), &left.node)
                };
                if let Mode::Search { creators, .. } = mode {
                    return search_value(&key, value, *op, args, creators);
                }
                if key != "creator" {
                    return Err(format!("unsupported variable {key:?}"));
                }
                let Expr::String(name) = value else {
                    let diagnostic = quoted(value);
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
            Op::In if matches!(mode, Mode::Search { .. }) => {
                let key = variable(&left.node).unwrap_or_default();
                let Expr::List(items) = &right.node else {
                    return Err(format!("invalid {key} value {}", quoted(&right.node)));
                };
                if items.is_empty() {
                    return Err(format!("empty {key} filter"));
                }
                if key != "name" {
                    return Err(r#"only "name" supports "in" filter"#.into());
                }
                let ids = items
                    .iter()
                    .map(|v| saved_id(&v.expr.node))
                    .collect::<Result<Vec<_>, _>>()?;
                args.push(Box::new(ids));
                Ok(format!("q.resource_id=ANY(${}::text[])", args.len()))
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
        Expr::Call { expr, args: params } => match &expr.node {
            Expr::Member { expr, field, .. }
                if field == "contains" && matches!(mode, Mode::Search { .. }) =>
            {
                let Expr::Ident(key) = &expr.node else {
                    return Err("invalid args for \"contains\"".into());
                };
                let [param] = params.as_slice() else {
                    return Err(format!("invalid args for {key:?}"));
                };
                let Expr::String(text) = &param.node else {
                    return Err(format!(
                        "expect string, got {}, hint: filter literals should be string",
                        kind(&param.node)
                    ));
                };
                if text.is_empty() {
                    return Err(format!("empty value for {key:?}"));
                }
                if key != "title" || !matches!(mode, Mode::Search { titles: true, .. }) {
                    return Err(format!("unsupport variable {key:?}"));
                }
                args.push(Box::new(contains_pattern(text)));
                Ok(format!("LOWER(q.name) LIKE ${}", args.len()))
            }

            Expr::Member { field, .. } => Err(format!("unexpected function {field}")),
            _ => Err("invalid filter expression".into()),
        },
        Expr::Ident(_) => Err("unexpected expr kind 3".into()),
        Expr::List(_) => Err("unexpected expr kind 4".into()),
        _ => Err("unexpected expr kind 5".into()),
    }
}

fn quoted(value: &Expr) -> String {
    match value {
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
    }
}
enum Mode<'a> {
    List,
    Search {
        titles: bool,
        creators: &'a mut Vec<String>,
    },
}

pub(crate) fn folder(s: &str) -> Result<&str, String> {
    let path = s.trim_matches('/');
    if path.contains("//") {
        return Err(format!("invalid folder {s:?}: empty path segment"));
    }
    Ok(path)
}

pub(crate) fn search(
    input: &str,
    args: &mut Parameters,
    titles: bool,
) -> Result<(String, Vec<String>), String> {
    let mut creators = vec![];
    let filter = if input.is_empty() {
        "TRUE".into()
    } else {
        parse_filter(input, |expr| {
            sql(
                expr,
                args,
                &mut Mode::Search {
                    titles,
                    creators: &mut creators,
                },
                0,
            )
        })?
    };
    Ok((filter, creators))
}

fn saved_id(value: &Expr) -> Result<String, String> {
    let Expr::String(name) = value else {
        return Err(format!("invalid name value {}", quoted(value)));
    };
    let pieces: Vec<_> = name.split('/').collect();
    match pieces.as_slice() {
        ["projects", p, "savedQueries", id] if !p.is_empty() && !id.is_empty() => Ok((*id).into()),
        _ => Err(format!("invalid saved query name {name:?}")),
    }
}

pub(crate) const GRANTED: &str = "EXISTS (SELECT 1 FROM unnest($5::text[]) AS m(member)
 WHERE q.bindings @> jsonb_build_array(jsonb_build_object('members',jsonb_build_array(m.member))))";

fn search_value(
    key: &str,
    value: &Expr,
    op: Op,
    args: &mut Parameters,
    creators: &mut Vec<String>,
) -> Result<String, String> {
    if op == Op::Ne && key != "creator" {
        return Err(r#"only "creator" support "!=" operator"#.into());
    }
    let raw = || match value {
        Expr::String(s) => s.clone(),
        Expr::Int(i) => i.to_string(),
        Expr::Bool(b) => b.to_string(),
        _ => kind(value).into(),
    };
    match key {
        "name" => {
            args.push(Box::new(saved_id(value)?));
            Ok(format!("q.resource_id=${}", args.len()))
        }
        "creator" => {
            let Expr::String(name) = value else {
                return Err(format!("invalid creator value {}, expect a string", raw()));
            };
            let email = name.strip_prefix("users/").unwrap_or(name);
            if email.is_empty() {
                return Err("invalid empty creator identifier".into());
            }
            creators.push(email.into());
            args.push(Box::new(email.to_owned()));
            let cmp = if op == Op::Eq { "=" } else { "!=" };
            Ok(format!("q.creator {cmp} ${}", args.len()))
        }
        "starred" | "shared" => {
            let Expr::Bool(enabled) = value else {
                return Err(format!(
                    "invalid {key} value {}, expect true or false",
                    raw()
                ));
            };
            let predicate = if key == "starred" {
                "EXISTS (SELECT 1 FROM saved_query_star WHERE saved_query=q.resource_id AND principal=$2)".into()
            } else {
                format!("(q.creator<>$2 AND {GRANTED})")
            };
            Ok(if *enabled {
                predicate
            } else {
                format!("NOT ({predicate})")
            })
        }
        "folder" => {
            let Expr::String(name) = value else {
                return Err(format!("invalid folder value {}", quoted(value)));
            };
            args.push(Box::new(folder(name)?.to_owned()));
            Ok(format!("q.folder=${}", args.len()))
        }
        _ => Err(format!("unsupport variable {key:?}")),
    }
}
