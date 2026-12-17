use super::filter::parse_filter;
use bytebase_cel::{BinaryOp as Op, Expr};

// None selects top-level comments. Some([]) selects no replies.
pub(crate) fn roots(input: &str, project: &str, issue: i64) -> Result<Option<Vec<String>>, String> {
    if input.is_empty() {
        return Ok(None);
    }
    parse_filter(input, |expr| {
        let Expr::Binary { op, left, right } = expr else {
            return Err("expected a root comparison".into());
        };
        if !matches!(&left.node,Expr::Ident(k) if k=="root") {
            return Err(
                "expected root == null, root == a comment name, or root in a list of comment names"
                    .into(),
            );
        }
        let values = match (op, &right.node) {
            (Op::Eq, Expr::Null) => return Ok(None),
            (Op::Eq, v) => vec![v],
            (Op::In, Expr::List(items)) => items.iter().map(|item| &item.expr.node).collect(),
            (Op::In, _) => return Err("root in requires a list of comment names".into()),
            _ => return Err("unsupported root filter operator".into()),
        };
        let mut ids = Vec::new();
        for value in values {
            let name = match value {
                Expr::String(s) => s,
                Expr::Null
                | Expr::Int(_)
                | Expr::UInt(_)
                | Expr::Bool(_)
                | Expr::Float(_)
                | Expr::Bytes(_) => return Err("root must be a string comment name".into()),
                _ => return Err("root must be a literal comment name".into()),
            };
            let parts: Vec<_> = name.split('/').collect();
            if let ["projects", p, "issues", i, "issueComments", id] = parts.as_slice()
                && *p == project
                && i.parse::<i64>() == Ok(issue)
                && !id.is_empty()
            {
                ids.push((*id).to_owned());
            } else {
                return Err(format!(
                    "root {name:?} must name a comment in the parent issue"
                ));
            }
        }
        Ok(Some(ids))
    })
}

#[cfg(test)]
mod tests {
    use super::roots;

    #[test]
    fn top_level_and_no_replies_are_distinct() {
        for f in ["", "root == null"] {
            assert_eq!(roots(f, "alpha", 1).unwrap(), None);
        }
        assert_eq!(roots("root in []", "alpha", 1).unwrap(), Some(vec![]));
    }

    #[test]
    fn reject_entire_filter_if_any_root_is_outside_parent() {
        let f = r#"root in ["projects/alpha/issues/1/issueComments/a","projects/alpha/issues/2/issueComments/b"]"#;
        assert!(roots(f, "alpha", 1).is_err());
        assert!(roots(f, "beta", 1).is_err());
    }
}
