//! Bound predicates for the two distinct QueryHistory list contracts.
use super::{
    filter::{contains_pattern, kind, parse_filter, variable},
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};

#[derive(Default)]
pub(crate) struct HistoryFilter {
    pub args: Parameters,
    pub predicate: String,
}

fn literal(value: &Expr) -> Result<&str, String> {
    if let Expr::String(text) = value {
        Ok(text)
    } else {
        Err(format!(
            "expect string, got {}, hint: filter literals should be string",
            kind(value)
        ))
    }
}
fn segment<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    name.strip_prefix(prefix)
        .filter(|v| !v.is_empty() && !v.contains('/'))
}
impl HistoryFilter {
    pub fn parse(input: &str, list: bool) -> Result<Self, String> {
        let mut result = Self::default();
        result.predicate = if input.is_empty() {
            "TRUE".into()
        } else {
            parse_filter(input, |node| result.sql(node, list, 0))?
        };
        Ok(result)
    }
    pub fn bind<T: tokio_postgres::types::ToSql + Send + Sync + 'static>(
        &mut self,
        v: T,
    ) -> String {
        self.args.push(Box::new(v));
        format!("${}", self.args.len())
    }
    fn equal(&mut self, key: &str, value: &Expr, list: bool) -> Result<String, String> {
        if list && key != "creator" {
            return Err(format!(
                "unsupport variable {key:?}, only \"creator\" is supported"
            ));
        }
        let text = literal(value)?;
        let (column, v) = match key {
            "creator" if list => (
                "creator",
                segment(text, "users/").ok_or_else(|| {
                    format!("invalid creator filter {text:?}, expect users/{{email}}")
                })?,
            ),
            "project" => (
                "project",
                segment(text, "projects/")
                    .ok_or_else(|| format!("invalid project filter {text:?}"))?,
            ),
            "instance" => {
                let parts = text.split('/').collect::<Vec<_>>();
                let valid = match parts.as_slice() {
                    ["instances", id] => !id.is_empty(),
                    ["projects", p, "instances", id] => !p.is_empty() && !id.is_empty(),
                    _ => false,
                };
                if !valid {
                    return Err(format!(
                        "invalid instance filter {text:?}, expect instances/{{instance}} or projects/{{project}}/instances/{{instance}}"
                    ));
                }
                return Ok(format!(
                    "starts_with(h.database,{})",
                    self.bind(format!("{text}/databases/"))
                ));
            }
            "type" | "statement" | "database" => (key, text),
            _ => return Err(format!("unsupport variable {key:?}")),
        };
        Ok(format!("h.{column}={}", self.bind(v.to_owned())))
    }
    fn sql(&mut self, node: &Expr, list: bool, depth: usize) -> Result<String, String> {
        if list && !matches!(node, Expr::Binary { op: Op::Eq, .. }) {
            return Err("only 'creator == \"users/{email}\"' filter is supported".into());
        }
        if depth > 256 {
            return Err("invalid filter expression".into());
        }
        match node {
            Expr::Binary { op, left, right } => match op {
                Op::And | Op::Or => {
                    let a = self.sql(&left.node, list, depth + 1)?;
                    let b = self.sql(&right.node, list, depth + 1)?;
                    let join = if *op == Op::And { "AND" } else { "OR" };
                    Ok(format!("({a} {join} {b})"))
                }
                Op::Eq => {
                    if let Some(key) = variable(&left.node) {
                        self.equal(&key, &right.node, list)
                    } else {
                        self.equal(&variable(&right.node).unwrap_or_default(), &left.node, list)
                    }
                }
                _ => {
                    let name = match op {
                        Op::Ne => "_!=_",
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
                    Err(format!("unexpected function {name}"))
                }
            },
            Expr::Call { expr, args } => {
                let Expr::Member { expr, field, .. } = &expr.node else {
                    return Err("invalid filter expression".into());
                };
                if field != "contains" {
                    return Err(format!("unexpected function {field}"));
                }
                let name = variable(&expr.node).unwrap_or_default();
                let [arg] = args.as_slice() else {
                    return Err(format!("invalid args for {name:?}"));
                };
                if name != "statement" {
                    return Err(format!(
                        "only \"statement\" support \"contains\" operator, but found {name:?}"
                    ));
                }
                let text = literal(&arg.node)?
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                Ok(format!(
                    r"regexp_replace(h.statement,'\s+',' ','g') ILIKE {} ESCAPE '\'",
                    self.bind(contains_pattern(&text))
                ))
            }
            Expr::Ident(_) => Err("unexpected expr kind 3".into()),
            Expr::List(_) => Err("unexpected expr kind 4".into()),
            _ => Err("unexpected expr kind 5".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_and_self_search_have_distinct_filters() {
        let creator = r#""users/a@example.com" == creator"#;
        let by_type = r#""EXPORT" == type"#;
        assert_eq!(
            HistoryFilter::parse(creator, true).unwrap().predicate,
            "h.creator=$1"
        );
        assert!(HistoryFilter::parse(creator, false).is_err());
        assert_eq!(
            HistoryFilter::parse(by_type, false).unwrap().predicate,
            "h.type=$1"
        );
        assert!(HistoryFilter::parse(by_type, true).is_err());
    }

    #[test]
    fn instance_and_statement_are_bound_inside_the_disjunction() {
        let f = HistoryFilter::parse(
            r#"instance == "instances/my_db" || statement.contains("select 10%")"#,
            false,
        )
        .unwrap();
        assert_eq!(f.args.len(), 2);
        assert!(f.predicate.starts_with("(starts_with(h.database,$1) OR "));
        assert!(!f.predicate.contains("10%"));
    }
}
