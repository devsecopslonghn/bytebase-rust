//! CEL subset for database listings. Values and label keys use SQL parameters.
use super::{
    filter::{contains_pattern, kind, parse_filter, variable},
    request::Parameters,
};
use crate::auth::wire::bytebase::v1::Engine;
use buffa::Enumeration;
use bytebase_cel::{BinaryOp as Op, Expr, UnaryOp};

pub(crate) fn order(input: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    let mut rest = input;
    let separator = |c: char| !c.is_ascii_alphanumeric() && c != '_';
    loop {
        rest = rest.trim_start_matches(separator);
        if rest.is_empty() {
            break;
        }
        let end = rest.find(separator).unwrap_or(rest.len());
        let key = &rest[..end];
        if !matches!(key, "name" | "instance" | "project") {
            return Err(format!("invalid order key {key:?}"));
        }
        rest = rest[end..].trim_start_matches([' ', '\t', '\r', '\n', '\x0c']);
        let direction = if let Some(tail) = rest.strip_prefix("desc") {
            rest = tail;
            "DESC"
        } else {
            rest = rest.strip_prefix("asc").unwrap_or(rest);
            "ASC"
        };
        parts.push(format!("d.{key} {direction}"));
    }
    if parts.is_empty() {
        parts.push("d.project ASC".into())
    }
    parts.push("d.instance ASC, d.name ASC".into());
    Ok(parts.join(", "))
}

#[derive(Default)]
pub(crate) struct Filter {
    pub args: Parameters,
    pub requires_schema: bool,
    pub predicate: String,
}

impl Filter {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut filter = Self::default();
        filter.predicate = if input.is_empty() {
            "TRUE".into()
        } else {
            parse_filter(input, |e| filter.sql(e, 0))?
        };
        Ok(filter)
    }
    pub fn bind<T: tokio_postgres::types::ToSql + Send + Sync + 'static>(
        &mut self,
        v: T,
    ) -> String {
        self.args.push(Box::new(v));
        format!("${}", self.args.len())
    }
    fn table(&mut self, cmp: &str) -> String {
        self.requires_schema = true;
        format!(
            "EXISTS (SELECT 1 FROM json_array_elements(ds.metadata->'schemas') s, json_array_elements(s->'tables') t WHERE t->>'name' {cmp})"
        )
    }
    fn compare(&mut self, key: &str, value: &Expr) -> Result<String, String> {
        if key == "exclude_unassigned" {
            return Ok(if matches!(value, Expr::Bool(true)) {
                "d.project NOT IN ('default','default-' || i.workspace)"
            } else {
                "TRUE"
            }
            .into());
        }
        if key == "engine" || key.starts_with("labels.") {
            let engine = key == "engine";
            let values = match value {
                Expr::List(items) => items.iter().map(|item| &item.expr.node).collect(),
                _ => vec![value],
            };
            let mut list = Vec::new();
            for item in values {
                let Expr::String(v) = item else {
                    return Err(format!("label value must be string, got {}", kind(item)));
                };
                if engine && Engine::from_proto_name(v).is_none() {
                    return Err(format!("invalid engine filter {v:?}"));
                }
                list.push(v.clone());
            }
            if list.is_empty() {
                return Err(if engine {
                    "empty engine filter"
                } else {
                    "empty label filter"
                }
                .into());
            }
            let field = if engine {
                "i.metadata->>'engine'".into()
            } else {
                format!(
                    "d.metadata->'labels'->>{}::text",
                    self.bind(key[7..].to_string())
                )
            };
            return Ok(format!("{field} = ANY({})", self.bind(list)));
        }
        let Expr::String(v) = value else {
            return Err(format!("invalid {key} filter"));
        };
        let invalid = || format!("invalid {key} filter {v:?}");
        let path: Vec<_> = v.split('/').collect();
        match (key, path.as_slice()) {
            ("name", _) => Ok(format!("d.name = {}", self.bind(v.clone()))),
            ("table", _) => {
                let p = self.bind(v.clone());
                Ok(self.table(&format!("= {p}")))
            }
            ("project", ["projects", id]) => {
                Ok(format!("d.project = {}", self.bind(id.to_string())))
            }
            ("instance", ["instances", id]) => Ok(format!(
                "d.instance = {} AND i.project IS NULL",
                self.bind(id.to_string())
            )),
            ("instance", ["projects", p, "instances", id]) => Ok(format!(
                "d.instance = {} AND i.project = {}",
                self.bind(id.to_string()),
                self.bind(p.to_string())
            )),
            ("environment", [""]) => Ok("d.environment IS NULL AND i.environment IS NULL".into()),
            ("environment", ["environments", id]) => Ok(format!(
                "COALESCE(d.environment,i.environment) = {}",
                self.bind(id.to_string())
            )),
            ("environment" | "project" | "instance", _) => Err(invalid()),
            _ => Err(format!("unsupport variable {key:?}")),
        }
    }
    fn sql(&mut self, e: &Expr, depth: u16) -> Result<String, String> {
        if depth > 256 {
            return Err("invalid filter expression".into());
        }
        match e {
            Expr::Binary { op, left, right } => match op {
                Op::And | Op::Or => {
                    let join = if *op == Op::And { "AND" } else { "OR" };
                    Ok(format!(
                        "(({}) {join} ({}))",
                        self.sql(&left.node, depth + 1)?,
                        self.sql(&right.node, depth + 1)?
                    ))
                }
                Op::Eq | Op::In => {
                    let (key, val) = if let Some(k) = variable(&left.node) {
                        (k, &right.node)
                    } else {
                        (variable(&right.node).unwrap_or_default(), &left.node)
                    };
                    if *op == Op::In && key != "engine" && !key.starts_with("labels.") {
                        return Err(format!("unsupport variable {key:?}"));
                    }
                    self.compare(&key, val)
                }
                Op::Ne => Err("unexpected function _!=_".into()),
                _ => Err("invalid filter expression".into()),
            },
            Expr::Unary {
                op: UnaryOp::Not,
                expr,
            } => Ok(format!("NOT ({})", self.sql(&expr.node, depth + 1)?)),
            Expr::Call { expr, args } => {
                let Expr::Member { expr, field, .. } = &expr.node else {
                    return Err("invalid filter expression".into());
                };
                if field != "contains" {
                    return Err(format!("unexpected function {field}"));
                }
                let key = variable(&expr.node).unwrap_or_default();
                let [arg] = args.as_slice() else {
                    return Err(format!("invalid args for {key:?}"));
                };
                let Expr::String(v) = &arg.node else {
                    return Err(format!(
                        "expect string, got {}, hint: filter literals should be string",
                        kind(&arg.node)
                    ));
                };
                let cmp = format!("LIKE {} ESCAPE '\\'", self.bind(contains_pattern(v)));
                match key.as_str() {
                    "table" => Ok(self.table(&cmp)),
                    "name" => Ok(format!("LOWER(d.name) {cmp}")),
                    _ => Err(format!(
                        r#"only "name" or "table" support "contains" operator, but found {key:?}"#
                    )),
                }
            }
            Expr::Ident(_) => Err("unexpected expr kind 3".into()),
            _ => Err("unexpected expr kind 5".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_tie_breaks() {
        assert_eq!(
            order("name desc, project").unwrap(),
            "d.name DESC, d.project ASC, d.instance ASC, d.name ASC"
        );
        assert!(order("name, metadata").is_err());
    }

    #[test]
    fn values_and_label_keys_are_bound() {
        let filter =
            Filter::parse(r#"labels["a'b"] in ["x","y"] && table.contains("a_b%")"#).unwrap();
        assert!(filter.requires_schema);
        assert_eq!(filter.args.len(), 3);
        assert!(!filter.predicate.contains("a'b"));
        assert!(!filter.predicate.contains("a_b%"));
    }
}
