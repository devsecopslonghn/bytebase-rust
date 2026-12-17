//! Pinned account CEL subset. Only fixed column names enter SQL.
use super::{
    filter::{contains_pattern, kind, parse_filter, variable},
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};

#[derive(Default)]
pub(crate) struct AccountFilter {
    group: bool,
    pub project: Option<String>,
    pub args: Parameters,
    pub predicate: String,
}

impl AccountFilter {
    pub fn parse(input: &str) -> Result<Self, String> {
        Self::parse_for(input, false)
    }

    pub fn groups(input: &str) -> Result<Self, String> {
        Self::parse_for(input, true)
    }

    fn parse_for(input: &str, group: bool) -> Result<Self, String> {
        let mut filter = Self {
            group,
            ..Self::default()
        };
        filter.predicate = if input.is_empty() {
            "TRUE".into()
        } else {
            parse_filter(input, |node| filter.sql(node, 0))?
        };
        Ok(filter)
    }

    pub fn bind<T: tokio_postgres::types::ToSql + Send + Sync + 'static>(
        &mut self,
        value: T,
    ) -> String {
        self.args.push(Box::new(value));
        format!("${}", self.args.len())
    }

    fn equal(&mut self, name: &str, value: &Expr) -> Result<String, String> {
        let name = if self.group {
            match name {
                "title" => "name",
                "email" | "project" => name,
                _ => return Err(format!("unsupport variable {name:?}")),
            }
        } else {
            name
        };
        if !matches!(name, "name" | "email" | "state" | "project") {
            return Err(format!("unsupported variable {name:?}"));
        }
        let Expr::String(text) = value else {
            return Err(format!("{name} value must be string, got {}", kind(value)));
        };
        match name {
            "name" | "email" => Ok(format!("{name} = {}", self.bind(text.clone()))),
            "state" => {
                let deleted = match text.strip_prefix("STATE_").unwrap_or(text) {
                    "DELETED" => true,
                    "ACTIVE" | "STATE_UNSPECIFIED" => false,
                    "UNSPECIFIED" if text == "STATE_UNSPECIFIED" => false,
                    _ => return Err(format!("invalid state filter {text:?}")),
                };
                Ok(format!("deleted = {}", self.bind(deleted)))
            }
            "project" => {
                let id = text
                    .strip_prefix("projects/")
                    .filter(|v| !v.is_empty() && !v.contains('/'))
                    .ok_or_else(|| format!("invalid project filter {text:?}"))?;
                self.project = Some(id.to_owned());
                Ok("TRUE".into())
            }
            _ => unreachable!(),
        }
    }

    fn sql(&mut self, node: &Expr, depth: usize) -> Result<String, String> {
        if depth > 256 {
            return Err("invalid filter expression".into());
        }
        match node {
            Expr::Binary { op, left, right } => match op {
                Op::And | Op::Or => {
                    let a = self.sql(&left.node, depth + 1)?;
                    let b = self.sql(&right.node, depth + 1)?;
                    let join = if *op == Op::And { "AND" } else { "OR" };
                    Ok(format!("({a} {join} {b})"))
                }
                Op::Eq => {
                    if let Some(key) = variable(&left.node) {
                        self.equal(&key, &right.node)
                    } else {
                        self.equal(&variable(&right.node).unwrap_or_default(), &left.node)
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
                if !self.group && !matches!(name.as_str(), "name" | "email") {
                    return Err(format!(
                        "only \"name\" and \"email\" support \"contains\" operator, but found {name:?}"
                    ));
                }
                let Expr::String(text) = &arg.node else {
                    return Err(format!(
                        "expect string, got {}, hint: filter literals should be string",
                        kind(&arg.node)
                    ));
                };
                let name = if self.group {
                    if text.is_empty() {
                        return Err(format!("empty value for {name:?}"));
                    }
                    match name.as_str() {
                        "title" => "name",
                        "email" => "email",
                        _ => return Err(format!("unsupport variable {name:?}")),
                    }
                } else {
                    name.as_str()
                };
                Ok(format!(
                    "LOWER({name}) LIKE {} ESCAPE '\\'",
                    self.bind(contains_pattern(text))
                ))
            }
            Expr::Ident(_) => Err("unexpected expr kind 3".into()),
            Expr::List(_) => Err("unexpected expr kind 4".into()),
            _ => Err("unexpected expr kind 5".into()),
        }
    }
}
