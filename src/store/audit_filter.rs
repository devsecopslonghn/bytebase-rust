use super::{
    filter::{kind, parse_filter, variable},
    metadata_json,
    request::Parameters,
};
use bytebase_cel::{BinaryOp as Op, Expr};

pub(crate) fn order(input: &str) -> Result<&'static str, String> {
    let keys = input
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>();
    match keys.as_slice() {
        [] => Ok("DESC"),
        ["create_time"] => Ok("ASC"),
        ["create_time", "asc"]
            if input
                .split_once("create_time")
                .unwrap()
                .1
                .trim_start()
                .starts_with("asc") =>
        {
            Ok("ASC")
        }
        ["create_time", "desc"]
            if input
                .split_once("create_time")
                .unwrap()
                .1
                .trim_start()
                .starts_with("desc") =>
        {
            Ok("DESC")
        }
        _ => Err("only support order by \"create_time\"".into()),
    }
}

#[derive(Default)]
pub(crate) struct AuditFilter {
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

impl AuditFilter {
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
        value: T,
    ) -> String {
        self.args.push(Box::new(value));
        format!("${}", self.args.len())
    }
    fn equal(&mut self, key: &str, value: &Expr) -> Result<String, String> {
        let field = match key {
            "mcp" => {
                return match value {
                    Expr::Bool(true) => Ok("payload ? 'mcpDelegation'".into()),
                    Expr::Bool(false) => Ok("NOT (payload ? 'mcpDelegation')".into()),
                    _ => {
                        let raw = match value {
                            Expr::String(v) => v.clone(),
                            Expr::Int(v) => v.to_string(),
                            _ => "<nil>".into(),
                        };
                        Err(format!("invalid mcp value {raw}, expect true or false"))
                    }
                };
            }
            "resource" => "payload->>'resource'",
            "method" => "payload->>'method'",
            "actor" => "payload->>'user'",
            "severity" => "payload->>'severity'",
            "mcp_correlation_id" => "payload->'mcpDelegation'->>'correlationId'",
            "federated_subject" => "payload->'federatedIdentity'->>'subject'",
            _ => return Err(format!("unknown variable {key}")),
        };
        Ok(format!("{field}={}", self.bind(literal(value)?.to_owned())))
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
                Op::Eq | Op::Ge | Op::Le => {
                    let (key, value) = if let Some(k) = variable(&left.node) {
                        (k, &right.node)
                    } else {
                        (variable(&right.node).unwrap_or_default(), &left.node)
                    };
                    if *op == Op::Eq {
                        return self.equal(&key, value);
                    }
                    let value = literal(value)?;
                    if key != "create_time" {
                        return Err(r#"">=" and "<=" are only supported for "create_time""#.into());
                    }
                    metadata_json::decode(
                        "google.protobuf.Timestamp",
                        &serde_json::json!(value).to_string(),
                    )
                    .map_err(|e| format!("failed to parse time {value}, error: {e}"))?;
                    let op = if *op == Op::Ge { ">=" } else { "<=" };
                    Ok(format!(
                        "created_at {op} {}::text::timestamptz",
                        self.bind(value.to_owned())
                    ))
                }
                _ => {
                    let name = match op {
                        Op::Ne => "_!=_",
                        Op::In => "@in",
                        Op::Lt => "_<_",
                        Op::Gt => "_>_",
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
            Expr::Call { expr, .. } => match &expr.node {
                Expr::Member { field, .. } | Expr::Ident(field) => {
                    Err(format!("unexpected function {field}"))
                }
                _ => Err("invalid filter expression".into()),
            },
            Expr::Ident(_) => Err("unexpected expr kind 3".into()),
            Expr::List(_) => Err("unexpected expr kind 4".into()),
            _ => Err("unexpected expr kind 5".into()),
        }
    }
}
