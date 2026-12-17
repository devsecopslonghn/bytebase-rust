use super::{
    filter::{kind, parse_filter, variable},
    metadata_json,
};
use bytebase_cel::{BinaryOp as Op, Expr};

#[derive(Default)]
pub(crate) struct ChangelogFilter {
    pub status: Option<String>,
    pub snapshot: bool,
    pub after: Option<String>,
    pub before: Option<String>,
    pub strictly_before: Option<String>,
}
pub(super) fn quoted(expr: &Expr) -> String {
    match expr {
        Expr::String(s) => format!("{s:?}"),
        Expr::Int(i) if (0..=31).contains(i) => format!("'\\x{i:02x}'"),
        Expr::Int(i) => format!(
            "{:?}",
            u32::try_from(*i)
                .ok()
                .and_then(char::from_u32)
                .unwrap_or(char::REPLACEMENT_CHARACTER)
        ),
        Expr::Bool(v) => format!("%!q(bool={v})"),
        _ => "%!q(<nil>)".into(),
    }
}
impl ChangelogFilter {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut result = Self::default();
        if !input.is_empty() {
            parse_filter(input, |expr| {
                result.visit(expr, 0)?;
                Ok(String::new())
            })?;
        }
        Ok(result)
    }
    fn visit(&mut self, expr: &Expr, depth: u16) -> Result<(), String> {
        if depth > 256 {
            return Err("invalid filter expression".into());
        }
        let Expr::Binary { op, left, right } = expr else {
            return Err(match expr {
                Expr::Ident(_) => "unexpected expr kind 3".into(),
                Expr::Call { expr, .. } => match &expr.node {
                    Expr::Ident(name) | Expr::Member { field: name, .. } => {
                        format!("unexpected function {name}")
                    }
                    _ => "invalid filter expression".into(),
                },
                _ => "unexpected expr kind 5".into(),
            });
        };
        if *op == Op::And {
            self.visit(&left.node, depth + 1)?;
            return self.visit(&right.node, depth + 1);
        }
        let (key, value) = if let Some(k) = variable(&left.node) {
            (k, &right.node)
        } else {
            (variable(&right.node).unwrap_or_default(), &left.node)
        };
        match op {
            Op::Eq => match key.as_str() {
                "status" => {
                    let Expr::String(text) = value else {
                        return Err(format!("unexpected string but found {}", quoted(value)));
                    };
                    self.status = Some(match text.as_str() {
                        "FAILED" | "PENDING" => text.clone(),
                        _ => "DONE".into(),
                    });
                }
                "has_schema_snapshot" => match value {
                    Expr::Bool(true) => self.snapshot = true,
                    Expr::Bool(false) => {
                        return Err(r#""has_schema_snapshot" only supports true"#.into());
                    }
                    _ => return Err(format!("unexpected bool but found {}", quoted(value))),
                },
                _ => return Err(format!("unsupport variable {key}")),
            },
            Op::Ge | Op::Le | Op::Lt => {
                let Expr::String(s) = value else {
                    return Err(format!(
                        "expect string, got {}, hint: filter literals should be string",
                        kind(value)
                    ));
                };
                if key != "create_time" {
                    return Err(
                        r#"">=", "<=", and "<" are only supported for "create_time""#.into(),
                    );
                }
                metadata_json::decode(
                    "google.protobuf.Timestamp",
                    &serde_json::json!(s).to_string(),
                )
                .map_err(|e| format!("failed to parse time {s}, error: {e}"))?;
                let field = match op {
                    Op::Ge => &mut self.after,
                    Op::Le => &mut self.before,
                    _ => &mut self.strictly_before,
                };
                *field = Some(s.clone());
            }
            _ => {
                let name = match op {
                    Op::Or => "_||_",
                    Op::Ne => "_!=_",
                    Op::Gt => "_>_",
                    Op::In => "@in",
                    Op::Add => "_+_",
                    Op::Sub => "_-_",
                    Op::Mul => "_*_",
                    Op::Div => "_/_",
                    Op::Mod => "_%_",
                    _ => unreachable!(),
                };
                return Err(format!("unexpected function {name}"));
            }
        }
        Ok(())
    }
}
