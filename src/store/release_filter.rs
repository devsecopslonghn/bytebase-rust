use super::filter::{kind, parse_filter, variable};
use bytebase_cel::{BinaryOp as Op, Expr};

pub(crate) fn category(filter: &str) -> Result<String, String> {
    if filter.is_empty() {
        return Ok(String::new());
    }
    parse_filter(filter, |expr| {
        let error = |msg: String| format!("failed to extract category: {msg}");
        let Expr::Binary { op, left, right } = expr else {
            return Err(error("unsupported expression type".into()));
        };
        if *op != Op::Eq {
            let name = match op {
                Op::And => "_&&_",
                Op::Or => "_||_",
                Op::Ne => "_!=_",
                Op::Ge => "_>=_",
                Op::Gt => "_>_",
                Op::Lt => "_<_",
                Op::Le => "_<=_",
                Op::In => "@in",
                Op::Add => "_+_",
                _ => "unknown",
            };
            return Err(error(format!(
                "unsupported operator: {name} (only '==' is supported)"
            )));
        }
        let (key, val) = if let Some(key) = variable(&left.node) {
            (key, &right.node)
        } else {
            (variable(&right.node).unwrap_or_default(), &left.node)
        };
        if key != "category" {
            return Err(error(format!("unsupported filter variable: {key}")));
        }
        match val {
            Expr::String(s) => Ok(s.clone()),
            _ => Err(error(format!(
                "category value must be a string, got {}",
                kind(val)
            ))),
        }
    })
}
