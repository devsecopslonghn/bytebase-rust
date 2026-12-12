pub(super) const PARSE: &str = "/bytebase.v1.CelService/BatchParse";
pub(super) const DEPARSE: &str = "/bytebase.v1.CelService/BatchDeparse";
use super::{
    headers,
    projects::iam::expression,
    service::AuthService,
    wire::bytebase::v1::{
        BatchDeparseRequest, BatchDeparseResponse, BatchParseRequest, BatchParseResponse,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::Value;
use std::fmt::Write;

impl AuthService {
    async fn cel_user(&self, ctx: &RequestContext) -> Result<(), ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        self.authenticate_access(&token).await?;
        Ok(())
    }
    pub(super) async fn batch_parse(
        &self,
        ctx: RequestContext,
        req: BatchParseRequest,
    ) -> ServiceResult<BatchParseResponse> {
        self.cel_user(&ctx).await?;
        let mut out = BatchParseResponse::default();
        for source in &req.expressions {
            let tree = expression::parse_service(source).map_err(|e| parse_error(source, e))?;
            out.expressions
                .push(serde_json::from_value(tree).map_err(|e| {
                    ConnectError::internal(format!(
                        "failed to convert ast to parsed expression: {e}"
                    ))
                })?);
        }
        Ok(Response::new(out))
    }
    pub(super) async fn batch_deparse(
        &self,
        ctx: RequestContext,
        req: BatchDeparseRequest,
    ) -> ServiceResult<BatchDeparseResponse> {
        self.cel_user(&ctx).await?;
        let mut out = BatchDeparseResponse::default();
        for tree in req.expressions {
            let tree = serde_json::to_value(tree)
                .map_err(|e| ConnectError::invalid_argument(e.to_string()))?;
            let text = render(&tree, 0).map_err(|e| {
                ConnectError::invalid_argument(format!("failed to deparse expression: {e}"))
            })?;
            out.expressions.push(text);
        }
        Ok(Response::new(out))
    }
}

fn parse_error(input: &str, message: String) -> ConnectError {
    let source = input.trim_end();
    if source.is_empty()
        || [
            "(", "[", ",", "==", "!=", "&&", "||", "+", "-", "*", "/", "!", ">", "<",
        ]
        .iter()
        .any(|op| source.ends_with(op))
    {
        let line = input.rsplit('\n').next().unwrap_or("");
        let line_no = input.bytes().filter(|b| *b == b'\n').count() + 1;
        let col = line.chars().count();
        let marker = if line.is_empty() {
            String::new()
        } else {
            format!("\n | {line}\n | {}^", ".".repeat(col))
        };
        let pos = if line.is_empty() { 0 } else { col + 1 };
        return ConnectError::invalid_argument(format!(
            "failed to parse expression: ERROR: <input>:{line_no}:{pos}: Syntax error: mismatched input '<EOF>' expecting {{'[', '{{', '(', '.', '-', '!', 'true', 'false', 'null', NUM_FLOAT, NUM_INT, NUM_UINT, STRING, BYTES, IDENTIFIER}}{marker}"
        ));
    }
    ConnectError::invalid_argument(format!(
        "failed to parse expression: {}",
        message.trim_start_matches("failed to parse expression with error: ")
    ))
}

fn binary(name: &str) -> Option<(&'static str, u8)> {
    Some(match name {
        "_||_" => ("||", 1),
        "_&&_" => ("&&", 2),
        "_==_" => ("==", 3),
        "_!=_" => ("!=", 3),
        "_<_" => ("<", 3),
        "_>_" => (">", 3),
        "_<=_" => ("<=", 3),
        "_>=_" => (">=", 3),
        "@in" | "_in_" => ("in", 3),
        "_+_" => ("+", 4),
        "_-_" => ("-", 4),
        "_*_" => ("*", 5),
        "_/_" => ("/", 5),
        "_%_" => ("%", 5),
        _ => return None,
    })
}
fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}
fn nested(v: &Value, minimum: u8, depth: usize) -> Result<String, String> {
    let text = render(v, depth)?;
    let function = v["callExpr"]["function"].as_str().unwrap_or("");
    let prec = if function == "_?_:_" {
        0
    } else {
        binary(function).map_or(7, |(_, p)| p)
    };
    Ok(if prec < minimum {
        format!("({text})")
    } else {
        text
    })
}

fn literal(v: &Value) -> Result<String, String> {
    if v.get("nullValue").is_some() {
        return Ok("null".into());
    }
    if let Some(s) = v["stringValue"].as_str() {
        return Ok(Value::String(s.into()).to_string());
    }
    if let Some(s) = v["int64Value"].as_str() {
        return Ok(s.into());
    }
    if let Some(s) = v["uint64Value"].as_str() {
        return Ok(format!("{s}u"));
    }
    if let Some(b) = v["boolValue"].as_bool() {
        return Ok(b.to_string());
    }
    if let Some(n) = v["doubleValue"].as_f64() {
        return Ok(format!("{n:?}"));
    }
    if let Some(b) = v["bytesValue"].as_str() {
        let mut output = "b\"".to_owned();
        for byte in STANDARD.decode(b).map_err(|e| e.to_string())? {
            write!(output, "\\{byte:03o}").unwrap();
        }
        output.push('"');
        return Ok(output);
    }
    Err("unsupported constant".into())
}

fn render(v: &Value, depth: usize) -> Result<String, String> {
    if depth > 100 {
        return Err("expression nesting limit exceeded".into());
    }
    let next = depth + 1;
    if let Some(lit) = v.get("constExpr") {
        return literal(lit);
    }
    if let Some(i) = v.get("identExpr") {
        return Ok(i["name"].as_str().unwrap_or("").into());
    }
    if let Some(s) = v.get("selectExpr") {
        let operand = nested(&s["operand"], 6, next)?;
        let field = s["field"].as_str().unwrap_or("");
        let path = format!("{operand}.{field}");
        return Ok(if s["testOnly"] == true {
            format!("has({path})")
        } else {
            path
        });
    }
    if let Some(list) = v.get("listExpr") {
        let entries = items(&list["elements"])
            .iter()
            .map(|e| render(e, next))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(format!("[{}]", entries.join(", ")));
    }
    if let Some(object) = v.get("structExpr") {
        let name = object["messageName"].as_str().unwrap_or("");
        let mut entries = vec![];
        for entry in items(&object["entries"]) {
            let key = if let Some(field) = entry["fieldKey"].as_str() {
                field.to_owned()
            } else {
                render(&entry["mapKey"], next)?
            };
            entries.push(format!("{key}: {}", render(&entry["value"], next)?));
        }
        return Ok(format!("{name}{{{}}}", entries.join(", ")));
    }
    if let Some(call) = v.get("callExpr") {
        let name = call["function"].as_str().unwrap_or("");
        let args = items(&call["args"]);
        if let Some((op, p)) = binary(name) {
            let [lhs, rhs] = args else {
                return Err("invalid binary operator arguments".into());
            };
            return Ok(format!(
                "{} {op} {}",
                nested(lhs, p, next)?,
                nested(rhs, p + u8::from(p > 2), next)?
            ));
        }
        match (name, args) {
            ("!_" | "-_", [arg]) => return Ok(format!("{}{}", &name[..1], nested(arg, 6, next)?)),
            ("_[_]", [target, index]) => {
                return Ok(format!(
                    "{}[{}]",
                    nested(target, 6, next)?,
                    render(index, next)?
                ));
            }
            ("_?_:_", [cond, yes, no]) => {
                return Ok(format!(
                    "{} ? {} : {}",
                    nested(cond, 6, next)?,
                    nested(yes, 6, next)?,
                    nested(no, 6, next)?
                ));
            }
            _ => {}
        }
        let target = if let Some(t) = call.get("target") {
            format!("{}.", nested(t, 6, next)?)
        } else {
            String::new()
        };
        let params = args
            .iter()
            .map(|a| render(a, next))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(format!("{target}{name}({})", params.join(", ")));
    }
    Err(format!(
        "unsupported expression: &{{{} <nil>}}",
        v["id"].as_str().unwrap_or("0")
    ))
}
