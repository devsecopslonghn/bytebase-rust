//! Convert parsed IAM conditions to google.api.expr.v1alpha1.Expr.
//! Go assigns IDs in parser order, including the operator before the
//! right operand for comparisons and after it for logical conjunctions.
use base64::{Engine, engine::general_purpose::STANDARD};
use bytebase_cel::{BinaryOp, Expr, SpannedExpr, UnaryOp};
use serde_json::{Value, json};

pub(super) fn parse(input: &str) -> Result<Value, String> {
    if input.chars().take(1_048_577).count() > 1_048_576 {
        return Err("expression exceeds source code point limit".into());
    }
    let result = bytebase_cel::parse(input);
    if let Some(error) = result.errors.first() {
        return Err(format!("failed to parse expression with error: {error}"));
    }
    let root = result.ast.ok_or("missing expression")?;
    Encoder(0).encode(&root, 0)
}

struct Encoder(u64);
impl Encoder {
    fn id(&mut self) -> String {
        self.0 += 1;
        self.0.to_string()
    }
    fn encode(&mut self, expr: &SpannedExpr, depth: usize) -> Result<Value, String> {
        if depth > 100 {
            return Err("IAM expression nesting limit exceeded".into());
        }
        let next = depth + 1;
        let unsupported = "failed to convert ast to parsed expression";
        let literal = match &expr.node {
            Expr::Null => json!({"nullValue":null}),
            Expr::Bool(b) => json!({"boolValue":b}),
            Expr::Int(i) => json!({"int64Value":i.to_string()}),
            Expr::UInt(i) => json!({"uint64Value":i.to_string()}),
            Expr::Float(f) => json!({"doubleValue":f}),
            Expr::String(s) => json!({"stringValue":s}),
            Expr::Bytes(b) => json!({"bytesValue":STANDARD.encode(b)}),
            Expr::Ident(name) => return Ok(json!({"id":self.id(),"identExpr":{"name":name}})),
            Expr::Member {
                expr: base,
                field,
                optional: false,
            }
            | Expr::MemberTestOnly { expr: base, field } => {
                let operand = self.encode(base, next)?;
                let mut select = json!({"operand":operand,"field":field});
                if matches!(&expr.node, Expr::MemberTestOnly { .. }) {
                    select["testOnly"] = json!(true)
                }
                return Ok(json!({"id":self.id(),"selectExpr":select}));
            }
            Expr::Binary { op, left, right } => {
                let left = self.encode(left, next)?;
                let logical = matches!(op, BinaryOp::And | BinaryOp::Or);
                let id = (!logical).then(|| self.id());
                let right = self.encode(right, next)?;
                let name = match op {
                    BinaryOp::Eq => "_==_",
                    BinaryOp::Ne => "_!=_",
                    BinaryOp::In => "@in",
                    BinaryOp::And => "_&&_",
                    BinaryOp::Or => "_||_",
                    BinaryOp::Lt => "_<_",
                    BinaryOp::Le => "_<=_",
                    BinaryOp::Gt => "_>_",
                    BinaryOp::Ge => "_>=_",
                    BinaryOp::Add => "_+_",
                    BinaryOp::Sub => "_-_",
                    BinaryOp::Mul => "_*_",
                    BinaryOp::Div => "_/_",
                    BinaryOp::Mod => "_%_",
                };
                return Ok(
                    json!({"id":id.unwrap_or_else(||self.id()),"callExpr":{"function":name,"args":[left,right]}}),
                );
            }
            Expr::Unary { op, expr } => {
                let id = self.id();
                let arg = self.encode(expr, next)?;
                let name = match op {
                    UnaryOp::Not => "!_",
                    UnaryOp::Neg => "-_",
                };
                return Ok(json!({"id":id,"callExpr":{"function":name,"args":[arg]}}));
            }
            Expr::List(items) => {
                let id = self.id();
                let mut elements = Vec::new();
                for item in items {
                    if item.optional {
                        return Err(unsupported.into());
                    }
                    elements.push(self.encode(&item.expr, next)?);
                }
                return Ok(json!({"id":id,"listExpr":{"elements":elements}}));
            }
            Expr::Call { expr, args } => {
                let mut call = match &expr.node {
                    Expr::Ident(name) => json!({"function":name}),
                    Expr::Member {
                        expr,
                        field,
                        optional: false,
                    } => json!({"target":self.encode(expr,next)?,"function":field}),
                    _ => return Err(unsupported.into()),
                };
                let id = self.id();
                let args = args
                    .iter()
                    .map(|a| self.encode(a, next))
                    .collect::<Result<Vec<_>, _>>()?;
                call["args"] = Value::Array(args);
                return Ok(json!({"id":id,"callExpr":call}));
            }
            _ => return Err(unsupported.into()),
        };
        Ok(json!({"id":self.id(),"constExpr":literal}))
    }
}
