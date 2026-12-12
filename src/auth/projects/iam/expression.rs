//! Convert parsed CEL expressions to google.api.expr.v1alpha1.Expr.
//! Go assigns IDs in parser order, including the operator before the
//! right operand for comparisons and after it for logical conjunctions.
use base64::{Engine, engine::general_purpose::STANDARD};
use bytebase_cel::{BinaryOp, Expr, SpannedExpr, UnaryOp};
use serde_json::{Value, json};

pub(super) fn parse(input: &str) -> Result<Value, String> {
    parse_with_mode(input, false)
}
pub(in crate::auth) fn parse_service(input: &str) -> Result<Value, String> {
    parse_with_mode(input, true)
}

fn parse_with_mode(input: &str, service: bool) -> Result<Value, String> {
    if input.chars().take(1_048_577).count() > 1_048_576 {
        return Err("expression exceeds source code point limit".into());
    }
    let mut groups = std::collections::BTreeMap::new();
    let result = if service {
        use bytebase_cel::parser::{ParseOptions, parse_recording_groups};
        parse_recording_groups(input, ParseOptions::without_macros(), Some(&mut groups))
    } else {
        bytebase_cel::parse(input)
    };
    if let Some(error) = result.errors.first() {
        return Err(format!("failed to parse expression with error: {error}"));
    }
    let root = result.ast.ok_or("missing expression")?;
    Encoder(0, groups).encode(&root, 0)
}

struct Encoder(u64, std::collections::BTreeMap<usize, usize>);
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
                let test = matches!(&expr.node, Expr::MemberTestOnly { .. });
                if test {
                    self.id();
                }
                let operand = self.encode(base, next)?;
                if test {
                    self.id();
                }
                let mut select = json!({"operand":operand,"field":field});
                if matches!(&expr.node, Expr::MemberTestOnly { .. }) {
                    select["testOnly"] = json!(true)
                }
                return Ok(json!({"id":self.id(),"selectExpr":select}));
            }
            Expr::Binary { op, left, right } => {
                if matches!(op, BinaryOp::Or | BinaryOp::And)
                    && let Some(level) = self.level(left, right)
                {
                    return self.logical(expr, *op, level, depth, None);
                }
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
            Expr::Unary {
                op: UnaryOp::Neg,
                expr,
            } if matches!(expr.node, Expr::Int(_) | Expr::Float(_)) => match expr.node {
                Expr::Int(i) => json!({"int64Value":i.wrapping_neg().to_string()}),
                Expr::Float(f) => json!({"doubleValue":-f}),
                _ => unreachable!(),
            },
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

            Expr::Index {
                expr,
                index,
                optional: false,
            } => {
                let left = self.encode(expr, next)?;
                let id = self.id();
                let right = self.encode(index, next)?;
                return Ok(json!({"id":id,"callExpr":{"function":"_[_]","args":[left,right]}}));
            }
            Expr::Struct { type_name, fields } => {
                let mut names = vec![];
                let mut current = &type_name.node;
                while let Expr::Member { expr, field, .. } = current {
                    names.push(field.as_str());
                    current = &expr.node;
                }
                let Expr::Ident(name) = current else {
                    return Err(unsupported.into());
                };
                names.push(name);
                names.reverse();
                let id = self.id();
                let mut entries = vec![];
                for field in fields {
                    let entry = self.id();
                    let value = self.encode(&field.value, next)?;
                    entries.push(json!({"id":entry,"fieldKey":field.name,"value":value}));
                }
                return Ok(
                    json!({"id":id,"structExpr":{"messageName":names.join("."),"entries":entries}}),
                );
            }
            Expr::Map(items) => {
                let id = self.id();
                let mut entries = vec![];
                for item in items {
                    if item.optional {
                        return Err(unsupported.into());
                    }
                    let entry_id = self.id();
                    let key = self.encode(&item.key, next)?;
                    let value = self.encode(&item.value, next)?;
                    entries.push(json!({"id":entry_id,"mapKey":key,"value":value}));
                }
                return Ok(json!({"id":id,"structExpr":{"entries":entries}}));
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let condition = self.encode(cond, next)?;
                let id = self.id();
                let yes = self.encode(then_expr, next)?;
                let no = self.encode(else_expr, next)?;
                return Ok(
                    json!({"id":id,"callExpr":{"function":"_?_:_","args":[condition,yes,no]}}),
                );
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
                let name = call["function"].as_str().unwrap_or("");
                if name == "has" && call.get("target").is_none() && args.len() == 1 {
                    let mut select = args[0]
                        .get("selectExpr")
                        .cloned()
                        .ok_or("invalid argument to has() macro")?;
                    select["testOnly"] = json!(true);
                    return Ok(json!({"id":self.id(),"selectExpr":select}));
                }
                if let Some(target) = call.get("target")
                    && ((args.len() == 2
                        && matches!(name, "all" | "exists" | "exists_one" | "map" | "filter"))
                        || (args.len() == 3 && name == "map"))
                {
                    return self.expand(name, target, &args);
                }
                call["args"] = Value::Array(args);
                return Ok(json!({"id":id,"callExpr":call}));
            }
            _ => return Err(unsupported.into()),
        };
        Ok(json!({"id":self.id(),"constExpr":literal}))
    }
}
// The source parser allocates IDs for the call and arguments before
// expanding collection macros. Keep those IDs on reused argument trees.
impl Encoder {
    fn accumulator(&mut self) -> Value {
        json!({"id":self.id(),"identExpr":{"name":"@result"}})
    }
    fn call(&mut self, function: &str, args: Vec<Value>) -> Value {
        json!({"id":self.id(),"callExpr":{"function":function,"args":args}})
    }
    fn constant(&mut self, value: Value) -> Value {
        json!({"id":self.id(),"constExpr":value})
    }
    fn expand(&mut self, name: &str, range: &Value, args: &[Value]) -> Result<Value, String> {
        let var = args[0]["identExpr"]["name"]
            .as_str()
            .ok_or("argument must be a simple name")?;
        let body = &args[1];
        let (init, condition, step, result) = match name {
            "all" | "exists" => {
                let all = name == "all";
                let init = self.constant(json!({"boolValue":all}));
                let mut test = self.accumulator();
                if !all {
                    test = self.call("!_", vec![test]);
                }
                let condition = self.call("@not_strictly_false", vec![test]);
                let acc = self.accumulator();
                let step = self.call(if all { "_&&_" } else { "_||_" }, vec![acc, body.clone()]);
                (init, condition, step, self.accumulator())
            }
            "exists_one" => {
                let init = self.constant(json!({"int64Value":"0"}));
                let condition = self.constant(json!({"boolValue":true}));
                let acc = self.accumulator();
                let one = self.constant(json!({"int64Value":"1"}));
                let add = self.call("_+_", vec![acc, one]);
                let keep = self.accumulator();
                let step = self.call("_?_:_", vec![body.clone(), add, keep]);
                let acc = self.accumulator();
                let one = self.constant(json!({"int64Value":"1"}));
                let result = self.call("_==_", vec![acc, one]);
                (init, condition, step, result)
            }
            _ => {
                let init = json!({"id":self.id(),"listExpr":{}});
                let condition = self.constant(json!({"boolValue":true}));
                let acc = self.accumulator();
                let item = if name == "filter" {
                    &args[0]
                } else {
                    args.last().unwrap()
                };
                let list = json!({"id":self.id(),"listExpr":{"elements":[item]}});
                let mut step = self.call("_+_", vec![acc, list]);
                if name == "filter" || args.len() == 3 {
                    let keep = self.accumulator();
                    step = self.call("_?_:_", vec![body.clone(), step, keep]);
                }
                (init, condition, step, self.accumulator())
            }
        };
        Ok(
            json!({"id":self.id(),"comprehensionExpr":{"iterVar":var,"iterRange":range,"accuVar":"@result","accuInit":init,"loopCondition":condition,"loopStep":step,"result":result}}),
        )
    }
}

impl Encoder {
    fn level(&self, left: &SpannedExpr, right: &SpannedExpr) -> Option<usize> {
        if left.span.end > right.span.start {
            return None;
        }
        self.1
            .range(left.span.end..right.span.start)
            .next()
            .map(|(_, v)| *v)
    }

    // Go allocates a logical operator ID just after parsing its first
    // right-hand term, before balancing. Pass the unassigned ID down the
    // left edge of the right subtree until that term has been encoded.
    fn logical(
        &mut self,
        node: &SpannedExpr,
        operator: BinaryOp,
        level: usize,
        depth: usize,
        prior: Option<&mut String>,
    ) -> Result<Value, String> {
        if depth > 100 {
            return Err("expression nesting limit exceeded".into());
        }
        if let Expr::Binary { op, left, right } = &node.node
            && *op == operator
            && self.level(left, right) == Some(level)
        {
            let lhs = self.logical(left, operator, level, depth + 1, prior)?;
            let mut id = String::new();
            let rhs = self.logical(right, operator, level, depth + 1, Some(&mut id))?;
            let function = if operator == BinaryOp::And {
                "_&&_"
            } else {
                "_||_"
            };
            return Ok(json!({"id":id,"callExpr":{"function":function,"args":[lhs,rhs]}}));
        }
        let term = self.encode(node, depth)?;
        if let Some(slot) = prior {
            *slot = self.id()
        }
        Ok(term)
    }
}
