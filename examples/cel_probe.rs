//! Development-only CEL candidate evaluation. Errors stay errors; missing values are never grants.
use cel_core::{CelType, Env, MapActivation, Timestamp, Value, ext};
use serde_json::{Value as JsonValue, json};
use std::io::{self, BufRead};

fn evaluate(env: &Env, expression: &str, seconds: i64, nanos: i32) -> JsonValue {
    if expression.is_empty() {
        return json!({"kind":"value","allowed":true});
    }
    let ast = match env.compile(expression) {
        Ok(ast) => ast,
        Err(error) => return json!({"kind":"error","error":error.to_string()}),
    };
    let program = match env.program(&ast) {
        Ok(program) => program,
        Err(error) => return json!({"kind":"error","error":error.to_string()}),
    };
    let mut activation = MapActivation::new();
    activation.insert(
        "request.time",
        Value::Timestamp(Timestamp::new(seconds, nanos)),
    );
    match program.eval(&activation) {
        Value::Error(error) => json!({"kind":"error","error":error.to_string()}),
        Value::Bool(allowed) => json!({"kind":"value","allowed":allowed}),
        // Source itself accepts successfully evaluated non-bool results; runtime errors remain errors.
        _ => json!({"kind":"value","allowed":true}),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut env = Env::with_standard_library().with_extension(ext::string_extension());
    for name in [
        "resource.environment_id",
        "resource.database",
        "resource.schema_name",
        "resource.table_name",
    ] {
        env = env.with_variable(name, CelType::String);
    }
    env = env.with_variable("request.time", CelType::Timestamp);
    for line in io::stdin().lock().lines() {
        let value: JsonValue = serde_json::from_str(&line?)?;
        let result = evaluate(
            &env,
            value["expression"].as_str().unwrap(),
            value["seconds"].as_i64().unwrap(),
            value["nanos"].as_i64().unwrap() as i32,
        );
        println!("{result}");
    }
    Ok(())
}
