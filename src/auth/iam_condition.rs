use bytebase_cel::{CelType, Env, MapActivation, Timestamp, Value, ext};
use std::{
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};

const RESOURCE_ATTRIBUTES: [&str; 4] = [
    "resource.environment_id",
    "resource.database",
    "resource.schema_name",
    "resource.table_name",
];
static ENV: LazyLock<Env> = LazyLock::new(|| {
    let mut env = Env::with_standard_library().with_extension(ext::string_extension());
    for name in RESOURCE_ATTRIBUTES {
        env = env.with_variable(name, CelType::String);
    }
    env.with_variable("request.time", CelType::Timestamp)
});

pub(super) fn validate(expression: &str) -> Result<(), String> {
    if expression.chars().take(1_048_577).count() > 1_048_576 {
        return Err("expression exceeds source code point limit".into());
    }
    let ast = ENV.compile(expression).map_err(|e| e.to_string())?;
    ENV.program(&ast).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn evaluate_at(expression: &str, seconds: i64, nanos: i32) -> Result<bool, String> {
    if expression.is_empty() {
        return Ok(true);
    }
    if expression.chars().take(1_048_577).count() > 1_048_576 {
        return Err("expression exceeds source code point limit".into());
    }
    let expression = expression.to_owned();
    std::thread::Builder::new()
        .name("bytebase-cel".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || evaluate_checked(&expression, seconds, nanos))
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|_| "CEL evaluation thread panicked".to_owned())?
}

fn evaluate_checked(expression: &str, seconds: i64, nanos: i32) -> Result<bool, String> {
    let ast = ENV.compile(expression).map_err(|e| e.to_string())?;
    let program = ENV.program(&ast).map_err(|e| e.to_string())?;
    let mut activation = MapActivation::new();
    for name in RESOURCE_ATTRIBUTES {
        activation.insert(name, Value::unknown(name));
    }
    activation.insert(
        "request.time",
        Value::Timestamp(Timestamp::local(seconds, nanos)),
    );
    match program.eval(&activation) {
        Value::Error(error) => Err(error.to_string()),
        Value::Bool(allowed) => Ok(allowed),
        // Source accepts successful non-bool/residual results after checked partial evaluation.
        _ => Ok(true),
    }
}

pub fn evaluate(expression: &str, time: SystemTime) -> Result<bool, String> {
    let (seconds, nanos) = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos() as i32),
        Err(error) => {
            let d = error.duration();
            if d.subsec_nanos() == 0 {
                (-(d.as_secs() as i64), 0)
            } else {
                (
                    -(d.as_secs() as i64) - 1,
                    1_000_000_000 - d.subsec_nanos() as i32,
                )
            }
        }
    };
    evaluate_at(expression, seconds, nanos)
}
