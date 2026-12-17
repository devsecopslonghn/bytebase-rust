//! Differential adapter for the actual IAM binding evaluator.
use bytebase_rust::auth::iam_condition;
use serde_json::{Value, json};
use std::io::{self, BufRead};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line?)?;
        let result = iam_condition::evaluate_at(
            v["expression"].as_str().unwrap(),
            v["seconds"].as_i64().unwrap(),
            v["nanos"].as_i64().unwrap() as i32,
        );
        let value = match result {
            Ok(allowed) => json!({"kind":"value","allowed":allowed}),
            Err(error) => json!({"kind":"error","error":error}),
        };
        println!("{value}");
    }
    Ok(())
}
