//! Offline comparison of workload identity policies against the Go package.
use bytebase_rust::auth::wif::{match_subject, validate_audience, validate_subject_pattern};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Case {
    subject: String,
    pattern: String,
    payload: Value,
    audience: Vec<String>,
    allowed: Vec<String>,
}
fn main() -> serde_json::Result<()> {
    let cases: Vec<Case> = serde_json::from_reader(std::io::stdin().lock())?;
    for c in cases {
        println!(
            "{}",
            json!([
                validate_subject_pattern(&c.pattern)
                    .err()
                    .unwrap_or_default(),
                match_subject(&c.subject, &c.pattern, &c.payload),
                validate_audience(&c.audience, &c.allowed)
            ])
        );
    }
    Ok(())
}
