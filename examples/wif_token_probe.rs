//! Verify synthetic compact JWTs with an offline public key set.
use bytebase_rust::auth::wif::WorkloadToken;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Case {
    token: String,
    keys: Vec<Value>,
    issuer: String,
    allowed: Vec<String>,
    pattern: String,
    now: i64,
}
fn main() -> serde_json::Result<()> {
    let cases: Vec<Case> = serde_json::from_reader(std::io::stdin().lock())?;
    for c in cases {
        let result = WorkloadToken::parse(&c.token)
            .and_then(|t| t.verify(&c.keys, &c.issuer, &c.allowed, &c.pattern, c.now));
        let output = match result {
            Ok(actor) => json!([actor.iss, actor.sub]),
            Err(_) => Value::Null,
        };
        println!("{output}");
    }
    Ok(())
}
