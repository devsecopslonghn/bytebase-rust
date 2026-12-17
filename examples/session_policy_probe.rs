//! Cold-policy differential adapter; public-key injection is test configuration, never request input in the server.
use bytebase_rust::auth::session_policy::*;
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead},
    time::{Duration, UNIX_EPOCH},
};
use tokio_postgres::NoTls;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pem = std::fs::read_to_string(std::env::var("TEST_LICENSE_PUBLIC_KEY")?)?;
    let verifier = LicenseVerifier::from_public_key_pem(&pem)?;
    let cfg = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(cfg, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(10)))
        .build()?;
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line?)?;
        let workspace = v["workspace"].as_str().unwrap_or("ws-a");
        let now = now_seconds();
        let policy = SessionPolicy::new(pool.clone(), verifier.clone());
        let effective = policy.effective(workspace, now).await;
        let durations = policy.durations(workspace, now).await;
        let profile_tokens = v["token"].as_str().unwrap_or("synthetic.token");
        let origin = v["origin"].as_str().unwrap_or("http://example.com");
        let clock = UNIX_EPOCH + Duration::from_nanos(v["now_ns"].as_u64().unwrap());
        let result = json!({"subscription":effective,"durations":durations,
            "features":{"control":effective.feature_enabled(TOKEN_DURATION_FEATURE),"password":effective.feature_enabled(PASSWORD_FEATURE),"iam":effective.feature_enabled("FEATURE_IAM")},
            "access_cookie":access_cookie(origin,profile_tokens,clock,durations.refresh_ns),
            "refresh_cookie":refresh_cookie(origin,profile_tokens,v["cookie_duration_ns"].as_i64().unwrap_or(durations.refresh_ns))});
        println!("{result}");
    }
    pool.close();
    Ok(())
}
