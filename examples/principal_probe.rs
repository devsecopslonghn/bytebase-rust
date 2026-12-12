//! Development adapter; never exposed as an unauthenticated account lookup endpoint.
use bytebase_rust::{auth::principal::PrincipalResolver, store::metadata_json};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{self, BufRead},
    time::{Duration, UNIX_EPOCH},
};
use tokio_postgres::NoTls;
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cfg = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(cfg, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(10)))
        .create_timeout(Some(Duration::from_secs(5)))
        .build()?;
    let resolver = PrincipalResolver::new(pool.clone());
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line?)?;
        let result = if v["op"] == "metadata" {
            match metadata_json::decode(v["type"].as_str().unwrap(), v["json"].as_str().unwrap()) {
                Ok(message) => json!({"message":serde_json::to_value(message)?}),
                Err(e) => json!({"error":e.to_string()}),
            }
        } else {
            match resolver
                .resolve(
                    v["subject"].as_str().unwrap(),
                    v["workspace"].as_str().unwrap(),
                    v["saas"].as_bool().unwrap(),
                )
                .await
            {
                Ok(p) => {
                    let created = match p.created_at.duration_since(UNIX_EPOCH) {
                        Ok(d) => d.as_micros() as i64,
                        Err(e) => -(e.duration().as_micros() as i64),
                    };
                    json!({"id":p.id,"email":p.email,"name":p.name,"type":p.kind,"phone":p.phone,"password_hash":p.password_hash,"deleted":p.deleted,"profile":p.profile,"mfa":p.mfa,"created_us":created})
                }
                Err(e) => json!({"error":e.to_string()}),
            }
        };
        println!("{result}");
    }
    pool.close();
    Ok(())
}
