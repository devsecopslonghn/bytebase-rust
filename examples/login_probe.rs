use bytebase_rust::auth::{login::LoginContext, service::AuthService, session_policy::LicenseMode};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::io::{self, BufRead};
use tokio_postgres::NoTls;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()?;
    let service = AuthService::load(pool.clone(), false, LicenseMode::Development).await?;
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line?)?;
        if v["method"] == "GetAuthenticationInfo" {
            let workspace = v["request"]["workspace"].as_str().unwrap_or_default();
            let mut calls = tokio::task::JoinSet::new();
            for _ in 0..v["calls"].as_u64().unwrap_or(1) {
                let service = service.clone();
                let workspace = workspace.to_owned();
                calls.spawn(async move {
                    match service.authentication_info(&workspace).await {
                        Ok(info) => json!({"status":200,"body":info,"cookies":[]}),
                        Err(e) => json!({"status":e.code.http_status().as_u16(),"body":{"code":e.code.as_str(),"message":e.message},"cookies":[]}),
                    }
                });
            }
            let results = calls.join_all().await;
            assert!(results.iter().all(|r| r == &results[0]));
            println!("{}", results[0]);
            continue;
        }
        let ctx = LoginContext {
            workspace: "",
            caller_ip: "127.0.0.1",
            user_agent: "migration-fixture",
            origin: v["origin"].as_str().unwrap_or_default(),
        };
        let result = service
            .local_login(ctx, serde_json::from_value(v["request"].clone())?)
            .await;
        let output = match result {
            Ok(session) => json!({"status":200,"body":session.response,"cookies":session.cookies}),
            Err(e) => {
                json!({"status":e.code.http_status().as_u16(),"body":{"code":e.code.as_str(),"message":e.message},"cookies":[]})
            }
        };
        println!("{output}");
    }
    pool.close();
    Ok(())
}
