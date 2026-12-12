use bytebase_rust::store::workspaces::WorkspaceStore;
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead},
    time::Duration,
};
use tokio_postgres::NoTls;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(10)))
        .build()?;
    let store = WorkspaceStore::new(pool.clone());
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line?)?;
        let workspace = v["workspace"].as_str();
        let email = v["email"].as_str().unwrap();
        let all = v["include_all_users"].as_bool().unwrap_or(false);
        let result = if v["op"] == "find" {
            store
                .find(workspace, email, all)
                .await
                .map(|ws| json!({"workspace":ws}))
        } else {
            store
                .list(workspace, email, all)
                .await
                .map(|ws| json!({"workspaces":ws}))
        };
        let value = match result {
            Ok(v) => v,
            Err(error) => json!({"error":error}),
        };
        println!("{value}");
    }
    pool.close();
    Ok(())
}
