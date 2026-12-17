use bytebase_rust::store::{
    metadata_json,
    workspace_creation::{AdditionalSetting, CreateWorkspace, WorkspaceCreator},
};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead},
    time::{Duration, Instant},
};
use tokio_postgres::NoTls;

fn input(v: &Value) -> CreateWorkspace {
    let payload = v
        .get("payload")
        .filter(|v| !v.is_null())
        .map(|v| metadata_json::decode("bytebase.store.WorkspacePayload", &v.to_string()).unwrap());
    let settings = v["additional"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let payload = s["message"]
                .as_str()
                .filter(|v| !v.is_empty())
                .map(|message| {
                    if s["invalid_timestamp"] == true {
                        let mut value = metadata_json::decode(
                            "google.protobuf.Timestamp",
                            "\"1970-01-01T00:00:00Z\"",
                        )
                        .unwrap();
                        value.set_field_by_name("seconds", prost_reflect::Value::I64(253402300800));
                        value
                    } else {
                        metadata_json::decode(message, &s["payload"].to_string()).unwrap()
                    }
                });
            AdditionalSetting {
                name: s["name"].as_i64().unwrap() as i32,
                payload,
            }
        })
        .collect();
    CreateWorkspace {
        resource_id: v["id"].as_str().unwrap().into(),
        payload,
        additional_settings: settings,
    }
}
async fn run(v: Value, pool: &Pool) -> Result<Value, Box<dyn std::error::Error>> {
    let creator = WorkspaceCreator::new(pool.clone());
    let request = input(&v);
    let admin = v["admin"].as_str().unwrap_or("a@example.com");
    if v["op"] != "race" {
        return Ok(match creator.create(request, admin).await {
            Ok(workspace) => json!({"workspace":workspace}),
            Err(error) => json!({"error":error.to_string()}),
        });
    }
    let mut guard = pool.get().await?;
    let tx = guard.transaction().await?;
    tx.execute("SELECT pg_advisory_xact_lock(771234,556677)", &[])
        .await?;
    let pid: i32 = tx.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let creator = creator.clone();
        let request = request.clone();
        let admin = admin.to_owned();
        tasks.push(tokio::spawn(async move {
            creator.create(request, &admin).await
        }));
    }
    let until = Instant::now() + Duration::from_secs(5);
    let mut observed = false;
    while Instant::now() < until {
        tx.execute("SELECT pg_stat_clear_snapshot()", &[]).await?;
        let n:i64=tx.query_one("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>$1 AND wait_event_type='Lock' AND query ~* 'insert[[:space:]]+into[[:space:]]+workspace'",&[&pid]).await?.get(0);
        if n == 2 {
            observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !observed {
        return Err("two workspace inserts did not reach observed gate".into());
    }
    tx.commit().await?;
    let mut successes = 0;
    let mut errors = Vec::new();
    for task in tasks {
        match task.await? {
            Ok(_) => successes += 1,
            Err(error) => errors.push(error.to_string()),
        }
    }
    errors.sort();
    Ok(json!({"successes":successes,"errors":errors,"blocked_creators":2,"lock_observed":true}))
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()?;
    for line in io::stdin().lock().lines() {
        let v = serde_json::from_str(&line?)?;
        let result = match run(v, &pool).await {
            Ok(v) => v,
            Err(e) => json!({"error":e.to_string()}),
        };
        println!("{result}");
    }
    pool.close();
    Ok(())
}
