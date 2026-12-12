//! Disposable-database adapter for differential tests, not an application endpoint.
use bytebase_rust::store::web_refresh_tokens::{StoreError, WebRefreshToken, WebRefreshTokens};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{self, BufRead},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinSet;
use tokio_postgres::NoTls;

fn micros(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_micros() as i64,
        Err(e) => -(e.duration().as_micros() as i64),
    }
}
fn record(record: Option<WebRefreshToken>) -> Value {
    record.map_or(Value::Null,|r| json!({"hash":r.token_hash,"email":r.user_email,"expires_us":micros(r.expires_at),"created_us":micros(r.created_at)}))
}
fn error(error: StoreError) -> Value {
    match error {
        StoreError::Database { source, .. } => {
            json!({"error":source.code().map(|c| c.code()).unwrap_or("connection")})
        }
        _ => json!({"error":"pool"}),
    }
}
async fn race(pool: &Pool, store: &WebRefreshTokens, hash: &str) -> Result<Value, Box<dyn Error>> {
    let mut locker = pool.get().await?;
    let tx = locker.transaction().await?;
    tx.query_one(
        "SELECT token_hash FROM web_refresh_token WHERE token_hash=$1 FOR UPDATE",
        &[&hash],
    )
    .await?;
    let pid: i32 = tx.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
    let mut tasks = JoinSet::new();
    for _ in 0..16 {
        let store = store.clone();
        let hash = hash.to_owned();
        tasks.spawn(async move { store.consume(&hash).await });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        tx.execute("SELECT pg_stat_clear_snapshot()", &[]).await?;
        let blocked: i64 = tx
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))",
                &[&pid],
            )
            .await?
            .get(0);
        if blocked > 0 {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("no consumer reached row lock".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tx.commit().await?;
    let mut winners = vec![];
    let mut misses = 0;
    while let Some(result) = tasks.join_next().await {
        match result?? {
            Some(token) => winners.push(record(Some(token))),
            None => misses += 1,
        }
    }
    Ok(json!({"winners":winners,"misses":misses,"lock_observed":true}))
}
async fn boundary(pool: &Pool) -> Result<Value, Box<dyn Error>> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    tx.execute("INSERT INTO web_refresh_token (token_hash,user_email,expires_at) VALUES ('boundary-before','a@example.com',NOW()-INTERVAL '1 microsecond'),('boundary-exact','a@example.com',NOW()),('boundary-after','a@example.com',NOW()+INTERVAL '1 microsecond')",&[]).await?;
    let count = WebRefreshTokens::delete_expired_on(&*tx).await?;
    let rows=tx.query("SELECT token_hash FROM web_refresh_token WHERE token_hash LIKE 'boundary-%' ORDER BY token_hash",&[]).await?;
    let remaining: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
    tx.rollback().await?;
    Ok(json!({"count":count,"remaining":remaining}))
}
async fn run(v: &Value, pool: &Pool, store: &WebRefreshTokens) -> Value {
    let text = |key: &str| v[key].as_str().unwrap_or("");
    let result = match text("op") {
        "create" => {
            let us = v["expires_us"].as_i64().unwrap();
            let duration = Duration::from_micros(us.unsigned_abs());
            let expiry = if us >= 0 {
                UNIX_EPOCH + duration
            } else {
                UNIX_EPOCH - duration
            };
            store
                .create(text("hash"), text("email"), expiry)
                .await
                .map(|_| json!({"ok":true}))
        }
        "get" => store.get(text("hash")).await.map(record),
        "consume" => store.consume(text("hash")).await.map(record),
        "delete" => store.delete(text("hash")).await.map(|_| json!({"ok":true})),
        "delete_user" => store
            .delete_by_user(text("email"))
            .await
            .map(|_| json!({"ok":true})),
        "cleanup" => store
            .delete_expired()
            .await
            .map(|count| json!({"count":count})),
        "boundary" => return boundary(pool).await.unwrap(),
        "race" => return race(pool, store, text("hash")).await.unwrap(),
        _ => panic!("unknown test operation"),
    };
    result.unwrap_or_else(error)
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config: tokio_postgres::Config = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(10)))
        .create_timeout(Some(Duration::from_secs(5)))
        .build()?;
    let store = WebRefreshTokens::new(pool.clone());
    for line in io::stdin().lock().lines() {
        let input: Value = serde_json::from_str(&line?)?;
        println!("{}", run(&input, &pool, &store).await);
    }
    pool.close();
    Ok(())
}
