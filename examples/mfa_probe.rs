use bytebase_rust::auth::{
    mfa_credentials::{MfaCredentials, verify_otp},
    principal::Principal,
};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead},
    time::{Duration, UNIX_EPOCH},
};
use tokio_postgres::NoTls;

fn result_user(user: Principal) -> Value {
    json!({"id":user.id,"email":user.email,"name":user.name,"type":user.kind,"deleted":user.deleted,"phone":user.phone,"profile":user.profile,"mfa":user.mfa,"created_us":match user.created_at.duration_since(UNIX_EPOCH){Ok(d)=>d.as_micros() as i64,Err(e)=>-(e.duration().as_micros() as i64)}})
}
async fn complete(v: &Value, pool: &Pool) -> Value {
    match MfaCredentials::new(pool.clone())
        .complete(
            v["token"].as_str().unwrap_or(""),
            b"synthetic-mfa-secret",
            v["otp"].as_str(),
            v["recovery"].as_str(),
        )
        .await
    {
        Ok((user, method)) => json!({"user":result_user(user),"method":method.name()}),
        Err(error) => json!({"code":error.code.as_str(),"error":error.message}),
    }
}
async fn run(v: Value, pool: &Pool) -> Result<Value, Box<dyn std::error::Error>> {
    match v["op"].as_str().unwrap() {
        "otp" => Ok(
            json!({"valid":verify_otp(v["code"].as_str().unwrap(),v["secret"].as_str().unwrap(),v["unix_seconds"].as_i64().unwrap())}),
        ),
        "complete" => Ok(complete(&v, pool).await),
        "race" => {
            let mut client = pool.get().await?;
            let tx = client.transaction().await?;
            tx.query_one(
                "SELECT id FROM principal WHERE email='a@example.com' FOR UPDATE",
                &[],
            )
            .await?;
            let pid: i32 = tx.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let pool = pool.clone();
                let v = v.clone();
                tasks.push(tokio::spawn(async move { complete(&v, &pool).await }));
            }
            let until = std::time::Instant::now() + Duration::from_secs(5);
            let mut observed = false;
            while std::time::Instant::now() < until {
                tx.execute("SELECT pg_stat_clear_snapshot()", &[]).await?;
                let n: i64 = tx
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>$1 AND wait_event_type='Lock' AND query ~* 'update[[:space:]]+principal'",
                        &[&pid],
                    )
                    .await?
                    .get(0);
                if n == 2 {
                    observed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if !observed {
                return Err("two recovery writes did not reach row lock".into());
            }
            tx.commit().await?;
            let mut values = Vec::new();
            for task in tasks {
                values.push(task.await?);
            }
            Ok(json!({"lock_observed":true,"blocked_recovery_writes":2,"results":values}))
        }
        other => Err(format!("unknown operation {other}").into()),
    }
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
        println!("{}", serde_json::to_string(&result)?);
    }
    pool.close();
    Ok(())
}
