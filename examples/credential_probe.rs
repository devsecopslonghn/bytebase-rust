use base64::{Engine, engine::general_purpose::STANDARD};
use bytebase_rust::{
    auth::password_credentials::{self, PasswordCredentials},
    store::{
        login_attempts::{AttemptKind, LoginAttempts},
        request::RequestDb,
    },
};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead},
    time::{Duration, UNIX_EPOCH},
};
use tokio_postgres::NoTls;

fn bytes(v: &Value) -> Vec<u8> {
    v["password_b64"]
        .as_str()
        .map(|s| STANDARD.decode(s).unwrap())
        .unwrap_or_else(|| v["password"].as_str().unwrap_or("").as_bytes().to_vec())
}
async fn run(v: Value, pool: &Pool) -> Result<Value, String> {
    let kind = AttemptKind(v["kind"].as_i64().unwrap_or(1) as i32);
    let identity = v["identity"].as_str().unwrap_or("");
    let attempts = LoginAttempts::new(pool.clone(), None);
    let maximum = v["maximum"].as_i64().unwrap_or(5) as i32;
    let window = v["window_ns"].as_i64().unwrap_or(600_000_000_000);
    match v["op"].as_str().unwrap() {
        "normalize"=>Ok(json!({"email":password_credentials::normalize_email(v["email"].as_str().unwrap()),"valid":password_credentials::valid_email(&password_credentials::normalize_email(v["email"].as_str().unwrap()))})),
        "bcrypt"=>Ok(json!({"valid":password_credentials::verify_password(&bytes(&v),v["hash"].as_str().unwrap())})),
        "hash"=>match password_credentials::hash_password(&bytes(&v)) {Ok(hash)=>Ok(json!({"hash":hash})),Err(_)=>Ok(json!({"hash_error":true}))},
        "claim"=>attempts.claim(identity,kind,maximum,window).await.map(|granted|json!({"granted":granted})).map_err(|e|e.to_string()),
        "clear"=>attempts.clear(identity,kind).await.map(|_|json!({"ok":true})).map_err(|e|e.to_string()),
        "purge"=>attempts.delete_stale(v["retention_ns"].as_i64().unwrap()).await.map(|deleted|json!({"deleted":deleted})).map_err(|e|e.to_string()),
        "password"=>match PasswordCredentials::new(pool.clone()).verify(v["email"].as_str().unwrap(),&bytes(&v)).await {
            Ok(u)=>Ok(json!({"user":{"id":u.id,"email":u.email,"name":u.name,"type":u.kind,"deleted":u.deleted,"phone":u.phone,"profile":u.profile,"mfa":u.mfa,"created_us":match u.created_at.duration_since(UNIX_EPOCH){Ok(d)=>d.as_micros() as i64,Err(e)=>-(e.duration().as_micros() as i64)}}})),
            Err(error)=>Ok(json!({"code":error.code.as_str(),"error":error.message})),
        },
        "race"=>{
            let mut lock=if v["lock"].as_bool().unwrap_or(false) {Some(pool.get().await.map_err(|e|e.to_string())?)} else {None};
            let transaction=if let Some(ref mut client)=lock {let tx=client.transaction().await.map_err(|e|e.to_string())?;tx.query_one("SELECT identity FROM login_attempt WHERE identity=$1 AND kind=$2 FOR UPDATE",&[&identity,&kind.name()]).await.map_err(|e|e.to_string())?;Some(tx)} else {None};
            let count=v["count"].as_u64().unwrap_or(20);let mut tasks=Vec::new();
            for _ in 0..count {let attempts=attempts.clone();let identity=identity.to_owned();tasks.push(tokio::spawn(async move{attempts.claim(&identity,kind,maximum,window).await}));}
            let mut observed=false;
            if let Some(tx)=transaction {
                let pid:i32=tx.query_one("SELECT pg_backend_pid()",&[]).await.map_err(|e|e.to_string())?.get(0);
                let until=std::time::Instant::now()+Duration::from_secs(5);
                while std::time::Instant::now()<until {
                    tx.execute("SELECT pg_stat_clear_snapshot()",&[]).await.map_err(|e|e.to_string())?;
                    let n:i64=tx.query_one("SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))",&[&pid]).await.map_err(|e|e.to_string())?.get(0);
                    if n>0 {observed=true;break;}
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                if !observed {return Err("no claim reached locked row".into());}
                tx.commit().await.map_err(|e|e.to_string())?;
            }
            let mut granted=0;
            for task in tasks {if task.await.map_err(|e|e.to_string())?.map_err(|e|e.to_string())? {granted+=1;}}
            Ok(json!({"granted":granted,"refused":count-granted,"lock_observed":observed}))
        },
        "boundary"=>RequestDb::new(pool.clone(),None).run(move |client|Box::pin(async move {
            let tx=client.transaction().await?;
            tx.execute("DELETE FROM login_attempt WHERE identity='boundary@example.com' AND kind='PASSWORD'",&[]).await?;
            tx.execute("INSERT INTO login_attempt(identity,kind,attempts,last_attempt_at) VALUES ('boundary@example.com','PASSWORD',1,now()-interval '600 seconds')",&[]).await?;
            let exact=LoginAttempts::claim_on(&*tx,"boundary@example.com",AttemptKind::PASSWORD,1,600_000_000_000).await?;
            tx.execute("UPDATE login_attempt SET last_attempt_at=last_attempt_at-interval '1 microsecond' WHERE identity='boundary@example.com' AND kind='PASSWORD'",&[]).await?;
            let expired=LoginAttempts::claim_on(&*tx,"boundary@example.com",AttemptKind::PASSWORD,1,600_000_000_000).await?;
            tx.rollback().await?;
            Ok(json!({"exact":exact,"expired":expired}))
        })).await.map_err(|e|e.to_string()),
        other=>Err(format!("unknown operation {other}")),
    }
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(10)))
        .build()?;
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line?)?;
        let result = run(request, &pool)
            .await
            .unwrap_or_else(|error| json!({"error":error}));
        println!("{result}");
    }
    pool.close();
    Ok(())
}
