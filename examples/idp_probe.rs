use bytebase_rust::store::{
    identity_provider::{IdentityProviders, Patch, Provider},
    metadata_json,
    request::Error,
};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::io::{self, BufRead};
use tokio_postgres::NoTls;

fn output(p: Provider) -> Value {
    json!({"id":p.resource_id,"workspace":p.workspace,"title":p.title,"domain":p.domain,"kind":p.kind,"config":p.config})
}
async fn run(db: &IdentityProviders, v: Value) -> Result<Value, Error> {
    let id = v["id"].as_str().unwrap_or_default();
    let workspace = v["workspace"].as_str();
    let text = |key: &str| v[key].as_str().map(str::to_owned);
    let config = v.get("config").filter(|v| !v.is_null()).map(|v| {
        metadata_json::decode("bytebase.store.IdentityProviderConfig", &v.to_string()).unwrap()
    });
    Ok(match v["op"].as_str().unwrap() {
        "create" => output(
            db.create(Provider {
                resource_id: id.into(),
                workspace: workspace.unwrap_or_default().into(),
                title: text("title").unwrap_or_default(),
                domain: text("domain").unwrap_or_default(),
                kind: text("kind").unwrap(),
                config,
            })
            .await?,
        ),
        "update" => output(
            db.update(
                id,
                Patch {
                    title: text("title"),
                    domain: text("domain"),
                    config,
                },
            )
            .await?,
        ),
        "delete" => {
            db.delete(id).await?;
            Value::Null
        }
        "get" => db.by_id(id).await?.map(output).unwrap_or_default(),
        "list" => Value::Array(
            db.list(workspace, v["id"].as_str())
                .await?
                .into_iter()
                .map(output)
                .collect(),
        ),
        "login" => Value::Array(
            db.login_providers(workspace.unwrap_or_default(), v["saas"] == true)
                .await?
                .into_iter()
                .map(|p| json!(p.resource_id))
                .collect(),
        ),
        _ => panic!("invalid operation"),
    })
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()?;
    let db = IdentityProviders::new(pool.clone());
    for line in io::stdin().lock().lines() {
        let result = run(&db, serde_json::from_str(&line?)?)
            .await
            .unwrap_or_else(|e| json!({"error":e.to_string()}));
        println!("{result}");
    }
    pool.close();
    Ok(())
}
