use bytebase_rust::store::{projects::ProjectQuery, request::RequestDb};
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
    let db = RequestDb::new(pool.clone(), None);
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line?)?;
        let text = |key: &str| v[key].as_str().unwrap_or_default();
        let query = ProjectQuery::new(
            "ws-a",
            v["pageSize"].as_i64().unwrap_or_default() as i32,
            text("pageToken"),
            v["showDeleted"].as_bool().unwrap_or_default(),
            text("filter"),
            text("orderBy"),
        );
        let value = match query {
            Err(message) => json!({"code":"invalid_argument","message":message}),
            Ok(q) => match q.execute(&db).await {
                Err(error) => json!({"code":"internal","message":error.to_string()}),
                Ok(page) => {
                    let mut body = json!({});
                    if !page.projects.is_empty() {
                        body["projects"] = json!(
                            page.projects
                                .into_iter()
                                .map(|p| p.public_fields())
                                .collect::<Result<Vec<_>, _>>()?
                        );
                    }
                    if !page.next_page_token.is_empty() {
                        body["nextPageToken"] = json!(page.next_page_token);
                    }
                    body
                }
            },
        };
        println!("{value}");
    }
    Ok(())
}
