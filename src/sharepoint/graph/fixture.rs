use super::*;
use serde_json::json;

pub(super) struct Clock {
    pub(super) waits: Mutex<Vec<u64>>,
    instant: Instant,
}
impl Clock {
    pub(super) fn now(&self) -> Instant {
        self.instant
    }
}

fn config(secret: &str) -> Config {
    Config {
        tenant_id: "fixture".into(),
        client_id: "example".into(),
        client_secret: secret.into(),
    }
}

#[test]
fn credentials_are_scoped_and_rotation_replaces_the_client() {
    let cache = Clients::default();
    let original = cache.get(config("one")).unwrap();
    assert!(Arc::ptr_eq(&original, &cache.get(config("one")).unwrap()));
    assert!(!Arc::ptr_eq(&original, &cache.get(config("two")).unwrap()));
    assert!(!Arc::ptr_eq(&original, &cache.get(config("one")).unwrap()));
    assert!(cache.get(config("")).is_err());
    let mut invalid = config("two");
    invalid.tenant_id = "../other".into();
    assert!(cache.get(invalid).is_err());
}

#[tokio::test]
#[ignore = "requires benchmarks/verify_sharepoint_graph.py loopback fixture"]
async fn compare() {
    let root = std::path::PathBuf::from(std::env::var_os("GRAPH_FIXTURE").unwrap());
    let cases: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(root.join("cases.json")).unwrap()).unwrap();
    let port = std::env::var("GRAPH_PORT").unwrap().parse::<u16>().unwrap();
    let mut outputs = vec![];
    for (index, case) in cases.iter().enumerate() {
        let mut client = Client::new(config("synthetic")).unwrap();
        client.graph = format!("http://127.0.0.1:{port}/{index}");
        client.authority = client.graph.clone();
        let start = Instant::now();
        client.fixture = Some(Clock {
            waits: Default::default(),
            instant: start,
        });
        let mut results = vec![];
        for step in case["steps"].as_array().unwrap() {
            client.fixture.as_mut().unwrap().instant =
                start + Duration::from_secs(step["seconds"].as_u64().unwrap());
            let url = step["url"].as_str().unwrap();
            let result = if step["recent"] == true {
                client.resolve_recent(url).await
            } else {
                client.resolve(url).await
            };
            let value = match result {
                Ok(loc) => json!(loc),
                Err(e) => json!(e),
            };
            results.push(value);
        }
        let waits = client.fixture.take().unwrap().waits.into_inner().unwrap();
        outputs.push(json!({"results":results,"waits":waits}));
    }
    std::fs::write(
        root.join("rust.json"),
        serde_json::to_vec(&outputs).unwrap(),
    )
    .unwrap();
}
