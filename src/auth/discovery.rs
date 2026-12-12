//! Issuer metadata for the unauthenticated login page. Failures suppress only the endpoint.
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, LazyLock, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::sync::OnceCell;

#[derive(Clone, Eq, PartialEq, Hash)]
struct Key {
    issuer: String,
    skip_tls_verify: bool,
}

type Flight = OnceCell<Option<String>>;
type Entries = VecDeque<(Key, Instant, Option<String>)>;

#[derive(Default)]
struct Cache {
    successes: Entries,
    failures: Entries,
    pending: HashMap<Key, Weak<Flight>>,
}

impl Cache {
    fn get(&mut self, key: &Key, now: Instant) -> Option<Option<String>> {
        for entries in [&mut self.successes, &mut self.failures] {
            if let Some(i) = entries.iter().position(|entry| &entry.0 == key) {
                let entry = entries.remove(i).unwrap();
                if entry.1 > now {
                    let result = entry.2.clone();
                    entries.push_back(entry);
                    return Some(result);
                }
            }
        }
        None
    }

    fn insert(&mut self, key: Key, endpoint: Option<String>, now: Instant) {
        let (entries, seconds) = if endpoint.is_some() {
            (&mut self.successes, 300)
        } else {
            (&mut self.failures, 60)
        };
        if entries.len() == 128 {
            entries.pop_front();
        }
        entries.push_back((key, now + Duration::from_secs(seconds), endpoint));
    }
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Mutex::default);

pub(super) async fn endpoint(issuer: String, skip_tls_verify: bool) -> Option<String> {
    let key = Key {
        issuer,
        skip_tls_verify,
    };
    let flight = {
        let mut cache = CACHE.lock().unwrap();
        if let Some(value) = cache.get(&key, Instant::now()) {
            return value;
        }
        cache.pending.retain(|_, weak| weak.strong_count() > 0);
        if let Some(flight) = cache.pending.get(&key).and_then(Weak::upgrade) {
            flight
        } else {
            let flight = Arc::new(OnceCell::new());
            cache.pending.insert(key.clone(), Arc::downgrade(&flight));
            flight
        }
    };
    flight
        .get_or_init(|| async {
            let result = fetch(&key).await;
            if result.is_none() {
                eprintln!("failed to fetch OpenID configuration");
            }
            let mut cache = CACHE.lock().unwrap();
            cache.pending.remove(&key);
            cache.insert(key, result.clone(), Instant::now());
            result
        })
        .await
        .clone()
}

async fn fetch(key: &Key) -> Option<String> {
    let base = key.issuer.strip_suffix('/').unwrap_or(&key.issuer);
    let response = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .danger_accept_invalid_certs(key.skip_tls_verify)
        .build()
        .ok()?
        .get(format!("{base}/.well-known/openid-configuration"))
        .header("Content-Type", "application/json")
        .send()
        .await
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let doc: serde_json::Value = serde_json::from_slice(&response.bytes().await.ok()?).ok()?;
    if doc.is_null() {
        return Some(String::new());
    }
    let mut endpoint = String::new();
    for (field, value) in doc.as_object()? {
        if field.eq_ignore_ascii_case("authorization_endpoint") && !value.is_null() {
            endpoint = value.as_str()?.to_owned();
        }
    }
    Some(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_ttls_and_lru_limits() {
        let key = |i: usize| Key {
            issuer: i.to_string(),
            skip_tls_verify: false,
        };
        let mut cache = Cache::default();
        let now = Instant::now();
        for i in 0..128 {
            cache.insert(key(i), Some(String::new()), now);
            cache.insert(key(i + 200), None, now);
        }
        assert_eq!(cache.get(&key(0), now), Some(Some(String::new())));
        cache.insert(key(128), Some("new".into()), now);
        assert_eq!(cache.get(&key(1), now), None);
        assert_eq!(cache.get(&key(200), now), Some(None));
        assert_eq!(cache.get(&key(200), now + Duration::from_secs(60)), None);
        assert!(cache.get(&key(0), now + Duration::from_secs(299)).is_some());
        assert_eq!(cache.get(&key(0), now + Duration::from_secs(300)), None);
    }
}
