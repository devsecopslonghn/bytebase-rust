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
    parse_endpoint(&response.bytes().await.ok()?)
}

// Go decodes into a struct in wire order. A JSON map would sort case
// variants and discard earlier values (including type errors).
fn parse_endpoint(bytes: &[u8]) -> Option<String> {
    use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
    struct Endpoint;
    impl<'de> Visitor<'de> for Endpoint {
        type Value = String;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an OpenID configuration object or null")
        }

        fn visit_unit<E>(self) -> Result<String, E> {
            Ok(String::new())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<String, A::Error> {
            let mut endpoint = String::new();
            while let Some(key) = map.next_key::<String>()? {
                if key.eq_ignore_ascii_case("authorization_endpoint") {
                    if let Some(value) = map.next_value::<Option<String>>()? {
                        endpoint = value;
                    }
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(endpoint)
        }
    }
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let endpoint = input.deserialize_any(Endpoint).ok()?;
    input.end().ok()?;
    Some(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_fields_follow_wire_order_without_discarding_errors() {
        let body=br#"{"authorization_endpoint":"first","AUTHORIZATION_ENDPOINT":"second","authorization_endpoint":null}"#;
        assert_eq!(parse_endpoint(body).as_deref(), Some("second"));
        assert_eq!(
            parse_endpoint(br#"{"extra":[1,{"url":true}]}"#).as_deref(),
            Some("")
        );
        assert_eq!(parse_endpoint(b"null").as_deref(), Some(""));
        for invalid in [
            r#"{"authorization_endpoint":false,"authorization_endpoint":"later"}"#,
            "{}{}",
            "[]",
            "42",
            "{",
        ] {
            assert!(parse_endpoint(invalid.as_bytes()).is_none());
        }
    }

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
