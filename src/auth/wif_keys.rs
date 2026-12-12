//! Workload issuer discovery and signing keys. Never follow a URL from the JWT.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reqwest::{Client, Url};
use serde_json::Value;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const TTL: Duration = Duration::from_secs(900);
type Keys = Arc<[Value]>;
#[derive(Clone)]
struct Entry {
    fetched: Instant,
    keys: Keys,
}

#[derive(Default)]
pub struct KeyCache(Mutex<HashMap<String, Entry>>);

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_documentation()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 224
                && !(ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
        }
        IpAddr::V6(ip) => {
            ip.segments()[0] & 0xe000 == 0x2000 && ip.segments()[..2] != [0x2001, 0xdb8]
        }
    }
}

pub(super) fn remote(raw: &str, label: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|_| format!("invalid {label}"))?;
    if url.scheme() != "https" {
        return Err(format!("{label} must use HTTPS: {raw}"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("{label} must have a host: {raw}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("invalid {label}"));
    }
    if host.trim_end_matches('.') == "localhost"
        || ["127.", "10.", "172.", "192.168."]
            .iter()
            .any(|prefix| host.starts_with(prefix))
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| !public_address(ip))
    {
        return Err(format!("{label} cannot be a private address: {raw}"));
    }
    Ok(url)
}

async fn download(url: Url, label: &str) -> Result<Value, String> {
    let failed = || format!("failed to fetch {label}");
    let host = url.host_str().ok_or_else(failed)?.trim_matches(['[', ']']);
    let port = url.port_or_known_default().ok_or_else(failed)?;
    // Bind this request to the vetted answers. A redirect would require new checks.
    let addresses: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| failed())?
        .collect();
    if addresses.is_empty() || addresses.iter().any(|addr| !public_address(addr.ip())) {
        return Err(failed());
    }
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addresses)
        .build()
        .map_err(|_| failed())?;
    let mut response = client.get(url).send().await.map_err(|_| failed())?;
    if response.status() != 200 {
        return Err(format!(
            "failed to fetch {label}: HTTP {}",
            response.status().as_u16()
        ));
    }
    let mut bytes = Vec::new();
    while let Some(part) = response.chunk().await.map_err(|_| failed())? {
        if bytes.len() + part.len() > 1 << 20 {
            return Err(failed());
        }
        bytes.extend_from_slice(&part);
    }
    serde_json::from_slice(&bytes).map_err(|_| format!("failed to decode {label}"))
}

fn usable(key: &Value) -> bool {
    let len = |field: &str| {
        key[field]
            .as_str()
            .and_then(|s| B64.decode(s).ok())
            .map_or(0, |b| b.len())
    };
    match key["kty"].as_str() {
        Some("RSA") => (256..=512).contains(&len("n")) && (1..=4).contains(&len("e")),
        Some("EC") => key["crv"] == "P-256" && len("x") == 32 && len("y") == 32,
        _ => false,
    }
}

impl KeyCache {
    fn get(&self, key: &str) -> Option<Entry> {
        self.0
            .lock()
            .unwrap()
            .get(key)
            .filter(|e| e.fetched.elapsed() < TTL)
            .cloned()
    }
    fn save(&self, key: String, entry: Entry) {
        let mut cache = self.0.lock().unwrap();
        if cache.len() >= 256 {
            cache.retain(|_, e| e.fetched.elapsed() < TTL);
            if cache.len() >= 256
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, e)| e.fetched)
                    .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(key, entry);
    }
    pub async fn fetch(&self, issuer: &str, direct: &str) -> Result<Keys, String> {
        tokio::time::timeout(
            Duration::from_secs(30),
            self.fetch_with(issuer, direct, download),
        )
        .await
        .map_err(|_| "JWKS request timed out".to_string())?
    }
    async fn fetch_with(
        &self,
        issuer: &str,
        direct: &str,
        get: impl AsyncFn(Url, &'static str) -> Result<Value, String>,
    ) -> Result<Keys, String> {
        remote(issuer, "issuer URL")?;
        let alias = format!("issuer:{issuer}");
        let endpoint = if direct.is_empty() {
            if let Some(entry) = self.get(&alias) {
                return Ok(entry.keys);
            }
            let config = remote(
                &format!("{issuer}/.well-known/openid-configuration"),
                "issuer URL",
            )?;
            let discovery = get(config, "OIDC config").await?;
            discovery["jwks_uri"]
                .as_str()
                .ok_or("missing jwks_uri")?
                .to_owned()
        } else {
            direct.to_owned()
        };
        let url = remote(&endpoint, "JWKS URL")?;
        let key = format!("jwks:{endpoint}");
        let entry = if let Some(cached) = self.get(&key) {
            cached
        } else {
            let mut result = get(url, "JWKS").await?;
            let raw = result["keys"]
                .as_array_mut()
                .ok_or("failed to decode JWKS")?;
            let nonempty = !raw.is_empty();
            raw.retain(usable);
            if nonempty && raw.is_empty() {
                return Err("failed to decode JWKS: no key could be parsed".into());
            }
            let entry = Entry {
                keys: std::mem::take(raw).into(),
                fetched: Instant::now(),
            };
            self.save(key, entry.clone());
            entry
        };
        if direct.is_empty() {
            self.save(alias, entry.clone());
        }
        Ok(entry.keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;

    const ISSUER: &str = "https://issuer.example.com";
    const DIRECT: &str = "https://keys.example.com/shared.json";

    #[tokio::test]
    async fn discovery_aliases_share_keys_without_extending_lifetime() {
        let cache = KeyCache::default();
        let calls = RefCell::new(Vec::new());
        let get = async |url: Url, label: &'static str| {
            calls.borrow_mut().push(url.to_string());
            Ok(if label == "JWKS" {
                json!({"keys":[]})
            } else {
                json!({"jwks_uri":DIRECT})
            })
        };
        for issuer in [ISSUER, ISSUER, "https://second.example.com"] {
            cache.fetch_with(issuer, "", &get).await.unwrap();
        }
        cache.fetch_with(ISSUER, DIRECT, &get).await.unwrap();
        cache.fetch_with(ISSUER, ISSUER, &get).await.unwrap();
        assert_eq!(
            *calls.borrow(),
            vec![
                "https://issuer.example.com/.well-known/openid-configuration",
                DIRECT,
                "https://second.example.com/.well-known/openid-configuration",
                "https://issuer.example.com/"
            ]
        );
        let mut entries = cache.0.lock().unwrap();
        let instant = entries[&format!("jwks:{DIRECT}")].fetched;
        assert_eq!(entries[&format!("issuer:{ISSUER}")].fetched, instant);
        for entry in entries.values_mut() {
            entry.fetched -= TTL;
        }
        drop(entries);
        assert!(cache.get(&format!("issuer:{ISSUER}")).is_none());
    }

    #[tokio::test]
    async fn reject_bad_destinations_before_fetch() {
        let cache = KeyCache::default();
        for url in [
            "http://keys.example.com",
            "https://localhost",
            "https://127.0.0.1",
            "https://10.1.2.3",
            "https://172.16.1.1",
            "https://192.168.1.1",
            "https://[::1]",
            "https://169.254.169.254",
        ] {
            assert!(
                cache
                    .fetch_with(ISSUER, url, async |_, _| panic!())
                    .await
                    .is_err()
            );
            assert!(
                cache
                    .fetch_with(url, DIRECT, async |_, _| panic!())
                    .await
                    .is_err()
            );
        }
        assert!(
            cache
                .fetch_with(ISSUER, "", async |_, label| {
                    assert_eq!(label, "OIDC config");
                    Ok(json!({"jwks_uri":"http://localhost"}))
                })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn retry_invalid_sets_and_keep_usable_keys() {
        let cache = KeyCache::default();
        let bad = json!({"kty":"RSA","n":B64.encode([1;513]),"e":"AQAB"});
        let good = json!({"kty":"RSA","n":B64.encode([1;256]),"e":"AQAB","kid":"ok"});
        for _ in 0..2 {
            assert!(
                cache
                    .fetch_with(ISSUER, DIRECT, async |_, _| Ok(json!({"keys":[bad]})))
                    .await
                    .is_err()
            );
        }
        let keys = cache
            .fetch_with(ISSUER, DIRECT, async |_, _| Ok(json!({"keys":[bad,good]})))
            .await
            .unwrap();
        assert_eq!(keys.as_ref(), &[good]);
        assert!(Arc::ptr_eq(
            &keys,
            &cache
                .fetch_with(ISSUER, DIRECT, async |_, _| panic!())
                .await
                .unwrap()
        ));
    }
}

/// Serve only the isolated ExchangeToken fixture, with ephemeral issuer keys.
/// This entry point does not exist in release binaries.
#[cfg(test)]
#[tokio::test]
#[ignore = "launched by benchmarks/verify_exchange_cached.py with disposable PostgreSQL"]
async fn cached_exchange_server() {
    use super::{service::AuthService, session_policy::LicenseMode};
    let config = std::env::var("BYTEBASE_METADATA_URL")
        .unwrap()
        .parse()
        .unwrap();
    let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        config,
        tokio_postgres::NoTls,
    ))
    .build()
    .unwrap();
    let service = AuthService::load(pool, false, LicenseMode::Development)
        .await
        .unwrap();
    let mut jwks: Value =
        serde_json::from_slice(&std::fs::read(std::env::var("FIXTURE_KEYS").unwrap()).unwrap())
            .unwrap();
    service.keys.save(
        "issuer:https://issuer.example.invalid".into(),
        Entry {
            keys: std::mem::take(jwks["keys"].as_array_mut().unwrap()).into(),
            fetched: Instant::now(),
        },
    );
    let addr: std::net::SocketAddr = std::env::var("BYTEBASE_LISTEN").unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback());
    let app = crate::router_with_auth(crate::Config { saas: false }, service);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap();
}
