//! Resolve SharePoint folders via the commercial cloud Graph endpoint.
//! The supplied destination is data for Graph, never the HTTP request host.
use super::{decode, normalize_url};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const CREDENTIAL: &str = "Microsoft Entra rejected the SharePoint application credentials";
pub const INACCESSIBLE: &str =
    "the SharePoint destination does not exist or Bytebase cannot access it";
const NOT_FOLDER: &str = "the SharePoint destination is a file; use a document library or folder";
const STORAGE: &str = "the SharePoint destination is out of storage";
const MAX_BYTES: usize = 4 << 20;
const ATTEMPTS: u32 = 5;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Kind {
    Invalid,
    Credential,
    Inaccessible,
    NotFolder,
    StorageFull,
    Unavailable,
}
#[derive(Debug, Serialize)]
pub struct Error {
    pub kind: Kind,
    pub message: String,
}
impl Error {
    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: Kind::Unavailable,
            message: message.into(),
        }
    }
    fn context(mut self, prefix: &str) -> Self {
        self.message = format!("{prefix}: {}", self.message);
        self
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Serialize)]
pub struct Location {
    pub drive_id: String,
    pub item_id: String,
    pub web_url: String,
    pub canonical: String,
    pub reused: bool,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DriveItem {
    id: Option<String>,
    web_url: Option<String>,
    folder: Option<serde_json::Map<String, serde_json::Value>>,
    root: Option<serde_json::Map<String, serde_json::Value>>,
    parent_reference: Option<Parent>,
}
#[derive(Deserialize)]
struct Parent {
    #[serde(rename = "driveId")]
    drive_id: Option<String>,
}

#[derive(PartialEq, Eq)]
pub struct Config {
    pub tenant_id: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Default)]
pub struct Clients(Mutex<HashMap<(String, String), Arc<Client>>>);
impl Clients {
    pub fn get(&self, config: Config) -> Result<Arc<Client>, Error> {
        let key = (config.tenant_id.clone(), config.client_id.clone());
        let mut clients = self.0.lock().unwrap();
        if let Some(client) = clients.get(&key)
            && client.config == config
        {
            return Ok(client.clone());
        }
        let client = Arc::new(Client::new(config)?);
        clients.insert(key, client.clone());
        Ok(client)
    }
}

pub struct Client {
    config: Config,
    http: reqwest::Client,
    token: tokio::sync::Mutex<Option<(Instant, String)>>,
    recent: Mutex<HashMap<String, (Instant, Location)>>,
    graph: String,
    authority: String,
    #[cfg(test)]
    fixture: Option<fixture::Clock>,
}

async fn read(mut response: reqwest::Response) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    while bytes.len() < MAX_BYTES {
        let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::unavailable("failed to read response"))?
        else {
            break;
        };
        bytes.extend_from_slice(&chunk[..chunk.len().min(MAX_BYTES - bytes.len())]);
    }
    Ok(bytes)
}
impl Client {
    fn new(config: Config) -> Result<Self, Error> {
        if config.tenant_id.is_empty()
            || config.client_id.is_empty()
            || config.client_secret.is_empty()
        {
            return Err(Error {
                kind: Kind::Invalid,
                message: "SharePoint requires a tenant ID, client ID, and client secret".into(),
            });
        }
        if matches!(config.tenant_id.as_str(), "." | "..")
            || !config
                .tenant_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(Error {
                kind: Kind::Credential,
                message: format!(
                    "invalid application configuration: invalid tenantID. You can locate your tenantID by following the instructions listed here: https://learn.microsoft.com/partner-center/find-ids-and-domain-names: {CREDENTIAL}"
                ),
            });
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::unavailable("failed to initialize Microsoft Graph client"))?;
        Ok(Self {
            config,
            http,
            token: Default::default(),
            recent: Default::default(),
            graph: "https://graph.microsoft.com/v1.0".into(),
            authority: "https://login.microsoftonline.com".into(),
            #[cfg(test)]
            fixture: None,
        })
    }

    async fn access_token(&self) -> Result<String, Error> {
        let mut entry = self.token.lock().await;
        if let Some((expires, token)) = entry.as_ref()
            && Instant::now() < *expires
        {
            return Ok(token.clone());
        }
        let endpoint = format!(
            "{}/{}/oauth2/v2.0/token",
            self.authority, self.config.tenant_id
        );
        let form = [
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
            ("grant_type", "client_credentials"),
            ("scope", "https://graph.microsoft.com/.default"),
        ];
        let failed = || Error::unavailable("failed to get a Microsoft Entra token");
        let response = self
            .http
            .post(endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|_| failed())?;
        let status = response.status();
        let bytes = read(response).await.map_err(|_| failed())?;
        if status.is_server_error() {
            return Err(failed());
        }
        if !status.is_success() {
            // Entra diagnostics may include the application's configuration.
            let body = String::from_utf8_lossy(&bytes);
            let code = body.split("AADSTS").skip(1).find_map(|part| {
                let digits = part.bytes().take_while(u8::is_ascii_digit).count();
                (digits > 0).then(|| &part[..digits])
            });
            let message = code.map_or_else(
                || CREDENTIAL.to_string(),
                |digits| format!("AADSTS{digits}: {CREDENTIAL}"),
            );
            return Err(Error {
                kind: Kind::Credential,
                message,
            });
        }
        #[derive(Deserialize)]
        struct Token {
            access_token: String,
            expires_in: u64,
        }
        let token: Token = serde_json::from_slice(&bytes).map_err(|_| failed())?;
        if token.access_token.is_empty() {
            return Err(failed());
        }
        let lifetime = Duration::from_secs(token.expires_in.saturating_sub(300));
        if let Some(expiry) = Instant::now().checked_add(lifetime) {
            *entry = Some((expiry, token.access_token.clone()))
        }
        Ok(token.access_token)
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(f) = &self.fixture {
            return f.now();
        }
        Instant::now()
    }
    async fn wait(&self, seconds: u64) {
        #[cfg(test)]
        if let Some(f) = &self.fixture {
            f.waits.lock().unwrap().push(seconds);
            return;
        }
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }
    async fn item(&self, path: &str) -> Result<DriveItem, Error> {
        let mut unknown = false;
        for attempt in 1..=ATTEMPTS {
            let token = self.access_token().await?;
            let response = self
                .http
                .get(format!("{}{path}", self.graph))
                .bearer_auth(token)
                .header("accept", "application/json")
                .send()
                .await;
            let mut delay = 1 << (attempt - 1);
            let error = match response {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let retry = response
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());
                    match read(response).await {
                        Ok(bytes) if (200..300).contains(&status) => {
                            return serde_json::from_slice::<Option<DriveItem>>(&bytes)
                                .map(Option::unwrap_or_default)
                                .map_err(|_| {
                                    Error::unavailable("failed to parse Microsoft Graph response")
                                });
                        }
                        Ok(bytes) => {
                            let error = graph_error(status, &bytes);
                            match status {
                                429 => {}
                                500 | 502 | 503 | 504 => unknown = true,
                                _ => return Err(error),
                            }
                            if let Some(secs) = retry {
                                delay = secs.min(120)
                            }
                            error
                        }
                        Err(error) => {
                            unknown = true;
                            error
                        }
                    }
                }
                Err(e) => {
                    unknown = true;
                    Error::unavailable(format!("Get request failed: {}", e.without_url()))
                }
            };
            if attempt == ATTEMPTS {
                return Err(if unknown {
                    error.context("could not reach Microsoft Graph")
                } else {
                    error
                });
            }
            self.wait(delay).await;
        }
        unreachable!()
    }

    pub async fn resolve(&self, url: &str) -> Result<Location, Error> {
        self.resolve_inner(url, false).await
    }
    pub async fn resolve_recent(&self, url: &str) -> Result<Location, Error> {
        self.resolve_inner(url, true).await
    }
    async fn resolve_inner(&self, url: &str, reuse: bool) -> Result<Location, Error> {
        let canonical = normalize_url(url).map_err(|e| Error {
            kind: Kind::Invalid,
            message: e.into(),
        })?;
        if reuse
            && let Some((expires, loc)) = self.recent.lock().unwrap().get(&canonical)
            && self.now() < *expires
        {
            return Ok(Location {
                reused: true,
                ..loc.clone()
            });
        }
        let outcome = self.lookup(&canonical).await;
        let mut entries = self.recent.lock().unwrap();
        match &outcome {
            Ok(loc) => {
                entries.insert(
                    canonical,
                    (self.now() + Duration::from_secs(60), loc.clone()),
                );
            }
            Err(_) => {
                entries.remove(&canonical);
            }
        }
        outcome
    }
    async fn lookup(&self, canonical: &str) -> Result<Location, Error> {
        let (host, path) =
            canonical.split_at(canonical["https://".len()..].find('/').unwrap() + "https://".len());
        let path = decode(path, false).map_err(Error::unavailable)?;
        let share = URL_SAFE_NO_PAD.encode(format!("{host}{path}"));
        let item = self
            .item(&format!(
                "/shares/u!{share}/driveItem?$select=id,webUrl,folder,root,parentReference"
            ))
            .await
            .map_err(|e| e.context(&format!("failed to resolve {canonical}")))?;
        if item.folder.is_none() && item.root.is_none() {
            return Err(Error {
                kind: Kind::NotFolder,
                message: format!("{canonical}: {NOT_FOLDER}"),
            });
        }
        let item_id = item.id.unwrap_or_default();
        let drive_id = item
            .parent_reference
            .and_then(|p| p.drive_id)
            .unwrap_or_default();
        if item_id.is_empty() || drive_id.is_empty() {
            return Err(Error::unavailable(format!(
                "Microsoft Graph did not return the document library of {canonical}"
            )));
        }
        Ok(Location {
            drive_id,
            item_id,
            web_url: item.web_url.unwrap_or_default(),
            canonical: canonical.to_string(),
            reused: false,
        })
    }
}

fn graph_error(status: u16, bytes: &[u8]) -> Error {
    let json = serde_json::from_slice::<serde_json::Value>(bytes).unwrap_or_default();
    let mut detail = format!("Microsoft Graph returned HTTP {status}");
    for (key, prefix) in [("code", " "), ("message", ": ")] {
        if let Some(value) = json["error"][key].as_str().filter(|s| !s.is_empty()) {
            detail.push_str(prefix);
            detail.push_str(value)
        }
    }
    let (kind, sentinel) = match status {
        401 => (Kind::Credential, CREDENTIAL),
        403 | 404 => (Kind::Inaccessible, INACCESSIBLE),
        507 => (Kind::StorageFull, STORAGE),
        _ => return Error::unavailable(detail),
    };
    Error {
        kind,
        message: format!("{sentinel} ({detail})"),
    }
}

#[cfg(test)]
mod fixture;
