//! Directory Login performs a service bind, a subtree search, then a user bind.
use super::{idp_login::UserInfo, wire::bytebase::v1::LoginRequest};
use crate::store::login_attempts::{AttemptKind, LoginAttempts};
use connectrpc::ConnectError;
use deadpool_postgres::Pool;
use ldap3::{LdapConnAsync, LdapConnSettings, LdapResult, Scope, SearchEntry, ldap_escape};
use serde::Deserialize;
use std::time::Duration;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Mapping {
    identifier: String,
    display_name: String,
    phone: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Config {
    host: String,
    port: i32,
    security_protocol: String,
    skip_tls_verify: bool,
    bind_dn: String,
    bind_password: String,
    base_dn: String,
    user_filter: String,
    field_mapping: Mapping,
}

fn denied() -> ConnectError {
    ConnectError::unauthenticated("invalid email or password")
}

fn failure(reason: &str) -> ConnectError {
    ConnectError::internal(format!("failed to get user info: {reason}"))
}

fn check_result(stage: &str, result: LdapResult) -> Result<(), ConnectError> {
    let label = match result.rc {
        0 => return Ok(()),
        49 if stage == "bind user" => return Err(denied()),
        49 => "Invalid Credentials",
        32 => "No Such Object",
        50 => "Insufficient Access Rights",
        51 => "Busy",
        52 => "Unavailable",
        _ => "Directory error",
    };
    Err(failure(&format!(
        "{stage}: LDAP Result Code {} {label:?}: {}",
        result.rc, result.text
    )))
}

impl Config {
    fn endpoint(&self) -> Result<String, ConnectError> {
        for (value, name) in [
            (&self.field_mapping.identifier, "fieldMapping.identifier"),
            (&self.user_filter, "userFilter"),
            (&self.base_dn, "baseDn"),
            (&self.bind_password, "bindPassword"),
            (&self.bind_dn, "bindDn"),
            (&self.host, "host"),
        ] {
            if value.is_empty() {
                return Err(ConnectError::internal(format!(
                    "failed to create new LDAP identity provider: the field {name:?} is empty but required"
                )));
            }
        }
        let (scheme, default_port) = if self.security_protocol == "LDAPS" {
            ("ldaps", 636)
        } else {
            ("ldap", 389)
        };
        let port = if self.port <= 0 {
            default_port
        } else {
            self.port
        };
        let host = &self.host;
        if host.contains(['/', '?', '#', '@', '\\']) || host.contains(':') && !host.starts_with('[')
        {
            return Err(ConnectError::internal("invalid LDAP host"));
        }
        Ok(format!("{scheme}://{host}:{port}"))
    }

    async fn bind(&self, endpoint: &str, input: &LoginRequest) -> Result<UserInfo, ConnectError> {
        let mut settings =
            LdapConnSettings::new().set_starttls(self.security_protocol == "START_TLS");
        if self.skip_tls_verify && matches!(self.security_protocol.as_str(), "START_TLS" | "LDAPS")
        {
            settings = settings.set_config(
                super::ldap_tls::skip_chain_config()
                    .map_err(|_| failure("connect: invalid TLS settings"))?,
            );
        }
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, endpoint)
            .await
            .map_err(|_| failure("connect: directory connection failed"))?;
        ldap3::drive!(conn);
        let result = ldap
            .simple_bind(&self.bind_dn, &self.bind_password)
            .await
            .map_err(|_| failure("connect: bind failed"))?;
        check_result("connect: bind", result)?;
        let mapping = &self.field_mapping;
        let mut attrs = vec!["dn", mapping.identifier.as_str()];
        for name in [&mapping.display_name, &mapping.phone] {
            if !name.is_empty() {
                attrs.push(name);
            }
        }
        let filter = self
            .user_filter
            .replace("%s", &ldap_escape(input.email.as_str()));
        let ldap3::SearchResult(mut entries, result) = ldap
            .search(&self.base_dn, Scope::Subtree, &filter, attrs)
            .await
            .map_err(|_| failure("search user DN: directory search failed"))?;
        check_result("search user DN", result)?;
        if entries.is_empty() {
            return Err(denied());
        }
        if entries.len() != 1 {
            return Err(failure(
                "authentication configuration error, please contact your administrator",
            ));
        }
        let raw = entries.pop().unwrap();
        // ldap3's conversion panics on malformed directory entries.
        let entry = std::panic::catch_unwind(|| SearchEntry::construct(raw))
            .map_err(|_| failure("search user DN: malformed entry"))?;
        if input.password.is_empty() {
            return Err(failure(
                r#"bind user: LDAP Result Code 206 "Empty password not allowed by the client": ldap: empty password not allowed by the client"#,
            ));
        }
        if entry.dn.is_empty() {
            return Err(denied());
        }
        let result = ldap
            .simple_bind(&entry.dn, &input.password)
            .await
            .map_err(|_| failure("bind user: directory bind failed"))?;
        check_result("bind user", result)?;
        let attr = |key: &str| {
            entry
                .attrs
                .get(key)
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default()
        };
        let phone = attr(&mapping.phone);
        Ok(UserInfo {
            identifier: attr(&mapping.identifier),
            name: attr(&mapping.display_name),
            phone: if phonenumber::parse(None, &phone).is_ok_and(|n| n.is_valid()) {
                phone
            } else {
                String::new()
            },
            groups: None,
        })
    }
}

pub(super) async fn authenticate(
    pool: Pool,
    id: &str,
    config: &prost_reflect::DynamicMessage,
    input: &LoginRequest,
) -> Result<UserInfo, ConnectError> {
    let invalid = || ConnectError::internal("invalid LDAP configuration");
    let config: Config =
        serde_json::from_value(serde_json::to_value(config).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    let endpoint = config.endpoint()?;
    let identity = format!("{id}:{}", input.email);
    let attempts = LoginAttempts::new(pool, None);
    if !attempts
        .claim(&identity, AttemptKind::PASSWORD, 5, 600_000_000_000)
        .await
        .map_err(|e| ConnectError::internal(e.to_string()))?
    {
        return Err(ConnectError::resource_exhausted(
            "too many failed login attempts, please try again later",
        ));
    }
    let user = tokio::time::timeout(Duration::from_secs(30), config.bind(&endpoint, input))
        .await
        .map_err(|_| failure("directory authentication timed out"))??;
    if let Err(e) = attempts.clear(&identity, AttemptKind::PASSWORD).await {
        eprintln!("login attempt clear failed: {e}");
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_defaults_and_overrides() {
        let mut cfg: Config = serde_json::from_value(serde_json::json!({
            "host":"directory.example","bindDn":"system","bindPassword":"synthetic",
            "baseDn":"dc=example","userFilter":"(uid=%s)","fieldMapping":{"identifier":"mail"}
        }))
        .unwrap();
        assert_eq!(cfg.endpoint().unwrap(), "ldap://directory.example:389");
        cfg.security_protocol = "START_TLS".into();
        cfg.port = -1;
        assert_eq!(cfg.endpoint().unwrap(), "ldap://directory.example:389");
        cfg.security_protocol = "LDAPS".into();
        assert_eq!(cfg.endpoint().unwrap(), "ldaps://directory.example:636");
        cfg.port = 1636;
        assert_eq!(cfg.endpoint().unwrap(), "ldaps://directory.example:1636");
        cfg.host = "directory.example/path".into();
        assert!(cfg.endpoint().is_err());
    }
}
