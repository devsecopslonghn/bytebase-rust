use base64::{Engine, engine::general_purpose::STANDARD};
use connectrpc::ConnectError;
use serde_json::{Value, json};
use std::collections::HashSet;

// Convert only supported password-based configurations. Never copy the
// entire transport message into metadata, even for unused credential fields.
pub(super) fn convert(sources: &[Value], secret: &str) -> Result<Value, ConnectError> {
    validate(sources)?;
    sources
        .iter()
        .map(|s| store_source(s, secret))
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

pub(super) fn store_source(source: &Value, secret: &str) -> Result<Value, ConnectError> {
    if source["useSsl"] == true {
        let cert = source["sslCert"].as_str().unwrap_or_default();
        let key = source["sslKey"].as_str().unwrap_or_default();
        super::preview::client_identity(cert.as_bytes(), key.as_bytes())?;
    }
    let mut stored = json!({"authenticationType":"PASSWORD"});
    let fields = source
        .as_object()
        .ok_or_else(|| ConnectError::invalid_argument("invalid data source"))?;
    for (key, value) in fields {
        match key.as_str() {
            "id"
            | "type"
            | "username"
            | "host"
            | "port"
            | "database"
            | "useSsl"
            | "verifyTlsCertificate" => stored[key] = value.clone(),
            "redisType" if value == "STANDALONE" => stored[key] = value.clone(),
            "authenticationType" if value == "PASSWORD" => {}
            "sslCa" | "sslCert" | "sslKey" if source["useSsl"] != true => {}
            "password" | "sslCa" | "sslCert" | "sslKey" => {
                let password = value.as_str().unwrap_or_default();
                if !password.is_empty() {
                    if key == "sslCa" {
                        super::preview::roots(password.as_bytes())?;
                    }
                    if secret.is_empty() {
                        return Err(ConnectError::internal("server auth secret is missing"));
                    }
                    // Bytebase store/credential.go compatibility. This is reversible obfuscation.
                    let bytes: Vec<u8> = password
                        .bytes()
                        .zip(secret.bytes().cycle())
                        .map(|(b, k)| b ^ k)
                        .collect();
                    stored[match key.as_str() {
                        "sslCa" => "obfuscatedSslCa",
                        "sslCert" => "obfuscatedSslCert",
                        "sslKey" => "obfuscatedSslKey",
                        _ => "obfuscatedPassword",
                    }] = json!(STANDARD.encode(bytes));
                }
            }
            _ => {
                return Err(ConnectError::unimplemented(
                    "unsupported data source configuration",
                ));
            }
        }
    }
    Ok(stored)
}

pub(super) fn validate(sources: &[Value]) -> Result<(), ConnectError> {
    let mut ids = HashSet::new();
    let mut admins = 0;
    let mut readers = 0;

    for source in sources {
        match source["type"].as_str() {
            Some("ADMIN") => admins += 1,
            Some("READ_ONLY") => readers += 1,
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid data source type {}",
                    source
                        .get("type")
                        .map(Value::to_string)
                        .unwrap_or_else(|| "DATA_SOURCE_UNSPECIFIED".into())
                )));
            }
        }
        let id = source["id"].as_str().unwrap_or_default();
        if id.is_empty() {
            return Err(ConnectError::invalid_argument("data source id is required"));
        }
        if !ids.insert(id) {
            return Err(ConnectError::invalid_argument(format!(
                "duplicate data source ID {id}"
            )));
        }
    }
    if admins != 1 {
        return Err(ConnectError::invalid_argument(
            "require exactly one admin data source",
        ));
    }
    if readers > 1 {
        return Err(ConnectError::invalid_argument(
            "require at most one read-only data source",
        ));
    }
    Ok(())
}
