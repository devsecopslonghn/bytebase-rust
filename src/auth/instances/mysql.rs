//! One short-lived connection per preview. Never use an implicit Unix
//! socket, connection URL, connection pool or system-wide defaults.
use connectrpc::ConnectError;
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};

const DATABASES: &str = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
 WHERE LOWER(SCHEMA_NAME) NOT IN ('LBACSYS','ORAAUDITOR','SYS','__public',
 'information_schema','mysql','oceanbase','performance_schema','sys')
 ORDER BY SCHEMA_NAME";

fn options(source: &Value, secret: &str) -> Result<OptsBuilder, ConnectError> {
    let unsupported = || {
        ConnectError::unimplemented("expected a MySQL password data source on loopback without TLS")
    };
    if source.as_object().is_none_or(|fields| {
        fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "id" | "type"
                    | "host"
                    | "port"
                    | "database"
                    | "username"
                    | "authenticationType"
                    | "obfuscatedPassword"
                    | "useSsl"
                    | "verifyTlsCertificate"
            )
        })
    }) || !matches!(
        source["authenticationType"].as_str(),
        None | Some("PASSWORD")
    ) || ["useSsl", "verifyTlsCertificate"]
        .iter()
        .any(|k| source.get(k).is_some_and(|v| v != false))
    {
        return Err(unsupported());
    }
    let host = source["host"]
        .as_str()
        .and_then(|h| h.parse::<IpAddr>().ok())
        .filter(IpAddr::is_loopback)
        .ok_or_else(unsupported)?;
    let port = source["port"]
        .as_str()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(unsupported)?;
    let username = source["username"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(unsupported)?;
    let password = source["obfuscatedPassword"]
        .as_str()
        .map(|s| {
            super::preview::decode(s, secret)
                .and_then(|bytes| String::from_utf8(bytes).map_err(|_| unsupported()))
        })
        .transpose()?;
    Ok(OptsBuilder::default()
        .ip_or_hostname(host.to_string())
        .tcp_port(port)
        .prefer_socket(false)
        .secure_auth(true)
        .enable_cleartext_plugin(false)
        .user(Some(username))
        .pass(password)
        .db_name(source["database"].as_str().filter(|v| !v.is_empty())))
}

fn failure(error: mysql_async::Error, ping: bool) -> ConnectError {
    let category = match error {
        mysql_async::Error::Server(e) => match e.code {
            1045 => "auth_failed",
            1044 | 1142 => "permission_denied",
            _ => "unknown",
        },
        mysql_async::Error::Io(_) => "network_unreachable",
        _ => "unknown",
    };
    let mut result = if ping {
        ConnectError::invalid_argument("failed to connect to database")
    } else {
        ConnectError::internal("failed to inspect MySQL databases")
    };
    result.response_headers_mut().insert(
        "bytebase-connection-failure-category",
        axum::http::HeaderValue::from_static(category),
    );
    result
}

pub(super) async fn inspect(
    source: &Value,
    secret: &str,
    ping: bool,
) -> Result<Vec<String>, ConnectError> {
    let opts = options(source, secret)?;
    tokio::time::timeout(Duration::from_secs(5), async move {
        let mut client = Conn::new(opts).await.map_err(|e| failure(e, ping))?;
        let result = if ping {
            client.ping().await.map(|_| Vec::new())
        } else {
            client.query(DATABASES).await
        };
        let _ = client.disconnect().await;
        result.map_err(|e| failure(e, ping))
    })
    .await
    .map_err(|_| ConnectError::deadline_exceeded("MySQL inspection timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn plain_mysql_preview_is_loopback_only() {
        let source = json!({"host":"127.0.0.1","port":"3306","username":"preview"});
        assert!(options(&source, "").is_ok());
        for (key, value) in [
            ("host", json!("localhost")),
            ("host", json!("192.0.2.1")),
            ("port", json!("0")),
            ("useSsl", json!(true)),
            ("authenticationType", json!("AWS_RDS_IAM")),
            ("extraConnectionParameters", json!({"socket":"/mock"})),
            ("obfuscatedSslCa", json!("ca")),
        ] {
            let mut bad = source.clone();
            bad[key] = value;
            assert!(options(&bad, "").is_err(), "{key}");
        }
    }
}
