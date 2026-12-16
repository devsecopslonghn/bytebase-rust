//! One short-lived connection per operation. Never use an implicit Unix
//! socket, connection URL, connection pool or system-wide defaults.
use connectrpc::ConnectError;
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};

// Only emit temporal expressions that can be read back as MariaDB defaults.
pub(in crate::auth) fn current_timestamp(value: &str) -> Option<&str> {
    let suffix = value.get("current_timestamp".len()..)?;
    if !value[.."current_timestamp".len()].eq_ignore_ascii_case("current_timestamp") {
        return None;
    }
    match suffix.as_bytes() {
        b"" | b"()" => Some(""),
        [b'(', b'0'..=b'6', b')'] => Some(suffix),
        _ => None,
    }
}

const DATABASES: &str = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
 WHERE LOWER(SCHEMA_NAME) NOT IN ('LBACSYS','ORAAUDITOR','SYS','__public',
 'information_schema','mysql','oceanbase','performance_schema','sys')
 ORDER BY SCHEMA_NAME";

pub(in crate::auth) fn options(source: &Value, secret: &str) -> Result<OptsBuilder, ConnectError> {
    let unsupported = || {
        ConnectError::unimplemented(
            "expected a MySQL password data source on loopback with supported TLS settings",
        )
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
                    | "obfuscatedSslCa"
                    | "obfuscatedSslCert"
                    | "obfuscatedSslKey"
            )
        })
    }) || !matches!(
        source["authenticationType"].as_str(),
        None | Some("PASSWORD")
    ) {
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
        .ssl_opts(tls_options(source, secret)?)
        .secure_auth(true)
        .enable_cleartext_plugin(false)
        .user(Some(username))
        .pass(password)
        .db_name(source["database"].as_str().filter(|v| !v.is_empty())))
}

// Each connector gets only this source's CA and optional client identity.
// Treat the stored values as bytes, never as local paths or connection URLs.
fn tls_options(source: &Value, secret: &str) -> Result<Option<mysql_async::SslOpts>, ConnectError> {
    use super::preview::{client_identity, decode, roots};
    use mysql_async::{ClientIdentity, SslOpts};
    let unsupported =
        || ConnectError::unimplemented("MySQL TLS requires verification and a supplied CA");
    let flag = |key: &str| match source.get(key) {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or_else(unsupported),
    };
    let tls = flag("useSsl")?;
    if tls != flag("verifyTlsCertificate")? {
        return Err(unsupported());
    }
    let material = ["obfuscatedSslCa", "obfuscatedSslCert", "obfuscatedSslKey"];
    if !tls {
        if material.iter().any(|key| source.get(*key).is_some()) {
            return Err(unsupported());
        }
        return Ok(None);
    }
    let [ca, cert, key] = material;
    let read = |name: &str| {
        source
            .get(name)
            .map(|v| decode(v.as_str().ok_or_else(unsupported)?, secret))
            .transpose()
    };
    let ca = read(ca)?.ok_or_else(unsupported)?;
    roots(&ca)?;
    let mut options = SslOpts::default()
        .with_disable_built_in_roots(true)
        .with_root_certs(vec![ca.into()]);
    match (read(cert)?, read(key)?) {
        (Some(cert), Some(key)) => {
            client_identity(&cert, &key)?.ok_or_else(unsupported)?;
            options =
                options.with_client_identity(Some(ClientIdentity::new(cert.into(), key.into())));
        }
        (None, None) => {}
        _ => {
            return Err(ConnectError::invalid_argument(
                "ssl_cert and ssl_key must be both set or unset",
            ));
        }
    }
    Ok(Some(options))
}

fn failure(error: mysql_async::Error, ping: bool) -> ConnectError {
    let category = match error {
        mysql_async::Error::Server(e) => match e.code {
            1045 => "auth_failed",
            1044 | 1142 => "permission_denied",
            _ => "unknown",
        },
        mysql_async::Error::Io(mysql_async::IoError::Tls(_))
        | mysql_async::Error::Driver(mysql_async::DriverError::NoClientSslFlagFromServer) => {
            "ssl_tls_failed"
        }
        mysql_async::Error::Io(mysql_async::IoError::Io(e))
            if e.get_ref().is_some_and(|cause| cause.is::<rustls::Error>()) =>
        {
            "ssl_tls_failed"
        }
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

fn sync_error(_: mysql_async::Error) -> ConnectError {
    ConnectError::unknown("failed to synchronize MySQL catalog")
}

fn account(user: &str, host: &str) -> Option<String> {
    // Keep the SHOW GRANTS operand independent of NO_BACKSLASH_ESCAPES.
    if [user, host].iter().any(|v| v.contains(['\\', '\'', '\0'])) {
        return None;
    }
    Some(format!("'{user}'@'{host}'"))
}

async fn roles(client: &mut Conn) -> Result<Vec<Value>, ConnectError> {
    let mut roles = Vec::new();
    let query = |table: &str| {
        format!(
            "SELECT user,host FROM {table} WHERE user<>'' AND user NOT LIKE 'mysql.%' ORDER BY user,host LIMIT 1025"
        )
    };
    let accounts: Vec<(String, String)> = match client.query(query("mysql.user")).await {
        Ok(rows) => rows,
        Err(mysql_async::Error::Server(_)) => match client
            .query(query("information_schema.user_attributes"))
            .await
        {
            Ok(rows) => rows,
            Err(mysql_async::Error::Server(_)) => return Ok(roles),
            Err(e) => return Err(sync_error(e)),
        },
        Err(e) => return Err(sync_error(e)),
    };
    if accounts.len() > 1024 {
        return Err(ConnectError::unimplemented("unsupported MySQL role count"));
    }
    for (user, host) in accounts {
        let name = account(&user, &host)
            .ok_or_else(|| ConnectError::unimplemented("unsupported MySQL account name"))?;
        let grants: Vec<String> = match client.query(format!("SHOW GRANTS FOR {name}")).await {
            Ok(rows) => rows,
            Err(mysql_async::Error::Server(_)) => continue,
            Err(e) => return Err(sync_error(e)),
        };
        roles.push(serde_json::json!({"name":name,"attribute":grants.join("\n")}));
    }
    Ok(roles)
}

fn catalog_version(raw: &str, maria: bool) -> Result<&str, ConnectError> {
    let version = raw.split('-').next().unwrap_or_default();
    if (maria && !raw.contains("-MariaDB"))
        || !version.starts_with(if maria { "10.11." } else { "8." })
        || version.split('.').count() != 3
        || version.split('.').any(|v| v.parse::<u32>().is_err())
    {
        return Err(ConnectError::unimplemented(if maria {
            "unsupported MariaDB server version"
        } else {
            "unsupported MySQL server version"
        }));
    }
    Ok(version)
}

pub(super) async fn discover(
    maria: bool,
    source: &Value,
    secret: &str,
) -> Result<super::catalog::Catalog, ConnectError> {
    let mut client = Conn::new(options(source, secret)?)
        .await
        .map_err(sync_error)?;
    let (version, lower, checks): (String, u32, u32) = client
        .query_first("SELECT VERSION(),@@lower_case_table_names,@@foreign_key_checks")
        .await
        .map_err(sync_error)?
        .ok_or_else(|| ConnectError::unknown("missing MySQL version"))?;
    let version = catalog_version(&version, maria)?;
    let mut metadata = serde_json::json!({"version":version,"mysqlForeignKeyChecks":checks!=0});
    if lower != 0 {
        metadata["mysqlLowerCaseTableNames"] = lower.into();
    }
    let grants = roles(&mut client).await?;
    if !grants.is_empty() {
        metadata["roles"] = Value::Array(grants);
    }
    let names = client.query(DATABASES).await.map_err(sync_error)?;
    let _ = client.disconnect().await;
    Ok(super::catalog::Catalog { metadata, names })
}

mod tables;

const HEADER: &str = "SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO';
SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0;
SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0;
";
const FOOTER: &str = "SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS;
SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS;
SET SQL_MODE=@OLD_SQL_MODE;
";

// A missing or unsupported object must not replace a stored projection
// with an empty one. Take the timestamp before reading the managed catalog.
pub(in crate::auth) async fn read_schema_for_engine(
    maria: bool,
    source: &Value,
    secret: &str,
    name: &str,
    backup_available: bool,
) -> Result<crate::store::schema_history::Snapshot, ConnectError> {
    let opts = options(source, secret)?.db_name(Some(name));
    let mut client = Conn::new(opts).await.map_err(sync_error)?;
    let read_at = std::time::SystemTime::now();
    let row: Option<(String, String,u64)> = client
        .query_first(
            "SELECT DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME,
            (SELECT count(*) FROM information_schema.TABLE_CONSTRAINTS
             WHERE TABLE_SCHEMA=DATABASE() AND CONSTRAINT_TYPE IN ('CHECK','FOREIGN KEY'))
        FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=DATABASE()
        AND NOT EXISTS (SELECT 1 FROM information_schema.TABLE_CONSTRAINTS
            WHERE TABLE_SCHEMA=DATABASE() AND CONSTRAINT_TYPE NOT IN ('PRIMARY KEY','UNIQUE','FOREIGN KEY','CHECK'))
        AND NOT EXISTS (SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE())
        AND NOT EXISTS (SELECT 1 FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE())
        AND NOT EXISTS (SELECT 1 FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE())",
        )
        .await
        .map_err(sync_error)?;
    let (charset, collation, constraints) =
        row.ok_or_else(|| ConnectError::unimplemented("unsupported MySQL schema"))?;
    let (schema, body) = if maria {
        let raw: String = client
            .query_first("SELECT VERSION()")
            .await
            .map_err(sync_error)?
            .ok_or_else(|| ConnectError::unknown("missing MariaDB version"))?;
        catalog_version(&raw, true)?;
        let (schema, tables) = tables::read(&mut client, constraints, true).await?;
        (
            schema,
            format!(
                "SET @OLD_EXPLICIT_DEFAULTS_FOR_TIMESTAMP=@@EXPLICIT_DEFAULTS_FOR_TIMESTAMP, EXPLICIT_DEFAULTS_FOR_TIMESTAMP=1;\n{tables}SET EXPLICIT_DEFAULTS_FOR_TIMESTAMP=@OLD_EXPLICIT_DEFAULTS_FOR_TIMESTAMP;\n"
            ),
        )
    } else {
        tables::read(&mut client, constraints, false).await?
    };
    let _ = client.disconnect().await;
    let metadata = serde_json::json!({"name":name,"schemas":[schema],"characterSet":charset,"collation":collation});
    Ok(crate::store::schema_history::Snapshot {
        read_at,
        backup_available,
        metadata: metadata.to_string(),
        dump: format!("{HEADER}{body}{FOOTER}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn catalog_versions_are_engine_specific() {
        let maria = "10.11.19-MariaDB-1";
        assert_eq!(catalog_version(maria, true).unwrap(), "10.11.19");
        assert!(catalog_version(maria, false).is_err());
        assert!(catalog_version("10.11.19", true).is_err());
        assert!(catalog_version("10.11.x-MariaDB", true).is_err());
        assert!(catalog_version("11.4.3-MariaDB", true).is_err());
        assert_eq!(
            catalog_version("8.4.13-commercial", false).unwrap(),
            "8.4.13"
        );
    }
    #[test]
    fn account_quoting_rejects_ambiguous_sql_modes() {
        assert_eq!(account("reader", "%").as_deref(), Some("'reader'@'%'"));
        assert!(account("o'neil", "%").is_none());
        assert!(account("reader", "a\\b").is_none());
    }
    #[test]
    fn tls_never_falls_back_to_plaintext_or_default_trust() {
        for source in [
            json!({"useSsl":true}),
            json!({"verifyTlsCertificate":true}),
            json!({"useSsl":"true"}),
            json!({"useSsl":true,"verifyTlsCertificate":true}),
            json!({"useSsl":true,"verifyTlsCertificate":true,"obfuscatedSslCa":"YWJj"}),
            json!({"obfuscatedSslKey":"YWJj"}),
            json!({"obfuscatedSslCert":"YWJj"}),
        ] {
            assert!(tls_options(&source, "fixture").is_err());
        }
        assert!(
            tls_options(&json!({"useSsl":false}), "fixture")
                .unwrap()
                .is_none()
        );
    }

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
