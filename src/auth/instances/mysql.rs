//! One short-lived connection per operation. Never use an implicit Unix
//! socket, connection URL, connection pool or system-wide defaults.
use connectrpc::ConnectError;
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};

const DATABASES: &str = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
 WHERE LOWER(SCHEMA_NAME) NOT IN ('LBACSYS','ORAAUDITOR','SYS','__public',
 'information_schema','mysql','oceanbase','performance_schema','sys')
 ORDER BY SCHEMA_NAME";

pub(in crate::auth) fn options(source: &Value, secret: &str) -> Result<OptsBuilder, ConnectError> {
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
pub(in crate::auth) async fn read_schema(
    source: &Value,
    secret: &str,
    name: &str,
    backup_available: bool,
) -> Result<crate::store::schema_history::Snapshot, ConnectError> {
    read_schema_for_engine(false, source, secret, name, backup_available).await
}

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
        // Never project an unsupported MariaDB table or view as an empty schema.
        let (raw, empty): (String,u8) = client.query_first(
            "SELECT VERSION(), NOT EXISTS (SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE())")
            .await.map_err(sync_error)?.ok_or_else(||ConnectError::unknown("missing MariaDB version"))?;
        catalog_version(&raw, true)?;
        if empty != 1 || constraints != 0 {
            return Err(ConnectError::unimplemented("unsupported MariaDB schema"));
        }
        (
            serde_json::json!({}),
            String::from(
                "SET @OLD_EXPLICIT_DEFAULTS_FOR_TIMESTAMP=@@EXPLICIT_DEFAULTS_FOR_TIMESTAMP, EXPLICIT_DEFAULTS_FOR_TIMESTAMP=1;\nSET EXPLICIT_DEFAULTS_FOR_TIMESTAMP=@OLD_EXPLICIT_DEFAULTS_FOR_TIMESTAMP;\n",
            ),
        )
    } else {
        tables::read(&mut client, constraints).await?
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
