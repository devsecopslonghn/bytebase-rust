//! Standalone Redis catalog reads. Use one disposable RESP2 session per
//! operation and never fetch keys or values to construct schema metadata.
mod arguments;
pub(in crate::auth) use arguments::arguments;
pub(in crate::auth) mod editor;
use super::{catalog::Catalog, preview::decode};
use crate::store::schema_history::Snapshot;
use connectrpc::ConnectError;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

trait Transport: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Transport for T {}
type Session = BufReader<Box<dyn Transport>>;
fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported Redis discovery configuration")
}
fn failed() -> ConnectError {
    ConnectError::internal("Redis discovery failed")
}

async fn command(stream: &mut Session, args: &[&[u8]]) -> Result<(), ConnectError> {
    let mut request = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        request.extend(format!("${}\r\n", arg.len()).as_bytes());
        request.extend_from_slice(arg);
        request.extend_from_slice(b"\r\n");
    }
    stream.write_all(&request).await.map_err(|_| failed())
}

async fn line(stream: &mut Session) -> Result<String, ConnectError> {
    let mut bytes = Vec::new();
    stream
        .take(1024)
        .read_until(b'\n', &mut bytes)
        .await
        .map_err(|_| failed())?;
    let text = bytes.strip_suffix(b"\r\n").ok_or_else(failed)?;
    String::from_utf8(text.to_vec()).map_err(|_| failed())
}

async fn bulk(stream: &mut Session, header: &str) -> Result<String, ConnectError> {
    let n = header
        .strip_prefix('$')
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n <= 65536)
        .ok_or_else(failed)?;
    let mut data = vec![0; n + 2];
    stream.read_exact(&mut data).await.map_err(|_| failed())?;
    if &data[n..] != b"\r\n" {
        return Err(failed());
    }
    data.truncate(n);
    String::from_utf8(data).map_err(|_| failed())
}

enum Operation<'a> {
    Discovery(&'a str),
    Validation,
    Query,
}

fn ping_error(category: &'static str, reason: &str) -> ConnectError {
    let mut error =
        ConnectError::invalid_argument(format!("failed to connect to database: {reason}"));
    error.response_headers_mut().insert(
        "bytebase-connection-failure-category",
        axum::http::HeaderValue::from_static(category),
    );
    error
}

async fn connect(
    source: &Value,
    secret: &str,
    operation: Operation<'_>,
) -> Result<Session, ConnectError> {
    let tls = source["useSsl"] == true;
    if !source.as_object().is_some_and(|s| {
        s.keys().all(|k| {
            matches!(
                k.as_str(),
                "id" | "type"
                    | "host"
                    | "port"
                    | "username"
                    | "obfuscatedPassword"
                    | "authenticationType"
                    | "redisType"
                    | "obfuscatedSslCa"
                    | "obfuscatedSslCert"
                    | "obfuscatedSslKey"
                    | "useSsl"
                    | "verifyTlsCertificate"
            )
        })
    }) || !matches!(source["redisType"].as_str(), None | Some("STANDALONE"))
        || !matches!(
            source["authenticationType"].as_str(),
            None | Some("PASSWORD")
        )
        || tls != (source["verifyTlsCertificate"] == true)
        || (!tls
            && ["obfuscatedSslCa", "obfuscatedSslCert", "obfuscatedSslKey"]
                .iter()
                .any(|key| source.get(*key).is_some()))
    {
        return Err(unsupported());
    }
    let host = source["host"]
        .as_str()
        .and_then(|v| v.parse::<IpAddr>().ok())
        .filter(IpAddr::is_loopback)
        .ok_or_else(unsupported)?;
    let port = source["port"]
        .as_str()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|p| *p > 0)
        .ok_or_else(unsupported)?;
    let user = source["username"].as_str().unwrap_or_default();
    let password = source["obfuscatedPassword"]
        .as_str()
        .map(|v| decode(v, secret))
        .transpose()?
        .unwrap_or_default();
    if password.len() > 16384 || user.len() > 256 || (!user.is_empty() && password.is_empty()) {
        return Err(unsupported());
    }
    let connector = if tls {
        let config = super::preview::tls_config(source, secret).await?;
        Some(tokio_rustls::TlsConnector::from(std::sync::Arc::new(
            config,
        )))
    } else {
        None
    };
    let socket = TcpStream::connect((host, port))
        .await
        .map_err(|_| match operation {
            Operation::Validation => ping_error("network_unreachable", "Redis connection failed"),
            Operation::Discovery(_) | Operation::Query => failed(),
        })?;
    let transport: Box<dyn Transport> = if let Some(connector) = connector {
        let stream = connector
            .connect(host.into(), socket)
            .await
            .map_err(|_| match operation {
                Operation::Validation => ping_error("ssl_tls_failed", "Redis TLS handshake failed"),
                Operation::Discovery(_) | Operation::Query => failed(),
            })?;
        Box::new(stream)
    } else {
        Box::new(socket)
    };
    let mut stream = BufReader::new(transport);
    if !password.is_empty() {
        if user.is_empty() {
            command(&mut stream, &[b"AUTH", &password]).await?;
        } else {
            command(&mut stream, &[b"AUTH", user.as_bytes(), &password]).await?;
        }
        let reply = line(&mut stream).await?;
        if reply != "+OK" {
            if matches!(operation, Operation::Validation) && reply.starts_with("-WRONGPASS ") {
                return Err(ping_error(
                    "auth_failed",
                    "WRONGPASS invalid username-password pair or user is disabled.",
                ));
            }
            return Err(failed());
        }
    }
    // The pinned admin driver names non-task connections "bytebase".
    command(&mut stream, &[b"CLIENT", b"SETNAME", b"bytebase"]).await?;
    let reply = line(&mut stream).await?;
    if let Some(reason) = acl_denial(&reply, user, "client|setname") {
        return Err(match operation {
            Operation::Discovery(instance) => ConnectError::internal(format!(
                "failed to sync instance: {instance}: failed to get server version: {reason}"
            )),
            Operation::Validation => ping_error("unknown", reason),
            Operation::Query => failed(),
        });
    }
    if reply != "+OK" {
        return Err(failed());
    }
    Ok(stream)
}

// Redis and Valkey have different ACL messages. Only expose known forms,
// never arbitrary target diagnostics that might contain credentials.
fn acl_denial<'a>(reply: &'a str, user: &str, command: &str) -> Option<&'a str> {
    let reason = reply.strip_prefix("-NOPERM ")?;
    let user = if user.is_empty() { "default" } else { user };
    let who = reason.strip_suffix(&format!(
        " has no permissions to run the '{command}' command"
    ))?;
    if who == "this user" || who == format!("User {user}") {
        reply.strip_prefix('-')
    } else {
        None
    }
}

pub(super) async fn ping(source: &Value, secret: &str) -> Result<(), ConnectError> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = connect(source, secret, Operation::Validation).await?;
        command(&mut stream, &[b"PING"]).await?;
        let reply = line(&mut stream).await?;
        if let Some(reason) = acl_denial(
            &reply,
            source["username"].as_str().unwrap_or_default(),
            "ping",
        ) {
            return Err(ping_error("unknown", reason));
        }
        if reply != "+PONG" {
            return Err(ping_error("unknown", "Redis PING failed"));
        }
        Ok(())
    })
    .await
    .map_err(|_| ping_error("timeout", "context deadline exceeded"))?
}

fn unavailable(header: &str) -> bool {
    header.starts_with("-NOPERM ") || header.starts_with("-ERR unknown command ")
}

async fn databases(stream: &mut Session) -> Result<Vec<String>, ConnectError> {
    command(stream, &[b"CONFIG", b"GET", b"databases"]).await?;
    let header = line(stream).await?;
    let fallback = unavailable(&header) || header == "*0";
    if !fallback {
        if header != "*2" {
            return Err(failed());
        }
        let key = line(stream).await?;
        if bulk(stream, &key).await? != "databases" {
            return Err(failed());
        }
        let count = line(stream).await?;
        let n = bulk(stream, &count)
            .await?
            .parse::<u16>()
            .map_err(|_| failed())?;
        if n > 4096 {
            return Err(unsupported());
        }
        if n > 0 {
            return Ok((0..n).map(|i| i.to_string()).collect());
        }
    }
    command(stream, &[b"INFO", b"keyspace"]).await?;
    let reply = line(stream).await?;
    if unavailable(&reply) {
        return Ok(vec!["0".into()]);
    }
    let mut names = Vec::new();
    for row in bulk(stream, &reply).await?.lines() {
        if let Some(db) = row.strip_prefix("db") {
            let (n, _) = db.split_once(':').ok_or_else(failed)?;
            names.push(n.parse::<u32>().map_err(|_| failed())?.to_string());
        }
    }
    if names.is_empty() && fallback {
        names.push("0".into());
    }
    Ok(names)
}

pub(super) async fn discover(
    source: &Value,
    secret: &str,
    instance: &str,
) -> Result<Catalog, ConnectError> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = connect(source, secret, Operation::Discovery(instance)).await?;
        command(&mut stream, &[b"INFO", b"server"]).await?;
        let header = line(&mut stream).await?;
        let data = bulk(&mut stream, &header).await?;
        let version = data
            .lines()
            .find_map(|l| l.strip_prefix("redis_version:"))
            .map(str::trim)
            .filter(|v| !v.is_empty() && v.len() <= 128)
            .ok_or_else(failed)?;
        Ok(Catalog {
            metadata: json!({"version":version}),
            names: databases(&mut stream).await?,
        })
    })
    .await
    .map_err(|_| failed())?
}

async fn database_session(
    source: &Value,
    secret: &str,
    operation: Operation<'_>,
    name: &str,
) -> Result<Session, ConnectError> {
    let n = name.parse::<u16>().map_err(|_| unsupported())?;
    if n.to_string() != name {
        return Err(unsupported());
    }
    let mut stream = connect(source, secret, operation).await?;
    if n > 0 {
        command(&mut stream, &[b"SELECT", name.as_bytes()]).await?;
        if line(&mut stream).await? != "+OK" {
            return Err(failed());
        }
    }
    Ok(stream)
}

pub(in crate::auth) async fn schema(
    source: &Value,
    secret: &str,
    instance: &str,
    name: &str,
) -> Result<Snapshot, ConnectError> {
    let read_at = SystemTime::now();
    tokio::time::timeout(Duration::from_secs(5), async {
        let _stream =
            database_session(source, secret, Operation::Discovery(instance), name).await?;
        Ok(Snapshot {
            read_at,
            backup_available: false,
            metadata: json!({"name":name}).to_string(),
            dump: String::new(),
        })
    })
    .await
    .map_err(|_| failed())?
}

/// A task owns its connection so SELECT affects only subsequent commands
/// in this script. Never reconnect after a write with an unknown outcome.
pub(in crate::auth) struct Migration(Session);
#[derive(Clone, Copy)]
pub(in crate::auth) enum MigrationReply {
    Scalar,
    Status,
    Queued,
    Batch(usize),
}
impl Migration {
    pub(in crate::auth) async fn open(
        source: &Value,
        secret: &str,
        database: &str,
    ) -> Result<Self, ConnectError> {
        database_session(source, secret, Operation::Query, database)
            .await
            .map(Self)
    }

    pub(in crate::auth) async fn execute(
        &mut self,
        args: &[&[u8]],
        reply: MigrationReply,
    ) -> Result<(), String> {
        let failed = || "Redis command failed".to_owned();
        command(&mut self.0, args).await.map_err(|_| failed())?;
        let header = line(&mut self.0).await.map_err(|_| failed())?;
        if let Some(error) = header.strip_prefix('-') {
            return Err(error.to_owned());
        }
        match reply {
            MigrationReply::Scalar => self.drain_scalar(&header).await,
            MigrationReply::Status if header == "+OK" => Ok(()),
            MigrationReply::Queued if header == "+QUEUED" => Ok(()),
            MigrationReply::Batch(n) if header == format!("*{n}") => {
                // The pinned driver only checks the outer EXEC error. Redis
                // executes the other commands even when one element fails.
                for _ in 0..n {
                    let item = line(&mut self.0).await.map_err(|_| failed())?;
                    if !item.starts_with('-') {
                        self.drain_scalar(&item).await?;
                    }
                }
                Ok(())
            }
            _ => Err(failed()),
        }
    }

    async fn drain_scalar(&mut self, header: &str) -> Result<(), String> {
        let failed = || "Redis command failed".to_owned();
        match header {
            "+OK" | "$-1" => Ok(()),
            _ if header
                .strip_prefix(':')
                .is_some_and(|n| n.parse::<i64>().is_ok()) =>
            {
                Ok(())
            }
            _ => {
                // Read commands can return binary values. Drain without
                // materializing them or writing their contents to task logs.
                let len = header
                    .strip_prefix('$')
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|n| *n <= 64 * 1024 * 1024)
                    .ok_or_else(failed)?;
                let copied = tokio::io::copy(&mut (&mut self.0).take(len), &mut tokio::io::sink())
                    .await
                    .map_err(|_| failed())?;
                if copied != len || !line(&mut self.0).await.map_err(|_| failed())?.is_empty() {
                    return Err(failed());
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn acl_diagnostics_match_the_requested_user_and_command() {
        let reply = "-NOPERM User preview has no permissions to run the 'ping' command";
        assert_eq!(acl_denial(reply, "preview", "ping"), Some(&reply[1..]));
        assert_eq!(acl_denial(reply, "other", "ping"), None);
        assert_eq!(acl_denial(reply, "preview", "select"), None);
        assert_eq!(
            acl_denial(
                "-NOPERM this user has no permissions to run the 'ping' command",
                "preview",
                "ping"
            ),
            Some("NOPERM this user has no permissions to run the 'ping' command")
        );
    }
    #[test]
    fn fallback_is_limited_to_command_unavailability() {
        assert!(unavailable("-NOPERM command denied"));
        assert!(unavailable("-ERR unknown command 'CONFIG'"));
        assert!(!unavailable("-NOAUTH Authentication required"));
        assert!(!unavailable("-ERR malformed response"));
    }
    #[tokio::test]
    async fn reject_unverified_connection_options_before_dial() {
        for extra in [
            json!({"redisType":"SENTINEL"}),
            json!({"useSsl":true}),
            json!({"verifyTlsCertificate":true}),
            json!({"obfuscatedSslCa":"ignored"}),
            json!({"host":"example.com"}),
            json!({"additionalAddresses":[]}),
        ] {
            let mut source = json!({"host":"127.0.0.1","port":"6379"});
            source
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert!(
                matches!(connect(&source,"",Operation::Validation).await,Err(e) if e.code==connectrpc::ErrorCode::Unimplemented)
            );
        }
    }
}
