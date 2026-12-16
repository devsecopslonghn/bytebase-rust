//! Standalone Redis catalog reads. Use one disposable RESP2 session per
//! operation and never fetch keys or values to construct schema metadata.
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

type Session = BufReader<TcpStream>;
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

async fn connect(source: &Value, secret: &str, instance: &str) -> Result<Session, ConnectError> {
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
                    | "useSsl"
                    | "verifyTlsCertificate"
            )
        })
    }) || !matches!(source["redisType"].as_str(), None | Some("STANDALONE"))
        || !matches!(
            source["authenticationType"].as_str(),
            None | Some("PASSWORD")
        )
        || source["useSsl"] == true
        || source["verifyTlsCertificate"] == true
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
    let mut stream = BufReader::new(
        TcpStream::connect((host, port))
            .await
            .map_err(|_| failed())?,
    );
    if !password.is_empty() {
        if user.is_empty() {
            command(&mut stream, &[b"AUTH", &password]).await?;
        } else {
            command(&mut stream, &[b"AUTH", user.as_bytes(), &password]).await?;
        }
        if line(&mut stream).await? != "+OK" {
            return Err(failed());
        }
    }
    // The pinned admin driver names non-task connections "bytebase".
    command(&mut stream, &[b"CLIENT", b"SETNAME", b"bytebase"]).await?;
    let reply = line(&mut stream).await?;
    if let Some(reason) = reply.strip_prefix("-NOPERM ")
        && reason.ends_with("permissions to run the 'client|setname' command")
    {
        return Err(ConnectError::internal(format!(
            "failed to sync instance: {instance}: failed to get server version: NOPERM {reason}"
        )));
    }
    if reply != "+OK" {
        return Err(failed());
    }
    Ok(stream)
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
        let mut stream = connect(source, secret, instance).await?;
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

pub(in crate::auth) async fn schema(
    source: &Value,
    secret: &str,
    instance: &str,
    name: &str,
) -> Result<Snapshot, ConnectError> {
    let n = name.parse::<u16>().map_err(|_| unsupported())?;
    if n.to_string() != name {
        return Err(unsupported());
    }
    let read_at = SystemTime::now();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = connect(source, secret, instance).await?;
        if n > 0 {
            command(&mut stream, &[b"SELECT", name.as_bytes()]).await?;
            if line(&mut stream).await? != "+OK" {
                return Err(failed());
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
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
            json!({"host":"example.com"}),
            json!({"additionalAddresses":[]}),
        ] {
            let mut source = json!({"host":"127.0.0.1","port":"6379"});
            source
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert!(
                matches!(connect(&source,"","test").await,Err(e) if e.code==connectrpc::ErrorCode::Unimplemented)
            );
        }
    }
}
