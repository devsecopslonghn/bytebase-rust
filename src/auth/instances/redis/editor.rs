//! Parse every line before borrowing a connection. The editor accepts only
//! bounded, read-only commands on literal keys in the authorized database.
use super::{Operation, Session, bulk, command, database_session, failed, line};
use crate::auth::wire::bytebase::v1::QueryResponse;
use connectrpc::ConnectError;
use serde_json::{Value, json};
use std::time::Instant;

fn parse(statement: &str) -> Option<Vec<&[u8]>> {
    let args: Vec<_> = statement
        .split_ascii_whitespace()
        .map(str::as_bytes)
        .collect();
    let (verb, keys) = args.split_first()?;
    match *verb {
        b"GET" | b"STRLEN" if keys.len() == 1 => {}
        b"EXISTS" | b"MGET" if (1..=16).contains(&keys.len()) => {}
        _ => return None,
    }
    keys.iter()
        .all(|key| {
            key.len() <= 512
                && key
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(b))
        })
        .then_some(args)
}

pub(in crate::auth) fn statements(script: &str) -> Option<Vec<&str>> {
    let lines: Vec<_> = script
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !(1..=8).contains(&lines.len()) {
        return None;
    }
    let mut keys = 0;
    for line in &lines {
        keys += parse(line)?.len() - 1;
    }
    (keys <= 16).then_some(lines)
}

async fn scalar(stream: &mut Session, integer: bool) -> Result<Value, ConnectError> {
    let header = line(stream).await?;
    if integer {
        let n = header
            .strip_prefix(':')
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(failed)?;
        Ok(json!({"stringValue": n.to_string()}))
    } else if header == "$-1" {
        Ok(json!({"nullValue":null}))
    } else {
        Ok(json!({"stringValue":bulk(stream,&header).await?}))
    }
}

pub(in crate::auth) async fn read(
    source: &Value,
    secret: &str,
    database: &str,
    statements: Vec<&str>,
) -> Result<QueryResponse, ConnectError> {
    let mut stream = database_session(source, secret, Operation::Query, database).await?;
    let mut results = Vec::new();
    for statement in statements {
        let args = parse(statement).ok_or_else(failed)?;
        let array = args[0] == b"MGET";
        let count = if array { args.len() - 1 } else { 1 };
        let started = Instant::now();
        command(&mut stream, &args).await?;
        if array && line(&mut stream).await? != format!("*{count}") {
            return Err(failed());
        }
        let mut rows = Vec::new();
        for i in 1..=count {
            let value = scalar(&mut stream, matches!(args[0], b"EXISTS" | b"STRLEN")).await?;
            // The pinned Redis driver preserves each MGET element regardless of SQL LIMIT.
            rows.push(json!({"values":[{"int32Value":i},value]}));
        }
        let elapsed = started.elapsed();
        results.push(json!({"statement":statement,"columnNames":["#","Value"],"columnTypeNames":["INT","TEXT"],
            "rowsCount":rows.len().to_string(),"rows":rows,
            "latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos())}));
    }
    serde_json::from_value(json!({"results":results})).map_err(|_| failed())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validate_the_batch_and_reject_database_switches() {
        assert_eq!(
            statements("GET a:b\r\nEXISTS x-1"),
            Some(vec!["GET a:b", "EXISTS x-1"])
        );
        for script in [
            "",
            "GET",
            "GET x y",
            "GET a\nSET b c",
            "SELECT 2\nGET b",
            "MGET x;GET y",
            "GET 'x'",
            "GET a\0b",
        ] {
            assert!(statements(script).is_none());
        }
        assert!(statements(&"GET a\n".repeat(9)).is_none());
        assert!(statements(&format!("MGET {}", "key ".repeat(17))).is_none());
    }
}
