//! Parse every line before borrowing a connection. The editor accepts only
//! bounded, read-only commands on literal keys in the authorized database.
use super::{Operation, Session, bulk, command, database_session, failed, line};
use crate::auth::wire::bytebase::v1::{
    __buffa::oneof::row_value::Kind, QueryResponse, QueryResult, QueryRow, RowValue,
};
use connectrpc::ConnectError;
use serde_json::Value;
use std::time::Instant;

#[derive(Clone, Copy)]
enum Reply {
    Bulk,
    Integer,
    Array(usize),
}

fn parse(statement: &str) -> Option<(Vec<&[u8]>, Reply)> {
    // Bound allocation even if a line has thousands of operands.
    let args: Vec<_> = statement
        .split_ascii_whitespace()
        .take(18)
        .map(str::as_bytes)
        .collect();
    let (verb, keys) = args.split_first()?;
    if !(1..=16).contains(&keys.len())
        || !keys.iter().all(|key| {
            key.len() <= 512
                && key
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(b))
        })
    {
        return None;
    }
    let reply = match (*verb, keys) {
        (b"GET", [_]) | (b"HGET" | b"ZSCORE", [_, _]) => Reply::Bulk,
        (b"LINDEX", [_, index]) => {
            let raw = std::str::from_utf8(index).ok()?;
            if raw.parse::<i64>().ok()?.to_string() != raw {
                return None;
            }
            Reply::Bulk
        }
        (b"STRLEN" | b"HLEN" | b"LLEN" | b"SCARD" | b"ZCARD", [_])
        | (b"HEXISTS" | b"HSTRLEN" | b"SISMEMBER", [_, _])
        | (b"EXISTS", _) => Reply::Integer,
        (b"MGET", _) => Reply::Array(keys.len()),
        (b"HMGET", [_, fields @ ..]) if !fields.is_empty() => Reply::Array(fields.len()),
        _ => return None,
    };
    Some((args, reply))
}

pub(in crate::auth) fn statements(script: &str) -> Option<Vec<&str>> {
    let lines: Vec<_> = script
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(9)
        .collect();
    if !(1..=8).contains(&lines.len()) {
        return None;
    }
    let mut keys = 0;
    for line in &lines {
        keys += parse(line)?.0.len() - 1;
    }
    (keys <= 16).then_some(lines)
}

async fn scalar(stream: &mut Session, header: &str, integer: bool) -> Result<Kind, ConnectError> {
    if integer {
        let n = header
            .strip_prefix(':')
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(failed)?;
        Ok(Kind::StringValue(n.to_string()))
    } else if header == "$-1" {
        Ok(Kind::NullValue(Default::default()))
    } else {
        Ok(Kind::StringValue(bulk(stream, header).await?))
    }
}

// Move bulk strings directly into the response shared by Query and Export.
fn row(index: i32, value: Kind) -> QueryRow {
    let cell = |kind| RowValue {
        kind: Some(kind),
        ..Default::default()
    };
    QueryRow {
        values: vec![cell(Kind::Int32Value(index)), cell(value)],
        ..Default::default()
    }
}

pub(in crate::auth) async fn read(
    source: &Value,
    secret: &str,
    database: &str,
    statements: Vec<&str>,
) -> Result<QueryResponse, ConnectError> {
    let mut stream = database_session(source, secret, Operation::Query, database).await?;
    let mut results = Vec::with_capacity(statements.len());
    for statement in statements {
        let (args, reply) = parse(statement).ok_or_else(failed)?;
        let started = Instant::now();
        command(&mut stream, &args).await?;
        let header = line(&mut stream).await?;
        let mut result = QueryResult {
            statement: statement.to_owned(),
            column_names: vec!["#".into(), "Value".into()],
            column_type_names: vec!["INT".into(), "TEXT".into()],
            ..Default::default()
        };
        // A Redis command error preserves prior results but stops the batch.
        // Only forward this fixed diagnostic, never arbitrary server text.
        const WRONG_TYPE: &str =
            "WRONGTYPE Operation against a key holding the wrong kind of value";
        let rejected = header.strip_prefix('-') == Some(WRONG_TYPE);
        if rejected {
            result.error = WRONG_TYPE.to_owned();
        } else if let Reply::Array(count) = reply {
            if header != format!("*{count}") {
                return Err(failed());
            }
            for i in 1..=count {
                let header = line(&mut stream).await?;
                let value = scalar(&mut stream, &header, false).await?;
                result.rows.push(row(i as i32, value));
            }
        } else {
            let value = scalar(&mut stream, &header, matches!(reply, Reply::Integer)).await?;
            result.rows.push(row(1, value));
        }
        result.rows_count = result.rows.len() as i64;
        result.latency = buffa::MessageField::some(started.elapsed().into());
        results.push(result);
        if rejected {
            break;
        }
    }
    Ok(QueryResponse {
        results,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field_replies_and_signed_indexes_are_bounded() {
        assert!(matches!(parse("HMGET h a b a"), Some((_, Reply::Array(3)))));
        assert!(statements("LINDEX l -1\nSCARD s\nHGET h x\nZSCORE z m").is_some());
        assert!(statements(&format!("HMGET h {}", "a ".repeat(16))).is_none());
        assert!(statements(&format!("HMGET h {}", "a ".repeat(15))).is_some());
    }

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
            "LINDEX x 00",
            "LINDEX x -0",
            "LINDEX x 9223372036854775808",
            "ZCARD z extra",
            "SISMEMBER s",
            "HEXISTS h",
            "HMGET h",
            "HGET h first\nHSET h first changed",
            "LRANGE l 0 -1",
            "SMEMBERS s",
            "HGETALL h",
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
