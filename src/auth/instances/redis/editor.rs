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
    Window(usize),
    Rank,
    Expiry,
    KeyType,
}

fn index(raw: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(raw).ok()?;
    let value = text.parse::<i64>().ok()?;
    (value.to_string() == text).then_some(value)
}

// Endpoints must use the same origin. A request such as 0 -1 could
// otherwise return the entire collection regardless of the window budget.
fn window(first: &[u8], last: &[u8]) -> Option<usize> {
    let (start, end) = (index(first)?, index(last)?);
    if start.is_negative() != end.is_negative() || start > end {
        return None;
    }
    let distance = start.abs_diff(end);
    if distance >= 16 {
        return None;
    }
    Some(distance as usize + 1)
}

pub(in crate::auth) struct Read<'a> {
    statement: &'a str,
    args: Vec<Vec<u8>>,
    reply: Reply,
}

fn parse(statement: &str) -> Option<Read<'_>> {
    // The editor and migration executor share quoting syntax but have
    // separate command allowlists. Forward only the exact validated bytes.
    if statement.len() > 16384 {
        return None;
    }
    let args = super::arguments(statement)?;
    let (verb, keys) = args.split_first()?;
    if !(1..=16).contains(&keys.len())
        || !verb.iter().all(u8::is_ascii_alphabetic)
        || !keys.iter().all(|key| {
            key.len() <= 512
                && std::str::from_utf8(key)
                    .is_ok_and(|s| !s.chars().any(|c| c.is_control() || c == ';'))
        })
    {
        return None;
    }
    let reply = match (verb.to_ascii_uppercase().as_slice(), keys) {
        (b"GET", [_]) | (b"HGET" | b"ZSCORE", [_, _]) => Reply::Bulk,
        (b"LINDEX", [_, position]) => {
            index(position)?;
            Reply::Bulk
        }
        (b"LRANGE" | b"ZRANGE" | b"ZREVRANGE", [_, first, last]) => {
            Reply::Window(window(first, last)?)
        }
        (b"ZRANK" | b"ZREVRANK", [_, _]) => Reply::Rank,
        (b"TTL" | b"PTTL", [_]) => Reply::Expiry,
        (b"TYPE", [_]) => Reply::KeyType,
        (b"STRLEN" | b"HLEN" | b"LLEN" | b"SCARD" | b"ZCARD", [_])
        | (b"HEXISTS" | b"HSTRLEN" | b"SISMEMBER", [_, _])
        | (b"EXISTS", _) => Reply::Integer,
        (b"MGET", _) => Reply::Array(keys.len()),
        (b"HMGET", [_, fields @ ..]) if !fields.is_empty() => Reply::Array(fields.len()),
        _ => return None,
    };
    Some(Read {
        statement,
        args,
        reply,
    })
}

pub(in crate::auth) fn statements(script: &str) -> Option<Vec<Read<'_>>> {
    let lines: Vec<_> = script
        .lines()
        .map(|s| s.trim_matches([' ', '\t', '\r']))
        .filter(|s| !s.is_empty())
        .take(9)
        .collect();
    if !(1..=8).contains(&lines.len()) {
        return None;
    }
    let mut commands = Vec::with_capacity(lines.len());
    let mut keys = 0;
    for line in &lines {
        let parsed = parse(line)?;
        let args = &parsed.args;
        keys += match parsed.reply {
            Reply::Window(n) => n.max(args.len() - 1),
            _ => args.len() - 1,
        };
        commands.push(parsed);
    }
    (keys <= 16).then_some(commands)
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
    statements: Vec<Read<'_>>,
) -> Result<QueryResponse, ConnectError> {
    let mut stream = database_session(source, secret, Operation::Query, database).await?;
    let mut results = Vec::with_capacity(statements.len());
    for Read {
        statement,
        args,
        reply,
    } in statements
    {
        let args: Vec<_> = args.iter().map(Vec::as_slice).collect();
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
        } else if let Reply::Array(limit) | Reply::Window(limit) = reply {
            let count = header
                .strip_prefix('*')
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(failed)?;
            if count > limit
                || (matches!(reply, Reply::Array(_)) && count != limit)
                || header != format!("*{count}")
            {
                return Err(failed());
            }
            for i in 1..=count {
                let header = line(&mut stream).await?;
                let value = if matches!(reply, Reply::Window(_)) {
                    Kind::StringValue(bulk(&mut stream, &header).await?)
                } else {
                    scalar(&mut stream, &header, false).await?
                };
                result.rows.push(row(i as i32, value));
            }
        } else {
            let value = match reply {
                Reply::Rank if header == "$-1" => Kind::NullValue(Default::default()),
                Reply::Expiry if matches!(header.as_str(), ":-1" | ":-2") => {
                    Kind::StringValue(header[1..].to_owned())
                }
                Reply::KeyType => {
                    let ty = header
                        .strip_prefix('+')
                        .filter(|s| {
                            matches!(
                                *s,
                                "none" | "string" | "list" | "set" | "zset" | "hash" | "stream"
                            )
                        })
                        .ok_or_else(failed)?;
                    Kind::StringValue(ty.to_owned())
                }
                _ => scalar(&mut stream, &header, !matches!(reply, Reply::Bulk)).await?,
            };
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
    fn decoded_arguments_apply_the_read_budget_before_connecting() {
        let reads = statements(r#"hmget hash 'họ tên' "a\x20b" ''"#).unwrap();
        assert_eq!(reads[0].args[2], "họ tên".as_bytes());
        assert_eq!(reads[0].args[3], b"a b");
        assert!(reads[0].args[4].is_empty());
        assert!(statements(&format!("GET '{}'", "a".repeat(513))).is_none());
        assert!(statements(&format!("MGET {}", "'a b' ".repeat(17))).is_none());
    }

    #[test]
    fn windows_bound_the_whole_batch_before_execution() {
        assert!(statements("LRANGE q 0 15").is_some());
        assert!(statements("ZRANGE z -16 -1").is_some());
        assert!(statements("ZREVRANGE z 1 2\nTTL z\nTYPE z\nZRANK z a").is_some());
        for bad in [
            "LRANGE q 0 -1",
            "ZRANGE z -1 1",
            "LRANGE q 00 2",
            "ZRANGE z 0 16",
            "ZREVRANGE z -17 -1",
            "LRANGE q 8 7",
            "ZRANGE z 0 2 WITHSCORES",
            "LRANGE q 0 8\nZRANGE z 0 7",
            "ZRANGE z 0 4\nDEL z",
            "EXPIRE q 20",
            "LRANGE q -9223372036854775808 -1",
            "LRANGE q 0 9223372036854775807",
        ] {
            assert!(statements(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn field_replies_and_signed_indexes_are_bounded() {
        assert!(matches!(
            parse("HMGET h a b a"),
            Some(Read {
                reply: Reply::Array(3),
                ..
            })
        ));
        assert!(statements("LINDEX l -1\nSCARD s\nHGET h x\nZSCORE z m").is_some());
        assert!(statements(&format!("HMGET h {}", "a ".repeat(16))).is_none());
        assert!(statements(&format!("HMGET h {}", "a ".repeat(15))).is_some());
    }

    #[test]
    fn validate_the_batch_and_reject_database_switches() {
        assert_eq!(
            statements("GET a:b\r\nEXISTS x-1")
                .map(|v| v.into_iter().map(|r| r.statement).collect::<Vec<_>>()),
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
            "GET 'unclosed",
            "GET a\n'COMMAND' INFO",
            "GET a\nS\\ET x y",
            "GET a\n\"SELECT\" 1",
            "MGET \"a\\x00b\"",
            "GET x\nHSET h a 'b'",
            "GET a\0b",
        ] {
            assert!(statements(script).is_none());
        }
        assert!(statements(&"GET a\n".repeat(9)).is_none());
        assert!(statements(&format!("MGET {}", "key ".repeat(17))).is_none());
    }
}
