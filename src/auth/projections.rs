//! Recognize whole constant SELECT batches without splitting string literals.
pub(super) mod reports;
use regex::Regex;
use std::sync::LazyLock;

// Backslash escapes depend on server configuration. Only doubled quotes
// are unambiguous across the two supported SQL dialects.
const LITERAL: &str =
    r"(?:-?[0-9]{1,18}(?:\.[0-9]{1,18})?|(?i-u:TRUE|FALSE|NULL)|'(?:[^'\\\x00-\x1f]|'')*')";
fn statement(atom: &str) -> Regex {
    Regex::new(&format!(
        r"\A[ \t\r\n]*(?i-u:SELECT)[ \t\r\n]+{atom}(?:[ \t\r\n]*,[ \t\r\n]*{atom})*[ \t\r\n]*(?:;|\z)"
    )).unwrap()
}

pub(super) fn constant_projections(sql: &str) -> bool {
    static SELECT: LazyLock<Regex> = LazyLock::new(|| statement(LITERAL));
    visit(sql, &SELECT, |_| true)
}

// Parse each editor batch once using the target dialect.
pub(super) fn mysql_projections(sql: &str) -> Option<Vec<&str>> {
    parse_projections(sql, true)
}

fn mysql_cast(value: &str, ty: &str) -> Option<&'static str> {
    let null = value.eq_ignore_ascii_case("NULL");
    match ty.to_ascii_uppercase().as_str() {
        "SIGNED" if null || value.parse::<i64>().is_ok() => Some("number"),
        "UNSIGNED" if null || value.parse::<u64>().is_ok() => Some("unsigned"),
        dt if dt == "DATETIME" || dt.starts_with("DATETIME(") => cast_class(value, "timestamp"),
        "DATE" => cast_class(value, "date"),
        t if t == "TIME" || t.starts_with("TIME(") => cast_class(value, "time"),
        "CHAR" => cast_class(value, "text"),
        "BINARY" if null || value.starts_with('\'') => Some("binary"),
        binary if binary.starts_with("BINARY(") && (null || value.starts_with('\'')) => {
            let width = binary
                .strip_prefix("BINARY(")?
                .strip_suffix(')')?
                .parse::<usize>()
                .ok()?;
            (1..=255).contains(&width).then_some("binary")
        }
        decimal if decimal.starts_with("DECIMAL(") => cast_class(value, decimal),
        _ => None,
    }
}

// Keep network input to ordinary IP notation. CIDR requires a network
// address, while INET may preserve host bits alongside the prefix.
fn network(value: &str, subnet: bool) -> bool {
    let (address, prefix) = match value.split_once('/') {
        Some((address, mask)) if !mask.is_empty() && mask.bytes().all(|c| c.is_ascii_digit()) => {
            let Ok(bits) = mask.parse::<u32>() else {
                return false;
            };
            (address, Some(bits))
        }
        Some(_) => return false,
        None => (value, None),
    };
    let (width, zeros) = match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => (32, ip.to_bits().trailing_zeros()),
        Ok(std::net::IpAddr::V6(ip)) => (128, ip.to_bits().trailing_zeros()),
        Err(_) => return false,
    };
    prefix.is_none_or(|bits| bits <= width && (!subnet || width - bits <= zeros))
}

// A typed NULL participates in UNION type resolution. Keep the accepted
// input formats independent of DateStyle and reject unsupported casts
// before sending any part of a batch to the target.
fn cast_class(value: &str, ty: &str) -> Option<&'static str> {
    static UUID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?i-u:[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})\z").unwrap()
    });
    static TIME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,6})?\z").unwrap()
    });
    let null = value.eq_ignore_ascii_case("null");
    let quoted = value.strip_prefix('\'').and_then(|s| s.strip_suffix('\''));
    let date = |s: &str| {
        s.len() == 10
            && !s.starts_with("0000")
            && s.as_bytes()[0].is_ascii_digit()
            && chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok_and(|d| d.to_string() == s)
    };
    // Only the validated temporal spellings can carry a zone clause.
    let ty = match ty.split_once(' ') {
        Some((_, zone)) if zone.eq_ignore_ascii_case("with time zone") => "timestamptz",
        Some((base, zone)) if zone.eq_ignore_ascii_case("without time zone") => base,
        _ => ty,
    };
    if let Some((kind, args)) = ty.split_once('(') {
        let args = args.strip_suffix(')')?;
        if matches!(
            kind.to_ascii_lowercase().as_str(),
            "time" | "timestamp" | "timestamptz"
        ) {
            // The grammar already bounded precision to a single digit in 0..=6.
            return cast_class(value, kind);
        }
        if kind.eq_ignore_ascii_case("varchar") {
            return (null || quoted.is_some()).then_some("text");
        }
        // Restrict numeric casts to values that already fit. Rounding
        // into an extra integer digit can otherwise fail mid-batch.
        let (precision, scale) = args.split_once(',').unwrap_or((args, "0"));
        let scale = scale.trim_ascii().parse::<usize>().ok()?;
        let digits = precision.parse::<usize>().ok()?.checked_sub(scale)?;
        if !null {
            let raw = value.strip_prefix('-').unwrap_or(value);
            let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
            if !whole.as_bytes()[0].is_ascii_digit()
                || whole.trim_start_matches('0').len() > digits
                || fraction.len() > scale
            {
                return None;
            }
        }
        return Some("number");
    }
    match ty.to_ascii_lowercase().as_str() {
        // PostgreSQL checks the cast before unary minus and reports
        // range errors in the result of the failing statement.
        "smallint" | "int2" | "integer" | "int" | "int4" | "bigint" | "int8"
            if null || value.parse::<i64>().is_ok() =>
        {
            Some("number")
        }
        "numeric" | "decimal" | "real" | "float4" | "float8" | "float"
            if null || value.starts_with('-') || value.as_bytes()[0].is_ascii_digit() =>
        {
            Some("number")
        }
        "boolean" | "bool"
            if null
                || value.eq_ignore_ascii_case("true")
                || value.eq_ignore_ascii_case("false") =>
        {
            Some("bool")
        }
        "text" | "varchar" if null || quoted.is_some() => Some("text"),
        "bytea" if null || quoted.is_some() => Some("bytea"),
        "bit" | "varbit" if null || quoted.is_some_and(|s| s.bytes().all(|b| matches!(b,b'0'|b'1'))) => {
            Some(if ty.eq_ignore_ascii_case("bit") {"bit"} else {"varbit"})
        }
        "json" | "jsonb"
            if null
                || quoted.is_some_and(|s| {
                    serde_json::from_str::<serde_json::Value>(&s.replace("''", "'")).is_ok()
                }) =>
        {
            Some(if ty.eq_ignore_ascii_case("jsonb") {
                "jsonb"
            } else {
                "json"
            })
        }
        "inet" if null || quoted.is_some_and(|s| network(s, false)) => Some("inet"),
        "cidr" if null || quoted.is_some_and(|s| network(s, true)) => Some("cidr"),
        "macaddr"
            if null
                || quoted.is_some_and(|s| {
                    s.len() == 17
                        && s.split(':').all(|part| {
                            part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                }) =>
        {
            Some("macaddr")
        }
        "uuid" if null || quoted.is_some_and(|s| UUID.is_match(s)) => Some("uuid"),
        "time" if null || quoted.is_some_and(|s| TIME.is_match(s)) => Some("time"),
        "timestamptz" if null || quoted.is_some_and(|s| {
            // Explicit offsets keep interpretation independent of the session
            // zone, including repeated wall-clock times at DST transitions.
            static ZONED: LazyLock<Regex> = LazyLock::new(||Regex::new(
                r"\A(?:19[7-9][0-9]|20[0-9]{2})-[0-9]{2}-[0-9]{2}[T ](?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,6})?(?:Z|[+-](?:0[0-9]|1[0-4]):[0-5][0-9])\z"
            ).unwrap());
            ZONED.is_match(s) && chrono::DateTime::parse_from_rfc3339(s).is_ok()
        }) => Some("timestamptz"),
        "timestamp"
            if null
                || quoted.is_some_and(|s| {
                    s.split_once(' ')
                        .is_some_and(|(d, t)| date(d) && TIME.is_match(t))
                }) =>
        {
            Some("timestamp")
        }
        "date" if null || quoted.is_some_and(date) => Some("date"),
        _ => None,
    }
}

// An explicit AS cannot consume a clause
// boundary. Keep the review and plan-check recognizer dialect-neutral.
pub(super) fn projection_statements(sql: &str) -> Option<Vec<&str>> {
    parse_projections(sql, false)
}

fn parse_projections(sql: &str, mysql: bool) -> Option<Vec<&str>> {
    static MYSQL_COLUMN: LazyLock<Regex> = LazyLock::new(|| {
        let ty = r"(?i-u:SIGNED|UNSIGNED|DATE|(?:DATETIME|TIME)(?:\([0-6]\))?|CHAR|BINARY(?:\([1-9][0-9]{0,2}\))?|DECIMAL\((?:[1-9]|1[0-8]), ?[0-9]\))";
        let binary = r"(?:[xX]'(?:[0-9a-fA-F]{2})*'|[bB]'[01]{1,64}')";
        let cast = format!(r"(?i-u:CAST)\(({LITERAL})[ \t]+(?i-u:AS)[ \t]+({ty})\)");
        Regex::new(&format!(
            r"\A(?:{cast}|({LITERAL}|{binary}))(?:[ \t]+(?i-u:AS)[ \t]+(?:(?i-u:[a-z_][a-z_0-9]{{0,62}})|`[a-zA-Z_][a-zA-Z_ 0-9]{{0,62}}`))?"
        )).unwrap()
    });
    static MYSQL_END: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?i-u:(?:[ \t\r\n]+LIMIT[ \t\r\n]+[0-9]{1,9}(?:(?:[ \t\r\n]+OFFSET[ \t\r\n]+|[ \t\r\n]*,[ \t\r\n]*)[0-9]{1,9})?)?[ \t\r\n]*)(?:;|\z)").unwrap()
    });
    static COLUMN: LazyLock<Regex> = LazyLock::new(|| {
        let sized = super::postgres_types::SIZED;
        let temporal = r"(?:timestamptz(?:\([0-6]\))?|timestamp(?:\([0-6]\))?(?: with(?:out)? time zone)?|time(?:\([0-6]\))?(?: without time zone)?)";
        let alias = r#"(?:(?i-u:[a-z_][a-z_0-9]{0,62})|"(?:[^"\\\x00-\x1f]|"")+")"#;
        Regex::new(&format!(r"\A({LITERAL}|'\\x(?:[0-9a-fA-F]{{2}})*')(?:[ \t]*::[ \t]*((?i-u:{sized}|{temporal}|[a-z][a-z0-9]{{0,8}})))?(?:[ \t]+(?i-u:AS)[ \t]+{alias})?")).unwrap()
    });
    static SELECT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A(?i-u:SELECT)[ \t\r\n]+").unwrap());
    static UNION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A[ \t\r\n]+(?i-u:UNION)[ \t\r\n]+(?i-u:ALL)[ \t\r\n]+").unwrap()
    });
    // Ordinals refer only to projected values. Named expressions and
    // functions could introduce dependencies outside the authorized batch.
    static ORDER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A(?i-u:[ \t\r\n]+ORDER[ \t\r\n]+BY[ \t\r\n]+)").unwrap());
    static KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?i-u:([1-9][0-9]{0,2})(?:[ \t\r\n]+(?:ASC|DESC))?([ \t\r\n]+NULLS[ \t\r\n]+(?:FIRST|LAST))?)").unwrap()
    });
    static END: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?i-u:(?:[ \t\r\n]+LIMIT[ \t\r\n]+[0-9]{1,9})?(?:[ \t\r\n]+OFFSET[ \t\r\n]+[0-9]{1,9})?[ \t\r\n]*)(?:;|\z)").unwrap()
    });
    const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    let column = if mysql { &*MYSQL_COLUMN } else { &*COLUMN };
    let end = if mysql { &*MYSQL_END } else { &*END };
    let mut statements = Vec::new();
    let mut rest = sql.trim_end_matches(SPACE);
    while !rest.is_empty() {
        if statements.len() >= 32 {
            return None;
        }
        let original = rest;
        rest = rest.trim_start_matches(SPACE);
        let mut columns = Vec::new();
        for arm in 0..32 {
            rest = &rest[SELECT.find(rest)?.end()..];
            let mut width = 0;
            loop {
                let col = column.captures(rest)?;
                let value = col.get(1).or_else(|| col.get(3))?.as_str();
                // Only accept a backslash in an explicitly typed bytea hex literal.
                if value.contains('\\')
                    && !col
                        .get(2)
                        .is_some_and(|ty| ty.as_str().eq_ignore_ascii_case("bytea"))
                {
                    return None;
                }
                // PostgreSQL resolves chained UNIONs left to right. Two
                // leading untyped NULLs resolve to text before the next arm.
                let class = if let Some(ty) = col.get(2) {
                    Some(if mysql {
                        mysql_cast(value, ty.as_str())?
                    } else {
                        cast_class(value, ty.as_str())?
                    })
                } else if mysql && value.starts_with(['b', 'B', 'x', 'X']) {
                    Some("binary")
                } else if value.eq_ignore_ascii_case("null") {
                    None
                } else if value.starts_with('\'') {
                    Some("text")
                } else if value.as_bytes()[0].is_ascii_alphabetic() {
                    Some("bool")
                } else {
                    Some("number")
                };
                if arm == 0 {
                    columns.push(class);
                } else {
                    let current = columns.get_mut(width)?;
                    match (*current, class) {
                        (None, None) if !mysql => *current = Some("text"),
                        (None, known) => *current = known,
                        (Some(a), Some(b)) if a != b => return None,
                        _ => {}
                    }
                }
                width += 1;
                rest = &rest[col.get(0)?.end()..];
                let Some(next) = rest.trim_start_matches(SPACE).strip_prefix(',') else {
                    break;
                };
                rest = next.trim_start_matches(SPACE);
            }
            if width != columns.len() {
                return None;
            }
            let Some(join) = UNION.find(rest) else { break };
            if arm == 31 || width > 64 {
                return None;
            }
            rest = &rest[join.end()..];
        }
        if let Some(order) = ORDER.find(rest) {
            rest = &rest[order.end()..];
            let mut keys = 0;
            loop {
                let key = KEY.captures(rest)?;
                keys += 1;
                if (mysql && key.get(2).is_some())
                    || keys > 16
                    // Plain JSON has no PostgreSQL ordering operator.
                    || *columns.get(key[1].parse::<usize>().ok()?.checked_sub(1)?)? == Some("json")
                {
                    return None;
                }
                rest = &rest[key.get(0)?.end()..];
                let Some(next) = rest.trim_start_matches(SPACE).strip_prefix(',') else {
                    break;
                };
                rest = next.trim_start_matches(SPACE);
            }
        }
        rest = &rest[end.find(rest)?.end()..];
        statements.push(&original[..original.len() - rest.len()]);
    }
    (!statements.is_empty()).then_some(statements)
}

// On validated projections replace only the count. In MySQL LIMIT offset,count
// the first literal is the offset. PostgreSQL never accepts that syntax.
// A quoted literal or alias would end in a quote instead of a digit.
pub(super) fn limit_projection(sql: &str, limit: i32) -> std::borrow::Cow<'_, str> {
    static LIMIT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i-u:[ \t\r\n]+LIMIT[ \t\r\n]+(?:[0-9]{1,9}[ \t\r\n]*,[ \t\r\n]*)?([0-9]{1,9})(?:[ \t\r\n]+OFFSET[ \t\r\n]+[0-9]{1,9})?)\z").unwrap()
    });
    if limit <= 0 {
        return sql.into();
    }
    let body = sql
        .strip_suffix(';')
        .unwrap_or(sql)
        .trim_end_matches([' ', '\t', '\r', '\n']);
    if let Some(captures) = LIMIT.captures(body) {
        let value = captures.get(1).unwrap();
        if value.as_str().parse::<i32>().unwrap() <= limit {
            return sql.into();
        }
        return format!("{}{limit}{}", &body[..value.start()], &sql[value.end()..]).into();
    }
    format!("{body} LIMIT {limit}{}", &sql[body.len()..]).into()
}

fn visit<'a>(sql: &'a str, select: &Regex, mut accept: impl FnMut(&'a str) -> bool) -> bool {
    let mut rest = sql.trim_end_matches([' ', '\t', '\r', '\n']);
    while let Some(m) = select.find(rest) {
        if !accept(m.as_str()) {
            return false;
        }
        rest = &rest[m.end()..];
        if rest.is_empty() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn temporal_modifiers_are_dialect_specific_and_bounded() {
        for digits in 0..=6 {
            let pg = format!(
                "SELECT '2000-02-29 12:34:56'::timestamp({digits}), NULL::timestamptz({digits}), '00:00:00'::time({digits})"
            );
            let mysql = format!(
                "SELECT CAST('2000-02-29 12:34:56' AS DATETIME({digits})), CAST(NULL AS TIME({digits}))"
            );
            assert!(projection_statements(&pg).is_some());
            assert!(super::mysql_projections(&mysql).is_some());
            assert!(!super::constant_projections(&pg));
        }
        assert!(projection_statements("SELECT '2024-01-01T03:00:00Z'::TIMESTAMP(3) WITH TIME ZONE, '01:00:00'::time without time zone").is_some());
        assert!(
            projection_statements("SELECT '2024-01-01 03:00:00'::timestamp with time zone")
                .is_none()
        );
        assert!(projection_statements("SELECT NULL::time with time zone").is_none());
        for bad in ["7", "01", "-1", "", "now()", "1+1"] {
            assert!(
                projection_statements(&format!("SELECT 1; SELECT NULL::timestamp({bad})"))
                    .is_none()
            );
            assert!(
                super::mysql_projections(&format!("SELECT 1; SELECT CAST(NULL AS TIME({bad}))"))
                    .is_none()
            );
        }
        assert!(projection_statements("SELECT '2025-01-01 00:00:00'::timestamptz(0)").is_none());
        assert!(super::mysql_projections("SELECT CAST('24:01:00' AS TIME)").is_none());
    }

    #[test]
    fn zoned_timestamps_require_an_explicit_offset() {
        for value in ["2024-02-29T23:59:59.000001Z", "2025-03-01 00:00:00+05:45"] {
            assert!(projection_statements(&format!("SELECT '{value}'::timestamptz;")).is_some());
        }
        for value in [
            "2025-02-29T00:00:00Z",
            "2025-03-01 00:00:00",
            "now",
            "2025-03-01 00:00:00+24:00",
        ] {
            assert!(projection_statements(&format!("SELECT '{value}'::timestamptz;")).is_none());
        }
    }

    #[test]
    fn binary_casts_are_restricted_to_editor_literals() {
        for sql in [
            r"SELECT '\x00FF'::bytea, '10'::varbit, '1'::bit;",
            "SELECT ''::bytea UNION ALL SELECT NULL::BYTEA;",
        ] {
            assert!(projection_statements(sql).is_some());
            assert!(mysql_projections(sql).is_none());
            assert!(!constant_projections(sql));
        }
        for sql in [
            r"SELECT '\xF'::bytea;",
            r"SELECT '\x20';",
            r"SELECT '\x41'::text;",
            r"SELECT '\123'::bytea;",
            "SELECT '102'::varbit;",
            "SELECT 1::bytea;",
            "SELECT NULL::bit UNION ALL SELECT NULL::bytea;",
        ] {
            assert!(projection_statements(sql).is_none(), "{sql}");
        }
    }

    #[test]
    fn validate_json_and_network_literals_before_execution() {
        for sql in [
            r#"SELECT '{"name":"O''Brien","k":[1,true]}'::jsonb ORDER BY 1;"#,
            "SELECT NULL::json, '[]'::JSONB UNION ALL SELECT 'null'::json, NULL::jsonb ORDER BY 2;",
            "SELECT '192.0.2.1/24'::inet, '2001:db8::/32'::cidr, '02:AA:bb:cc:00:11'::macaddr;",
        ] {
            assert!(super::projection_statements(sql).is_some(), "{sql}");
            assert!(super::mysql_projections(sql).is_none());
            assert!(!super::constant_projections(sql));
        }
        for sql in [
            "SELECT 1; SELECT '{bad}'::json;",
            "SELECT 'null'::json ORDER BY 1;",
            "SELECT '{}'::json UNION ALL SELECT '{}'::jsonb;",
            "SELECT '192.0.2.3/24'::cidr;",
            "SELECT '1.2.3.4/33'::inet;",
            "SELECT '2001:db8::1/129'::inet;",
            "SELECT 'invalid'::macaddr;",
            "SELECT 1::jsonb;",
            "SELECT '[]'::jsonb FROM items;",
        ] {
            assert!(super::projection_statements(sql).is_none(), "{sql}");
        }
    }

    #[test]
    fn typed_editor_literals_preserve_union_classes() {
        for sql in [
            "SELECT '23:59:59.999999'::time, '1970-01-01 00:00:00'::timestamp;",
            "SELECT -12.3::numeric(5, 2), 'abc'::varchar(2), 0.01::decimal(2,2);",
            "SELECT 0.1::REAL, 1::float8 UNION ALL SELECT 1::float4, NULL::float;",
            "SELECT 32768::int2, -2147483649::integer;",
            "SELECT -32768::SMALLINT, 2147483647 :: Int, 9007199254740993::int8;",
            "SELECT '2024-02-29'::date AS day UNION ALL SELECT NULL::date;",
            "SELECT NULL::UUID UNION ALL SELECT 'AABBCCDD-0000-1111-2222-333344445555'::uuid;",
            "SELECT '::date'::varchar, FALSE::bool, -0.125::decimal UNION ALL SELECT 'a', TRUE, 1;",
        ] {
            assert!(projection_statements(sql).is_some(), "{sql}");
            assert!(!constant_projections(sql));
        }
        for sql in [
            "SELECT '24:00:01'::time",
            "SELECT '23:59:58.9999999'::time",
            "SELECT '2026-01-01 00:00:00+03'::timestamp",
            "SELECT 'now'::timestamp",
            "SELECT 'NaN'::float",
            "SELECT 'Infinity'::float4",
            "SELECT 12.3::numeric(3,2)",
            "SELECT 0.005::decimal(2,2)",
            "SELECT 1::numeric(2,3)",
            "SELECT 'a'::numeric(4)",
            "SELECT 1::varchar(9)",
            "SELECT 1.1::bigint",
            "SELECT '2023-02-29'::date",
            "SELECT 'today'::date",
            "SELECT 'bad'::uuid",
            "SELECT NULL::date UNION ALL SELECT 1",
            "SELECT NULL::uuid UNION ALL SELECT 'x'",
            "SELECT 'a'::varchar(0)",
            "SELECT 'x'::other.text",
            "SELECT 1::int[]",
            "SELECT NULL::custom",
            "SELECT 1::integer::text",
            "SELECT 1::int FROM tab",
            "SELECT 2; SELECT 'a'::regclass",
            "SELECT TRUE::int",
            "SELECT '12'::numeric",
        ] {
            assert!(projection_statements(sql).is_none(), "{sql}");
        }
    }

    #[test]
    fn bounded_editor_sets_and_limits() {
        let sql = "SELECT 1 UNION ALL SELECT 2 limit 10 ;";
        assert!(projection_statements(sql).is_some());
        assert!(!constant_projections(sql));
        assert_eq!(limit_projection(sql, 20), sql);
        assert_eq!(
            limit_projection(sql, 1),
            "SELECT 1 UNION ALL SELECT 2 limit 1 ;"
        );
        assert_eq!(
            limit_projection("SELECT ' LIMIT 1';", 2),
            "SELECT ' LIMIT 1' LIMIT 2;"
        );
        assert_eq!(limit_projection("SELECT 3 LIMIT 0", 2), "SELECT 3 LIMIT 0");
        let max = format!("SELECT 1{}", " UNION ALL SELECT 2".repeat(31));
        assert!(projection_statements(&max).is_some());
        assert!(projection_statements(&format!("{max} UNION ALL SELECT 3")).is_none());
        for tail in [
            " LIMIT ALL",
            " LIMIT 1+1",
            " LIMIT 1 FROM x",
            " UNION ALL SELECT id FROM x",
            " UNION SELECT 1",
            " LIMIT 2; DELETE FROM x",
        ] {
            assert!(projection_statements(&format!("SELECT 1{tail}")).is_none());
        }
    }

    #[test]
    fn editor_sort_keys_are_bounded_by_the_projection() {
        let sql = "SELECT 1,'a' UNION ALL SELECT 2,NULL ORDER BY 2 DESC NULLS LAST, 1 ASC LIMIT 30 OFFSET 1;";
        assert_eq!(projection_statements(sql).unwrap(), [sql]);
        assert!(!constant_projections(sql));
        assert_eq!(limit_projection(sql, 2), sql.replace("30", "2"));
        assert_eq!(limit_projection(sql, 40), sql);
        assert_eq!(
            limit_projection("SELECT 8 OFFSET 1;", 2),
            "SELECT 8 OFFSET 1 LIMIT 2;"
        );
        for tail in [
            "ORDER BY 0",
            "ORDER BY 2",
            "ORDER BY 1,",
            "ORDER BY random()",
            "ORDER BY 1 LIMIT 2 OFFSET -1",
            "OFFSET 1; UPDATE t SET x=1",
            "LIMIT 2 OFFSET 1 LIMIT 5",
            "ORDER BY 1 NULLS",
            "ORDER BY 1 ASC DESC",
        ] {
            assert!(projection_statements(&format!("SELECT 1 {tail}")).is_none());
        }
    }

    #[test]
    fn union_columns_preserve_quoted_delimiters_and_type_boundaries() {
        let sql = r#"SELECT NULL AS id, 'x,; UNION ALL SELECT' AS "a,""b" UNION ALL SELECT 2, 'two'; SELECT TRUE;"#;
        let parts = projection_statements(sql).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts.concat(), sql);
        assert!(!constant_projections(sql));
        assert!(
            projection_statements("SELECT NULL UNION ALL SELECT NULL UNION ALL SELECT 'ok'")
                .is_some()
        );
        for bad in [
            "SELECT 1, TRUE UNION ALL SELECT 2;",
            "SELECT 1 UNION ALL SELECT 2, TRUE;",
            "SELECT 1 UNION ALL SELECT TRUE;",
            "SELECT '2' UNION ALL SELECT 2;",
            "SELECT NULL UNION ALL SELECT NULL UNION ALL SELECT 2;",
            "SELECT 1 UNION ALL SELECT 2 FROM accounts;",
            "SELECT 1 UNION ALL SELECT 2; DELETE FROM accounts;",
            "SELECT 1 UNION ALL SELECT current_user;",
            "SELECT 1 UNION ALL SELECT 2 LIMIT 3 OFFSET 1+1;",
            "SELECT 1 UNION ALL SELECT 2 UNION ALL",
        ] {
            assert!(projection_statements(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn editor_aliases_do_not_expand_review_coverage() {
        let sql = r#"SELECT 1 AS "a;""b", 'x;y' AS txt; SELECT 2;"#;
        assert!(!constant_projections(sql));
        let statements = projection_statements(sql).unwrap();
        assert_eq!(statements.len(), 2);
        assert_eq!(statements[1], " SELECT 2;");
        for tail in [
            "x FROM tab",
            "x; DROP TABLE tab",
            "x -- skip",
            "x, other",
            "x/*",
        ] {
            assert!(projection_statements(&format!("SELECT 1 AS {tail}")).is_none());
        }
    }
}
