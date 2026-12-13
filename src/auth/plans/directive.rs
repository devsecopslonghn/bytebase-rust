//! Parse the first gh-ost object in a stored change sheet.
use super::RequestDb;
use connectrpc::ConnectError;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

static DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?im)^(?-u:\s*)--(?-u:\s*)gh-ost(?-u:\s*)=(?-u:\s*)",
        r"(\{[^}]*\})(?-u:\s*)(?:/\*.*\*/)?(?-u:\s*)$",
    ))
    .expect("valid gh-ost directive pattern")
});

// Keep source order and duplicate keys. Go reports the first wrong type,
// but a syntax error anywhere in the object takes precedence.
struct Flags;

impl<'de> serde::de::Visitor<'de> for Flags {
    type Value = Option<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a gh-ost flag object")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut error = None;
        while let Some((key, raw)) = map.next_entry::<String, &serde_json::value::RawValue>()? {
            let kind = match raw.get().as_bytes()[0] {
                b'"' | b'n' => continue,
                b't' | b'f' => "bool",
                b'[' => "array",
                b'{' => "object",
                _ => "number",
            };
            error.get_or_insert_with(|| {
                format!("json: cannot unmarshal {kind} into Go struct field .{key} of type string")
            });
        }
        Ok(error)
    }
}

fn parse(content: &str) -> Result<bool, String> {
    object(content).map(|v| v.is_some())
}

pub(in crate::auth) fn object(content: &str) -> Result<Option<&str>, String> {
    let Some(captures) = DIRECTIVE.captures(content.strip_prefix('\u{feff}').unwrap_or(content))
    else {
        return Ok(None);
    };
    let object = captures.get(1).expect("directive object").as_str();
    let error = serde::Deserializer::deserialize_map(
        &mut serde_json::Deserializer::from_str(object),
        Flags,
    )
    .map_err(|e| {
        let message = e.to_string();
        let ch = object
            .lines()
            .nth(e.line().saturating_sub(1))
            .and_then(|line| line.as_bytes().get(e.column().saturating_sub(1)))
            .copied()
            .unwrap_or(b'}') as char;
        let context = if message.starts_with("key must be a string")
            || message.starts_with("trailing comma")
        {
            "looking for beginning of object key string"
        } else if message.starts_with("expected `:`") {
            "after object key"
        } else if message.starts_with("expected `,`") {
            "after object key:value pair"
        } else {
            "looking for beginning of value"
        };
        format!("invalid character '{ch}' {context}")
    })?;
    if let Some(error) = error {
        return Err(error);
    }
    Ok(Some(object))
}

pub(in crate::auth) struct Sheet {
    pub size: i32,
    pub ghost: bool,
}

pub(in crate::auth) async fn load(db: &RequestDb, sha: &str) -> Result<Option<Sheet>, String> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let sql = "SELECT octet_length(content),
        CASE WHEN position('gh-ost' in lower(content))>0 THEN content END
        FROM sheet_blob WHERE sha256=decode($1,'hex')";
    let rows = db
        .query(sql.into(), vec![Box::new(sha.to_owned())])
        .await
        .map_err(|_| "failed to get sheet content".to_owned())?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let ghost = row
        .get::<_, Option<&str>>(1)
        .map(parse)
        .transpose()
        .map_err(|e| format!("failed to parse ghost directive: {e}"))?
        .unwrap_or(false);
    Ok(Some(Sheet {
        size: row.get(0),
        ghost,
    }))
}

pub(super) async fn validate(db: &RequestDb, specs: &Value) -> Result<(), ConnectError> {
    let mut seen = std::collections::HashSet::new();
    for spec in specs.as_array().into_iter().flatten() {
        let cfg = &spec["changeDatabaseConfig"];
        if cfg["release"].as_str().is_some_and(|s| !s.is_empty()) {
            continue;
        }
        let sha = cfg["sheetSha256"]
            .as_str()
            .or_else(|| cfg["sheet"].as_str()?.rsplit('/').next());
        if let Some(sha) = sha
            && seen.insert(sha)
        {
            load(db, sha).await.map_err(|e| {
                ConnectError::internal(format!("failed to get plan check run for plan: {e}"))
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_first_complete_comment_directive_applies() {
        assert!(
            parse("\u{feff}-- GH-OST = {\"x\":\"值\"} /* custom */\n-- gh-ost = {bad}").unwrap()
        );
        assert!(!parse("SELECT '-- gh-ost = {}'").unwrap());
        assert!(!parse("-- gh-ost = {").unwrap());
        assert!(parse("-- gh-ost = {\"x\":true}").is_err());
    }
}
