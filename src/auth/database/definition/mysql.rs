//! Render table metadata without using the raw dump or dialing a managed database.
use super::{ConnectError, Export, Value, list, name, only, unsupported};
use crate::auth::instances::mysql::current_timestamp;
use std::collections::{HashMap, HashSet};

fn quote(s: &str) -> String {
    format!("`{}`", s.replace('`', "``"))
}
fn attr<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

// MariaDB's COLUMN_DEFAULT contains SQL text. The snapshot stores QUOTE()
// around that text. Only unwrap plain strings, numbers and NULL.
fn maria_default(value: &str) -> Result<String, ConnectError> {
    let inner = value
        .strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .ok_or_else(unsupported)?;
    if let Some(text) = inner
        .strip_prefix("\\'")
        .and_then(|v| v.strip_suffix("\\'"))
        && !text.contains(['\'', '\\', '\n', '\r'])
    {
        return Ok(format!("'{text}'"));
    }
    let number = inner.strip_prefix('-').unwrap_or(inner);
    let (integer, fraction) = number.split_once('.').unwrap_or((number, "0"));
    if inner == "NULL"
        || [integer, fraction]
            .iter()
            .all(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()))
    {
        return Ok(inner.to_owned());
    }
    Err(unsupported())
}

fn column(c: &Value, t: &Value, maria: bool) -> Result<String, ConnectError> {
    only(
        c,
        &[
            "name",
            "type",
            "position",
            "default",
            "nullable",
            "characterSet",
            "collation",
            "charsetInherited",
            "collationInherited",
            "generation",
            "onUpdate",
            "isInvisible",
            "comment",
        ],
    )?;
    if !maria && (c.get("onUpdate").is_some() || c.get("isInvisible").is_some()) {
        return Err(unsupported());
    }
    let ty = attr(c, "type");
    let temporal = matches!(ty.split('(').next(), Some("timestamp" | "datetime"));
    if !matches!(
        ty.split(['(', ' ']).next(),
        Some(
            "tinyint"
                | "smallint"
                | "mediumint"
                | "int"
                | "bigint"
                | "decimal"
                | "float"
                | "double"
                | "char"
                | "varchar"
                | "date"
                | "datetime"
                | "time"
                | "timestamp"
                | "year"
        )
    ) || !ty
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" (),".contains(&b))
    {
        return Err(unsupported());
    }
    let mut sql = format!("  {} {ty}", quote(name(c)?));
    for (key, parent, flag, clause) in [
        (
            "characterSet",
            "charset",
            "charsetInherited",
            "CHARACTER SET",
        ),
        ("collation", "collation", "collationInherited", "COLLATE"),
    ] {
        let value = attr(c, key);
        if !value.is_empty() && (value != attr(t, parent) || c[flag] == false) {
            sql.push_str(&format!(" {clause} {value}"));
        }
    }
    if let Some(g) = c.get("generation") {
        let kind = match attr(g, "type") {
            "TYPE_STORED" => "STORED",
            "TYPE_VIRTUAL" => "VIRTUAL",
            _ => return Err(unsupported()),
        };
        let expr = attr(g, "expression");
        if expr.is_empty() {
            return Err(unsupported());
        }
        sql.push_str(&format!(" GENERATED ALWAYS AS ({expr}) {kind}"));
    }
    if c["nullable"] != true {
        sql.push_str(" NOT NULL");
    } else if maria && ty.starts_with("timestamp") {
        sql.push_str(" NULL");
    }
    match attr(c, "default") {
        "" => {}
        "NULL" if c["nullable"] != true || c.get("generation").is_some() => {}
        // MariaDB quotes the SQL NULL marker in synchronized metadata.
        "'NULL'" if maria && c.get("generation").is_some() => {}
        "AUTO_INCREMENT" => sql.push_str(" AUTO_INCREMENT"),
        value if maria && temporal && current_timestamp(value).is_some() => {
            sql.push_str(&format!(" DEFAULT {value}"))
        }
        value if maria => sql.push_str(&format!(" DEFAULT {}", maria_default(value)?)),
        value => sql.push_str(&format!(" DEFAULT {value}")),
    }
    if let Some(update) = c.get("onUpdate") {
        let value = update.as_str().ok_or_else(unsupported)?;
        if !temporal || current_timestamp(value).is_none() {
            return Err(unsupported());
        }
        sql.push_str(&format!(" ON UPDATE {value}"));
    }
    if c["isInvisible"] == true {
        sql.push_str(" INVISIBLE");
    }
    if let Some(comment) = c["comment"].as_str().filter(|s| !s.is_empty()) {
        sql.push_str(&format!(" COMMENT '{comment}'"))
    }
    Ok(sql)
}

fn index(i: &Value, maria: bool) -> Result<String, ConnectError> {
    only(
        i,
        &[
            "name",
            "primary",
            "unique",
            "type",
            "visible",
            "comment",
            "expressions",
            "keyLength",
            "descending",
        ],
    )?;
    if !matches!(attr(i, "type"), "" | "BTREE") {
        return Err(unsupported());
    }
    let mut parts = Vec::new();
    for (n, value) in list(i, "expressions").iter().enumerate() {
        let raw = value
            .as_str()
            .filter(|s| !s.is_empty() && !s.starts_with('('))
            .ok_or_else(unsupported)?;
        let mut part = quote(raw);
        let len = &i["keyLength"][n];
        if !len.is_null() {
            let size = len
                .as_i64()
                .or_else(|| len.as_str()?.parse().ok())
                .ok_or_else(unsupported)?;
            if size > 0 {
                part.push_str(&format!("({size})"))
            }
        }
        if i["descending"][n] == true {
            part.push_str(" DESC")
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(unsupported());
    }
    let parts = parts.join(", ");
    if i["primary"] == true {
        return Ok(format!("  PRIMARY KEY ({parts})"));
    }
    let unique = if i["unique"] == true { "UNIQUE " } else { "" };
    let comment = attr(i, "comment");
    let comment = if comment.is_empty() {
        String::new()
    } else {
        // information_schema returns an unescaped INDEX_COMMENT.
        format!(
            " COMMENT '{}'",
            comment.replace('\\', "\\\\").replace('\'', "''")
        )
    };
    let visibility = if i["visible"] == true {
        ""
    } else if maria {
        " IGNORED"
    } else {
        " /*!80000 INVISIBLE */"
    };
    Ok(format!(
        "  {unique}KEY {} ({parts}){comment}{visibility}",
        quote(name(i)?)
    ))
}

fn foreign_key(fk: &Value, maria: bool) -> Result<String, ConnectError> {
    only(
        fk,
        &[
            "name",
            "columns",
            "referencedColumns",
            "referencedTable",
            "matchType",
            "onDelete",
            "onUpdate",
        ],
    )?;
    let local = list(fk, "columns");
    let target = list(fk, "referencedColumns");
    if local.is_empty()
        || local.len() != target.len()
        || !matches!(attr(fk, "matchType"), "" | "NONE")
    {
        return Err(unsupported());
    }
    let names = |parts: &[Value]| -> Result<String, ConnectError> {
        Ok(parts
            .iter()
            .map(|s| {
                s.as_str()
                    .filter(|v| !v.is_empty())
                    .map(quote)
                    .ok_or_else(unsupported)
            })
            .collect::<Result<Vec<_>, _>>()?
            .join(", "))
    };
    let parent = attr(fk, "referencedTable");
    if parent.is_empty() {
        return Err(unsupported());
    }
    let mut ddl = format!(
        "  CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {} ({})",
        quote(name(fk)?),
        names(local)?,
        quote(parent),
        names(target)?
    );
    for (field, action) in [("onDelete", "DELETE"), ("onUpdate", "UPDATE")] {
        let rule = attr(fk, field);
        match rule {
            "" => {}
            "RESTRICT" if maria => {}
            "NO ACTION" if !maria => {}
            "CASCADE" | "SET NULL" | "RESTRICT" | "NO ACTION" => {
                ddl.push_str(&format!(" ON {action} {rule}"))
            }
            _ => return Err(unsupported()),
        }
    }
    Ok(ddl)
}

fn maria_check_expression(check: &Value) -> Result<&str, ConnectError> {
    only(check, &["name", "expression"])?;
    check["expression"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(unsupported)
}

fn check_clause(check: &Value) -> Result<String, ConnectError> {
    only(check, &["name", "expression", "notEnforced"])?;
    let expr = attr(check, "expression");
    if expr.is_empty() {
        return Err(unsupported());
    }
    let mut chars = expr.char_indices();
    let mut depth = 0usize;
    let mut wrapped = expr.starts_with('(');
    while let Some((i, c)) = chars.next() {
        match c {
            '\'' | '"' | '`' => loop {
                let (_, inner) = chars.next().ok_or_else(unsupported)?;
                if inner == c {
                    break;
                }
                if inner == '\\' {
                    chars.next().ok_or_else(unsupported)?;
                }
            },
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1).ok_or_else(unsupported)?;
                if depth == 0 && i + 1 != expr.len() {
                    wrapped = false
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(unsupported());
    }
    let expr = if wrapped {
        expr.to_owned()
    } else {
        format!("({expr})")
    };
    let enforcement = if check["notEnforced"] == true {
        " NOT ENFORCED"
    } else {
        ""
    };
    Ok(format!(
        "  CONSTRAINT {} CHECK {expr}{enforcement}",
        quote(name(check)?)
    ))
}

pub(in crate::auth) fn table(t: &Value, sdl: bool) -> Result<String, ConnectError> {
    render_table(t, sdl, false)
}

pub(in crate::auth) fn maria_table(t: &Value) -> Result<String, ConnectError> {
    render_table(t, false, true)
}

fn render_table(t: &Value, sdl: bool, maria: bool) -> Result<String, ConnectError> {
    only(
        t,
        &[
            "name",
            "engine",
            "charset",
            "collation",
            "columns",
            "indexes",
            "foreignKeys",
            "checkConstraints",
            "rowCount",
            "dataSize",
            "indexSize",
            "dataFree",
            "comment",
            "skipDump",
        ],
    )?;
    if !matches!(attr(t, "engine"), "" | "InnoDB") {
        return Err(unsupported());
    }
    let id = quote(name(t)?);
    let mut clauses = list(t, "columns")
        .iter()
        .map(|c| column(c, t, maria))
        .collect::<Result<Vec<_>, _>>()?;
    // MariaDB represents a column CHECK using the column name.
    let mut inline = HashSet::new();
    if maria {
        let positions: HashMap<_, _> = list(t, "columns")
            .iter()
            .enumerate()
            .map(|(i, c)| (attr(c, "name").to_lowercase(), i))
            .collect();
        for item in list(t, "checkConstraints") {
            let key = name(item)?.to_lowercase();
            if let Some(&i) = positions.get(&key)
                && inline.insert(key)
            {
                clauses[i].push_str(&format!(" CHECK ({})", maria_check_expression(item)?));
            }
        }
    }
    let mut keys = list(t, "indexes").iter().collect::<Vec<_>>();
    if sdl {
        keys.sort_by_key(|i| attr(i, "name"));
    }
    keys.sort_by_key(|i| i["primary"] != true);
    let no_key = keys.first().is_none_or(|i| i["primary"] != true)
        || list(t, "columns")
            .iter()
            .any(|c| attr(c, "name").eq_ignore_ascii_case("my_row_id"));
    for key in keys {
        clauses.push(index(key, maria)?);
    }
    for key in ["foreignKeys", "checkConstraints"] {
        let mut items = list(t, key).iter().collect::<Vec<_>>();
        if sdl {
            items.sort_by_key(|item| attr(item, "name"));
        }
        for item in items {
            clauses.push(if key == "foreignKeys" {
                foreign_key(item, maria)?
            } else if maria {
                if inline.remove(&name(item)?.to_lowercase()) {
                    continue;
                }
                format!(
                    "  CONSTRAINT {} CHECK ({})",
                    quote(name(item)?),
                    maria_check_expression(item)?
                )
            } else {
                check_clause(item)?
            });
        }
    }
    let mut sql = String::new();
    if !sdl {
        sql.push_str(&format!("--\n-- Table structure for {id}\n--\n"));
        if no_key && !maria {
            sql.push_str("/*!80030 SET @OLD_SQL_GENERATE_INVISIBLE_PRIMARY_KEY=@@SQL_GENERATE_INVISIBLE_PRIMARY_KEY, SQL_GENERATE_INVISIBLE_PRIMARY_KEY=OFF */;\n");
        }
    }
    sql.push_str(&format!("CREATE TABLE {id} (\n{}\n)", clauses.join(",\n")));
    for (k, label) in [
        ("engine", "ENGINE"),
        ("charset", "DEFAULT CHARSET"),
        ("collation", "COLLATE"),
    ] {
        let value = attr(t, k);
        if !value.is_empty() {
            sql.push_str(&format!(" {label}={value}"))
        }
    }
    if let Some(comment) = t["comment"].as_str().filter(|s| !s.is_empty()) {
        sql.push_str(&format!(" COMMENT='{comment}'"))
    }
    sql.push_str(";\n\n");
    if !sdl && no_key && !maria {
        sql.push_str("/*!80030 SET SQL_GENERATE_INVISIBLE_PRIMARY_KEY=@OLD_SQL_GENERATE_INVISIBLE_PRIMARY_KEY */;\n\n");
    }
    Ok(sql)
}

#[derive(Default)]
struct Filenames {
    taken: HashSet<String>,
    next: HashMap<String, u32>,
}
impl Filenames {
    fn allocate(&mut self, name: &str) -> String {
        let mut stem = String::new();
        let mut replacing = false;
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                stem.push(ch);
                replacing = false;
            } else if !replacing {
                stem.push('_');
                replacing = true;
            }
        }
        let base = stem.trim_matches('_');
        let base = if base.is_empty() { "_" } else { base };
        let mut candidate = base.to_owned();
        let n = self.next.entry(base.to_ascii_lowercase()).or_default();
        while !self.taken.insert(candidate.to_ascii_lowercase()) {
            *n += 1;
            candidate = format!("{base}_{n}");
        }
        format!("tables/{candidate}.sql")
    }
}

pub(super) fn render(meta: &Value, sdl: bool, maria: bool) -> Result<Export, ConnectError> {
    let mut out = Export::default();
    let Some(schema) = list(meta, "schemas").first() else {
        return Ok(out);
    };
    only(schema, &["name", "tables"])?;
    let mut tables = list(schema, "tables")
        .iter()
        .filter(|v| v["skipDump"] != true)
        .collect::<Vec<_>>();
    if sdl {
        tables.sort_by_key(|t| attr(t, "name"))
    }
    let mut filenames = Filenames::default();
    for t in tables {
        if sdl {
            out.push(filenames.allocate(name(t)?), table(t, true)?);
        } else {
            out.text.push_str(&render_table(t, false, maria)?);
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn maria_generated_column_omits_quoted_null_only_for_generation() {
        let mut meta = json!({"name":"total","type":"bigint","nullable":true,"default":"'NULL'"});
        assert!(
            column(&meta, &json!({}), true)
                .unwrap()
                .ends_with(" DEFAULT NULL")
        );
        meta["generation"] = json!({"type":"TYPE_STORED","expression":"`qty` * 2"});
        assert!(
            column(&meta, &json!({}), true)
                .unwrap()
                .ends_with(" GENERATED ALWAYS AS (`qty` * 2) STORED")
        );
    }

    #[test]
    fn maria_timestamp_precision_and_visibility() {
        let mut meta = json!({"name":"changed","type":"timestamp(6)","nullable":true,"default":"'NULL'","onUpdate":"CURRENT_TIMESTAMP(6)","isInvisible":true});
        assert!(
            column(&meta, &json!({}), true)
                .unwrap()
                .ends_with(" NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6) INVISIBLE")
        );
        assert!(column(&meta, &json!({}), false).is_err());
        for value in [
            "now()",
            "CURRENT_TIMESTAMP(9)",
            "CURRENT_TIMESTAMP; SELECT 1",
            "CURRENT_TIMESTAMP(1) extra",
        ] {
            meta["onUpdate"] = value.into();
            assert!(column(&meta, &json!({}), true).is_err());
        }
    }

    #[test]
    fn maria_synchronized_defaults() {
        assert_eq!(maria_default("'NULL'").unwrap(), "NULL");
        assert_eq!(maria_default("'-4.25'").unwrap(), "-4.25");
        assert_eq!(maria_default(r"'\'hello\''").unwrap(), "'hello'");
        for invalid in ["'1 + 2'", "'now()'", "'1;'", "'-'"] {
            assert!(maria_default(invalid).is_err());
        }
    }
    #[test]
    fn secondary_index_comments_are_escaped_before_visibility() {
        let entry = json!({"name":"by_cost","expressions":["cost"],"comment":"it's \\ low"});
        assert_eq!(
            index(&entry, false).unwrap(),
            r"  KEY `by_cost` (`cost`) COMMENT 'it''s \\ low' /*!80000 INVISIBLE */"
        );
    }

    #[test]
    fn flat_archive_uses_case_insensitive_unique_names() {
        assert_eq!(quote("a`b"), "`a``b`");
        let mut names = Filenames::default();
        for (raw, path) in [
            ("../x", "tables/x.sql"),
            ("X", "tables/X_1.sql"),
            ("a//b", "tables/a_b.sql"),
            ("a__b", "tables/a__b.sql"),
            ("東京", "tables/_.sql"),
        ] {
            assert_eq!(names.allocate(raw), path)
        }
    }
    #[test]
    fn keep_check_grouping_and_reject_partial_keys() {
        for (expr, expected) in [
            ("(x > 2)", "(x > 2)"),
            ("(x > 2) OR (y < 1)", "((x > 2) OR (y < 1))"),
            ("length(')')", "(length(')'))"),
        ] {
            assert_eq!(
                check_clause(&json!({"name":"a","expression":expr,"notEnforced":true})).unwrap(),
                format!("  CONSTRAINT `a` CHECK {expected} NOT ENFORCED")
            );
        }
        assert!(
            foreign_key(
                &json!({"name":"fk","columns":["id"],"referencedTable":"t","referencedColumns":[]}),
                false
            )
            .is_err()
        );
    }
    #[test]
    fn never_drop_unknown_constraints_or_objects() {
        assert!(table(&json!({"name":"x","foreignKeys":[{}]}), false).is_err());
        assert!(render(&json!({"schemas":[{"views":[{}]}]}), true, false).is_err());
    }
}
