//! MySQL preview for single-table literal writes on synchronized databases.
//! Never send the input sheet or the proposed restore to a target.
use super::{ConnectError, RequestDb, Value, databases, failure, list, pos, text};
use regex::Regex;
use std::sync::LazyLock;

fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported MySQL rollback preview")
}

fn quote(s: &str) -> String {
    format!("`{}`", s.replace('`', "``"))
}

struct Changes<'a> {
    sql: String,
    fields: Vec<&'a str>,
}

// Split only after validating the complete segment, including quoted values.
// The backup interval uses statement starts, with both end statements included.
fn changes<'a>(
    script: &'a str,
    item: &Value,
    database: &str,
    fold: bool,
) -> Result<Changes<'a>, ConnectError> {
    use crate::auth::rollouts::postgres_dml::advance;
    static DML: LazyLock<Regex> = LazyLock::new(|| {
        let name = r"(?:[a-z_][a-z_0-9]{0,63}|`[a-z_][a-z_0-9]{0,63}`)";
        let value = r"(?:-?[0-9]{1,18}(?:\.[0-9]{1,9})?|NULL|TRUE|FALSE|'(?:[a-z0-9 _.,-]|'')*')";
        let ids = crate::auth::rollouts::mysql_id_predicates();
        let pair = format!(r"{name}\s*=\s*(?:DEFAULT|{value}|{name} [+-] -?[0-9]{{1,9}})");
        let op = format!(
            r"(?:UPDATE\s+((?:{name}\.)?{name})\s+SET\s+({pair}(?:\s*,\s*{pair})*)|DELETE\s+FROM\s+((?:{name}\.)?{name}))"
        );
        Regex::new(&format!(
            r"(?i-u)\A\s*{op}(?:\s+WHERE\s+(?:{name}\s*(?:=|<>|!=|>=?|<=?)\s*{value}|{ids}))?\s*(?:;|\z)"
        ))
        .unwrap()
    });
    static ASSIGN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i-u)`?([a-z_][a-z_0-9]*)`?\s*=").unwrap());
    let name = text(&item["sourceTable"], "table");
    let same = |a: &str, b: &str| a == b || fold && a.eq_ignore_ascii_case(b);
    let mut pieces = Vec::new();
    let mut at = (1, 1);
    if script.len() > 8192 || script.starts_with('\u{feff}') {
        return Err(unsupported());
    }
    let sheet = crate::auth::rollouts::sheet::Sheet::parse(script).ok_or_else(unsupported)?;
    let mut rest = sheet.body;
    while !rest.trim_ascii().is_empty() {
        if pieces.len() >= 64 {
            return Err(unsupported());
        }
        let (segment, matched, fields) = if rest.trim_ascii_start().starts_with("INSERT INTO ") {
            // Keep the segment boundary for range selection. Omni only
            // includes matching UPDATE and DELETE statements in the restore.
            let segment = rest.split_inclusive(';').next().ok_or_else(unsupported)?;
            let body = segment.trim_ascii_start();
            crate::auth::rollouts::mysql_insert(body.strip_suffix(';').unwrap_or(body))
                .ok_or_else(unsupported)?;
            (segment, false, None)
        } else {
            let parts = DML.captures(rest).ok_or_else(unsupported)?;
            let segment = parts.get(0).unwrap().as_str();
            let path = parts.get(1).or_else(|| parts.get(3)).unwrap().as_str();
            let (db, table) = path.split_once('.').unwrap_or((database, path));
            let matched =
                same(db.trim_matches('`'), database) && same(table.trim_matches('`'), name);
            (segment, matched, parts.get(2).map(|s| s.as_str()))
        };
        // Keep the header in the first split segment and its restore
        // comment only when that segment belongs to this table.
        let consumed = segment.len();
        let segment = if pieces.is_empty() {
            &script[..sheet.offset + consumed]
        } else {
            segment
        };
        pieces.push((at, segment, matched, fields));
        // Omni positions are one based even immediately after a newline.
        let (line, col) = advance((at.0, at.1 - 1), segment);
        at = (line, col + 1);
        rest = &rest[consumed..];
    }
    let first = pieces
        .iter()
        .rposition(|p| p.0 <= pos(item, "startPosition"))
        .unwrap_or(0);
    let last = pieces
        .iter()
        .position(|p| p.0 >= pos(item, "endPosition"))
        .unwrap_or(pieces.len());
    let mut sql = String::new();
    let mut fields = Vec::new();
    let mut update = None;
    for (index, (_, segment, matched, set)) in pieces.into_iter().enumerate() {
        if index < first || index > last || !matched {
            continue;
        }
        if update
            .replace(set.is_some())
            .is_some_and(|was| was != set.is_some())
        {
            return Err(unsupported());
        }
        sql.push_str(segment);
        if let Some(set) = set {
            for part in ASSIGN.captures_iter(set) {
                let field = part.get(1).unwrap().as_str();
                if !fields.iter().any(|s: &&str| s.eq_ignore_ascii_case(field)) {
                    fields.push(field);
                }
            }
        }
    }
    if sql.is_empty() {
        return Err(failure("no DML statement found in extracted SQL"));
    }
    // The accepted grammar is ASCII and excludes comment delimiters.
    if sql.len() > 1000 {
        sql.truncate(1000);
        sql.push_str("...");
    }
    Ok(Changes { sql, fields })
}

pub(super) async fn preview(
    db: &RequestDb,
    instance: &str,
    script: &str,
    item: &Value,
    fold: bool,
) -> Result<String, ConnectError> {
    let [database, archive] = databases(item)?;
    let name = text(&item["sourceTable"], "table");
    let copy = text(&item["targetTable"], "table");
    let changes = changes(script, item, database, fold)?;
    let rows=db.query("SELECT s.metadata::text FROM db_schema s JOIN db d ON d.instance=s.instance AND d.name=s.db_name
        WHERE s.instance=$1 AND NOT d.deleted AND (s.db_name=$2 OR ($3 AND lower(s.db_name)=lower($2))) LIMIT 2".into(),
        vec![Box::new(instance.to_owned()),Box::new(database.to_owned()),Box::new(fold)]).await.map_err(|_|failure("failed to get database metadata"))?;
    let error = |detail: String| {
        failure(format!(
            "failed to classify columns for {database}.{name}: {detail}"
        ))
    };
    let [row] = rows.as_slice() else {
        if rows.is_empty() {
            return Err(error(format!(
                "failed to get database metadata for Database {database:?}"
            )));
        }
        return Err(unsupported());
    };
    let meta: Value =
        serde_json::from_str(row.get(0)).map_err(|_| failure("invalid database metadata"))?;
    let schema = list(&meta, "schemas")
        .iter()
        .find(|s| text(s, "name").is_empty())
        .ok_or_else(|| error("failed to get schema metadata".into()))?;
    let mut matches = list(schema, "tables").iter().filter(|t| {
        let n = text(t, "name");
        n == name || fold && n.eq_ignore_ascii_case(name)
    });
    let table = matches
        .next()
        .ok_or_else(|| error(format!("table {name} not found in schema")))?;
    if matches.next().is_some() {
        return Err(unsupported());
    }
    let normal: Vec<_> = list(table, "columns")
        .iter()
        .filter(|c| c["generation"].is_null())
        .collect();
    if normal.is_empty() || copy.is_empty() {
        return Err(unsupported());
    }
    let columns = normal
        .iter()
        .map(|c| quote(text(c, "name")))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = format!(
        "/*\nOriginal SQL:\n{}\n*/\nINSERT INTO {}.{} ({columns}) SELECT {columns} FROM {}.{}",
        changes.sql,
        quote(database),
        quote(name),
        quote(archive),
        quote(copy)
    );
    if !changes.fields.is_empty() {
        let mut fields = changes.fields;
        let column = |field: &str| {
            normal
                .iter()
                .copied()
                .find(|c| text(c, "name").eq_ignore_ascii_case(field))
        };
        if fields.iter().any(|f| column(f).is_none()) {
            return Err(unsupported());
        }
        for col in &normal {
            let field = text(col, "name");
            if !text(col, "onUpdate").is_empty()
                && !fields.iter().any(|f| f.eq_ignore_ascii_case(field))
            {
                fields.push(field);
            }
        }
        let mut disjoint = false;
        let mut touched = false;
        for index in list(table, "indexes")
            .iter()
            .filter(|k| k["primary"] == true || k["unique"] == true)
        {
            let parts = list(index, "expressions");
            let mut stable = !parts.is_empty();
            for part in parts {
                let key = part.as_str().ok_or_else(unsupported)?;
                let col = column(key).ok_or_else(unsupported)?;
                if fields.iter().any(|f| f.eq_ignore_ascii_case(key)) {
                    touched = true;
                    stable = false;
                }
                if col["nullable"] == true {
                    stable = false;
                }
            }
            disjoint |= stable;
        }
        if !disjoint {
            return Err(failure(format!(
                "no disjoint unique key found for {database}.{name}"
            )));
        }
        // Multiple keys, one of them modified, require a separate proof
        // that the upsert cannot match a different row.
        if touched {
            return Err(unsupported());
        }
        out.push_str(" ON DUPLICATE KEY UPDATE ");
        out.push_str(
            &fields
                .iter()
                .map(|field| {
                    let id = quote(field);
                    format!("{id} = VALUES({id})")
                })
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    out.push(';');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directives_are_part_of_the_first_segment_only() {
        let first = "-- txn-mode=off\nUPDATE t SET x=1 WHERE id=2;";
        let second = " DELETE FROM u WHERE id=3;";
        let script = format!("{first}{second}");
        let item = |table: &str| serde_json::json!({"sourceTable":{"table":table},"startPosition":{"line":1,"column":1},"endPosition":{"line":3}});
        assert_eq!(
            changes(&script, &item("t"), "alpha", false).unwrap().sql,
            first
        );
        assert_eq!(
            changes(&script, &item("u"), "alpha", false).unwrap().sql,
            second
        );
        for header in [
            "-- txn-mode=maybe\n",
            "-- txn-mode=off */\n",
            "-- txn-mode=off\nDROP TABLE u;",
        ] {
            assert!(changes(&format!("{header}{script}"), &item("t"), "alpha", false).is_err());
        }
    }
    #[test]
    fn restore_excludes_plain_inserts_but_validates_the_whole_sheet() {
        let item = serde_json::json!({"sourceTable":{"table":"t"},"startPosition":{"line":1,"column":1},"endPosition":{"line":3}});
        let insert = "INSERT INTO t (id, amount) VALUES (4, 7), (5, 8);";
        let update = "UPDATE t SET amount=1 WHERE id=2;";
        let script = format!("{insert}\n{update} {insert} {update}");
        let result = changes(&script, &item, "db", false).unwrap();
        assert_eq!(result.sql, format!("\n{update} {update}"));
        assert_eq!(result.fields, ["amount"]);
        assert!(changes(insert, &item, "db", false).is_err());
        for extra in [
            "INSERT INTO t SELECT * FROM other;",
            "INSERT INTO t (id, amount) VALUES (1, 2) ON DUPLICATE KEY UPDATE amount=3;",
            "INSERT INTO t (id, amount) VALUES (1, 2) ON DUPLICATE KEY UPDATE amount=VALUES(amount);",
        ] {
            assert!(changes(&format!("{update}{extra}"), &item, "db", false).is_err());
        }
    }
    #[test]
    fn backup_interval_uses_statement_starts_and_matches_names() {
        let item = serde_json::json!({"sourceTable":{"table":"t"},"startPosition":{"line":1,"column":1},"endPosition":{"line":2}});
        let sql = "UPDATE db.t SET a='a,b',b=2;UPDATE db.t SET a=3;";
        let result = changes(sql, &item, "db", false).unwrap();
        assert_eq!(result.fields, ["a", "b"]);
        assert_eq!(result.sql, sql);
        assert!(changes(sql, &item, "DB", false).is_err());
        assert!(changes(sql, &item, "DB", true).is_ok());
        let delta = changes(
            "UPDATE t SET amount=amount - 3 WHERE id=1;",
            &item,
            "db",
            false,
        )
        .unwrap();
        assert_eq!(delta.fields, ["amount"]);
        let keyed = "DELETE FROM t WHERE id IN (1, -2,1);";
        assert_eq!(changes(keyed, &item, "db", false).unwrap().sql, keyed);
        assert!(
            changes(
                "DELETE FROM t WHERE id IN (SELECT id FROM t);",
                &item,
                "db",
                false
            )
            .is_err()
        );
        for suffix in [
            "UPDATE t SET amount=amount - f();",
            "SELECT 1",
            "DELETE FROM db.t;",
            "UPDATE db.t SET a=rand();",
        ] {
            assert!(changes(&format!("{sql}{suffix}"), &item, "db", false).is_err());
        }
    }
}
