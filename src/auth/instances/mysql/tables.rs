//! MySQL 8 and MariaDB 10.11 InnoDB tables. Read in batches, retaining the driver's ordinal
//! column order and binary index-name order independently of server collation.
use super::sync_error;
use connectrpc::ConnectError;
use mysql_async::{Conn, prelude::Queryable};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported MySQL table definition")
}

type Column = (
    String,
    String,
    u32,
    Option<String>,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);
type Key = (
    String,
    String,
    Option<String>,
    String,
    i64,
    u32,
    String,
    u8,
    String,
    String,
);
type Table = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    u64,
    u64,
    u64,
    u64,
);

#[derive(Default)]
struct Fields {
    columns: Vec<Value>,
    keys: BTreeMap<String, Index>,
    foreign: BTreeMap<String, Value>,
    checks: Vec<Value>,
}

#[derive(Default)]
struct Index {
    unique: bool,
    columns: Vec<String>,
    lengths: Vec<String>,
    descending: Vec<bool>,
    visible: bool,
    comment: String,
}

fn attribute(meta: &mut Value, key: &str, value: &str) {
    if !value.is_empty() {
        meta[key] = value.into();
    }
}

impl Fields {
    fn maria_column(&mut self, mut row: Column) -> Result<(), ConnectError> {
        let temporal = matches!(row.5.split('(').next(), Some("timestamp" | "datetime"));
        if temporal
            && let Some(value) = row
                .3
                .as_deref()
                .and_then(|v| v.strip_prefix('\'')?.strip_suffix('\''))
            && super::current_timestamp(value).is_some()
        {
            row.3 = Some(value.to_owned());
        }
        let update = match row.9.as_str() {
            "INVISIBLE" => {
                row.9.clear();
                self.column(row)?;
                self.columns.last_mut().ok_or_else(unsupported)?["isInvisible"] = true.into();
                return Ok(());
            }
            extra if temporal && extra.starts_with("on update ") => {
                let precision = super::current_timestamp(&extra["on update ".len()..])
                    .ok_or_else(unsupported)?;
                let update = format!("CURRENT_TIMESTAMP{precision}");
                row.9.clear();
                Some(update)
            }
            _ => None,
        };
        self.column(row)?;
        if let Some(value) = update {
            self.columns.last_mut().ok_or_else(unsupported)?["onUpdate"] = value.into();
        }
        Ok(())
    }

    fn column(&mut self, row: Column) -> Result<(), ConnectError> {
        let (_, name, pos, default, nullable, ty, charset, collation, comment, extra, expr) = row;
        if name.eq_ignore_ascii_case("my_row_id") || pos as usize != self.columns.len() + 1 {
            return Err(unsupported());
        }
        let mut meta = json!({"name":name,"position":pos,"type":ty});
        attribute(&mut meta, "characterSet", &charset);
        attribute(&mut meta, "collation", &collation);
        attribute(&mut meta, "comment", &comment);
        match extra.as_str() {
            "" | "auto_increment" => {}
            "STORED GENERATED" | "VIRTUAL GENERATED"
                if !expr.is_empty() && !expr.contains(['\\', '\n', ';']) =>
            {
                let kind = extra.trim_end_matches(" GENERATED");
                meta["generation"] = json!({"type":format!("TYPE_{kind}"),"expression":expr});
            }
            _ => return Err(unsupported()),
        };
        if nullable == "YES" {
            meta["nullable"] = true.into();
        }
        if extra == "auto_increment" {
            meta["default"] = "AUTO_INCREMENT".into();
        } else if let Some(value) =
            default.or_else(|| (nullable == "YES").then(|| "NULL".to_owned()))
        {
            meta["default"] = value.into();
        }
        self.columns.push(meta);
        Ok(())
    }

    fn key(&mut self, row: Key) -> Result<(), ConnectError> {
        let (_, name, col, direction, length, seq, ty, non_unique, visible, comment) = row;
        let col = col.ok_or_else(unsupported)?;
        if ty != "BTREE"
            || !matches!(visible.as_str(), "YES" | "NO")
            || !matches!(direction.as_str(), "A" | "D")
            || !self.columns.iter().any(|c| c["name"] == col)
        {
            return Err(unsupported());
        }
        let index = self.keys.entry(name).or_default();
        let unique = non_unique == 0;
        let visible = visible == "YES";
        if seq as usize != index.columns.len() + 1
            || seq > 1
                && (index.unique != unique || index.visible != visible || index.comment != comment)
        {
            return Err(unsupported());
        }
        index.unique = unique;
        index.visible = visible;
        index.comment = comment;
        index.columns.push(col);
        index.lengths.push(length.to_string());
        index.descending.push(direction == "D");
        Ok(())
    }

    fn render(self, row: Table, dump: &mut String, maria: bool) -> Result<Value, ConnectError> {
        let (name, kind, engine, charset, collation, options, comment, count, data, size, free) =
            row;
        if kind != "BASE TABLE"
            || engine != "InnoDB"
            || !options.is_empty()
            || self.columns.is_empty()
            || self.columns.iter().any(|c| {
                c.get("collation").is_some()
                    && (c["collation"] != collation || c["characterSet"] != charset)
            })
        {
            return Err(unsupported());
        }
        let mut indexes = Vec::new();
        for (key, index) in self.keys {
            let primary = key == "PRIMARY";
            let mut meta = json!({"name":key,"type":"BTREE","expressions":index.columns,"keyLength":index.lengths,"descending":index.descending});
            if index.unique {
                meta["unique"] = true.into();
            }
            if primary {
                meta["primary"] = true.into();
            }
            if index.visible {
                meta["visible"] = true.into();
            }
            attribute(&mut meta, "comment", &index.comment);
            indexes.push(meta);
        }
        let mut table = json!({"name":name,"columns":self.columns,"engine":engine,"charset":charset,"collation":collation});
        if !indexes.is_empty() {
            table["indexes"] = Value::Array(indexes);
        }
        if !self.foreign.is_empty() {
            table["foreignKeys"] = Value::Array(self.foreign.into_values().collect());
        }
        if !self.checks.is_empty() {
            table["checkConstraints"] = Value::Array(self.checks);
        }
        for (key, n) in [
            ("rowCount", count),
            ("dataSize", data),
            ("indexSize", size),
            ("dataFree", free),
        ] {
            if n != 0 {
                table[key] = n.to_string().into();
            }
        }
        attribute(&mut table, "comment", &comment);
        // Use the same metadata writer as GetSchemaString. This also
        // validates all column types before the snapshot can be persisted.
        dump.push_str(&if maria {
            crate::auth::database::definition::maria_table(&table)?
        } else {
            crate::auth::database::definition::mysql_table(&table, false)?
        });
        Ok(table)
    }
}

// A catalog can contain bytes that are not UTF-8. A failed conversion
// must leave the previous projection intact instead of panicking the worker.
async fn rows<T: mysql_async::prelude::FromRow + Send + 'static>(
    client: &mut Conn,
    sql: &str,
) -> Result<Vec<T>, ConnectError> {
    client
        .query_iter(sql)
        .await
        .map_err(sync_error)?
        .try_collect_and_drop::<T>()
        .await
        .map_err(sync_error)?
        .into_iter()
        .map(|row| row.map_err(|_| unsupported()))
        .collect()
}

// A single ordered join preserves the two sides of each composite key.
// Reject a partial catalog rather than persisting an incomplete constraint.
async fn constraints(
    client: &mut Conn,
    fields: &mut HashMap<String, Fields>,
    expected: u64,
    maria: bool,
) -> Result<(), ConnectError> {
    if expected == 0 {
        return Ok(());
    }
    if expected > 16384 {
        return Err(unsupported());
    }
    type ForeignPart = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        u32,
        bool,
    );
    let keys:Vec<ForeignPart>=rows(client,"SELECT r.TABLE_NAME,r.CONSTRAINT_NAME,k.COLUMN_NAME,
        k.REFERENCED_TABLE_NAME,k.REFERENCED_COLUMN_NAME,r.DELETE_RULE,r.UPDATE_RULE,r.MATCH_OPTION,
        k.ORDINAL_POSITION,k.REFERENCED_TABLE_SCHEMA=k.TABLE_SCHEMA
        FROM information_schema.REFERENTIAL_CONSTRAINTS r JOIN information_schema.KEY_COLUMN_USAGE k
          ON k.TABLE_SCHEMA=r.CONSTRAINT_SCHEMA AND k.TABLE_NAME=r.TABLE_NAME AND k.CONSTRAINT_NAME=r.CONSTRAINT_NAME
        WHERE r.CONSTRAINT_SCHEMA=DATABASE() ORDER BY r.TABLE_NAME,r.CONSTRAINT_NAME,k.ORDINAL_POSITION LIMIT 16385").await?;
    if keys.len() > 16384 {
        return Err(unsupported());
    }
    for (table, name, column, parent, target, delete, update, mode, pos, local) in keys {
        if !local {
            return Err(unsupported());
        }
        let fields = fields.get_mut(&table).ok_or_else(unsupported)?;
        let entry=fields.foreign.entry(name.clone()).or_insert_with(||json!({"name":name,"referencedTable":parent,
            "columns":[],"referencedColumns":[],"onDelete":delete,"onUpdate":update,"matchType":mode}));
        for (side, value) in [("columns", column), ("referencedColumns", target)] {
            let columns = entry[side].as_array_mut().ok_or_else(unsupported)?;
            if columns.len() + 1 != pos as usize {
                return Err(unsupported());
            }
            columns.push(value.into());
        }
    }
    let checks: Vec<(String, String, String, String)> = rows(
        client,
        if maria {
            "SELECT TABLE_NAME,CONSTRAINT_NAME,CHECK_CLAUSE,'YES'
            FROM information_schema.CHECK_CONSTRAINTS
            WHERE CONSTRAINT_SCHEMA=DATABASE()
            ORDER BY TABLE_NAME,CONSTRAINT_NAME LIMIT 16385"
        } else {
            "SELECT tc.TABLE_NAME,cc.CONSTRAINT_NAME,cc.CHECK_CLAUSE,tc.ENFORCED
        FROM information_schema.TABLE_CONSTRAINTS tc JOIN information_schema.CHECK_CONSTRAINTS cc
          ON cc.CONSTRAINT_SCHEMA=tc.CONSTRAINT_SCHEMA AND cc.CONSTRAINT_NAME=tc.CONSTRAINT_NAME
        WHERE tc.TABLE_SCHEMA=DATABASE() AND tc.CONSTRAINT_TYPE='CHECK'
        ORDER BY tc.TABLE_NAME,cc.CONSTRAINT_NAME LIMIT 16385"
        },
    )
    .await?;
    if checks.len() > 16384 {
        return Err(unsupported());
    }
    for (table, name, clause, enforced) in checks {
        let mut expression = String::new();
        let mut chars = clause.chars();
        while let Some(c) = chars.next() {
            expression.push(if !maria && c == '\\' {
                chars.next().unwrap_or(c)
            } else {
                c
            });
        }
        let mut meta = json!({"name":name,"expression":expression});
        match enforced.as_str() {
            "NO" => meta["notEnforced"] = true.into(),
            "YES" => {}
            _ => return Err(unsupported()),
        }
        fields
            .get_mut(&table)
            .ok_or_else(unsupported)?
            .checks
            .push(meta);
    }
    if fields
        .values()
        .map(|t| t.foreign.len() + t.checks.len())
        .sum::<usize>() as u64
        != expected
    {
        return Err(unsupported());
    }
    Ok(())
}

pub(super) async fn read(
    client: &mut Conn,
    expected: u64,
    maria: bool,
) -> Result<(Value, String), ConnectError> {
    let tables:Vec<Table>=rows(client,"SELECT t.TABLE_NAME,t.TABLE_TYPE,IFNULL(t.ENGINE,''),
        IFNULL(c.CHARACTER_SET_NAME,''),IFNULL(t.TABLE_COLLATION,''),IFNULL(t.CREATE_OPTIONS,''),
        SUBSTRING(QUOTE(t.TABLE_COMMENT),2,CHAR_LENGTH(QUOTE(t.TABLE_COMMENT))-2),
        IFNULL(t.TABLE_ROWS,0),IFNULL(t.DATA_LENGTH,0),IFNULL(t.INDEX_LENGTH,0),IFNULL(t.DATA_FREE,0)
        FROM information_schema.TABLES t LEFT JOIN information_schema.COLLATION_CHARACTER_SET_APPLICABILITY c
        ON t.TABLE_COLLATION=c.COLLATION_NAME WHERE t.TABLE_SCHEMA=DATABASE() ORDER BY t.TABLE_NAME LIMIT 1025")
        .await?;
    if tables.is_empty() && expected == 0 {
        return Ok((json!({}), String::new()));
    }
    if tables.len() > 1024 {
        return Err(unsupported());
    }
    let mut fields = HashMap::<String, Fields>::new();
    let columns:Vec<Column>=rows(client,"SELECT TABLE_NAME,COLUMN_NAME,ORDINAL_POSITION,
        IF(COLUMN_DEFAULT IS NULL,NULL,QUOTE(COLUMN_DEFAULT)),IS_NULLABLE,COLUMN_TYPE,
        IFNULL(CHARACTER_SET_NAME,''),IFNULL(COLLATION_NAME,''),
        SUBSTRING(QUOTE(COLUMN_COMMENT),2,CHAR_LENGTH(QUOTE(COLUMN_COMMENT))-2),EXTRA,IFNULL(GENERATION_EXPRESSION,'')
        FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME,ORDINAL_POSITION LIMIT 16385")
        .await?;
    if columns.len() > 16384 {
        return Err(unsupported());
    }
    for mut row in columns {
        if maria {
            row.5 = match row.5.as_str() {
                "tinyint(4)" => "tinyint",
                "smallint(6)" => "smallint",
                "mediumint(9)" => "mediumint",
                "int(11)" | "integer" => "int",
                "bigint(20)" => "bigint",
                "char(1)" => "char",
                "boolean" => "tinyint(1)",
                "decimal(10, 0)" | "dec" => "decimal",
                other => other,
            }
            .to_owned();
            fields.entry(row.0.clone()).or_default().maria_column(row)?;
            continue;
        }
        fields.entry(row.0.clone()).or_default().column(row)?;
    }
    let visibility = if maria {
        "IF(IGNORED='YES','NO','YES')"
    } else {
        "IS_VISIBLE"
    };
    let keys: Vec<Key> = rows(
        client,
        &format!(
            "SELECT TABLE_NAME,INDEX_NAME,COLUMN_NAME,IFNULL(COLLATION,''),
        IFNULL(SUB_PART,-1),SEQ_IN_INDEX,INDEX_TYPE,NON_UNIQUE,{visibility},INDEX_COMMENT
        FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()
        ORDER BY TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX LIMIT 16385"
        ),
    )
    .await?;
    if keys.len() > 16384 {
        return Err(unsupported());
    }
    for row in keys {
        fields.get_mut(&row.0).ok_or_else(unsupported)?.key(row)?;
    }
    constraints(client, &mut fields, expected, maria).await?;
    let mut dump = String::new();
    let mut metadata = Vec::new();
    for row in tables {
        let table = fields.remove(&row.0).ok_or_else(unsupported)?;
        metadata.push(table.render(row, &mut dump, maria)?);
    }
    if !fields.is_empty() {
        return Err(unsupported());
    }
    Ok((json!({"tables":metadata}), dump))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_columns_require_an_expression_and_known_storage() {
        for (extra, expr, valid) in [
            ("VIRTUAL GENERATED", "`qty` - 1", true),
            ("STORED GENERATED", "`qty` * 2", true),
            ("STORED GENERATED", "", false),
            ("VIRTUAL GENERATED", "qty; SELECT 1", false),
            ("UNKNOWN GENERATED", "qty", false),
        ] {
            let mut fields = Fields::default();
            let result = fields.column((
                "t".into(),
                "total".into(),
                1,
                None,
                "YES".into(),
                "bigint".into(),
                String::new(),
                String::new(),
                String::new(),
                extra.into(),
                expr.into(),
            ));
            assert_eq!(result.is_ok(), valid);
            if valid {
                assert_eq!(fields.columns[0]["generation"]["expression"], expr);
                assert_eq!(fields.columns[0]["default"], "NULL");
            }
        }
    }

    #[test]
    fn rejects_missing_key_columns_and_ordinal_gaps() {
        let mut fields = Fields::default();
        assert!(
            fields
                .key((
                    "t".into(),
                    "PRIMARY".into(),
                    Some("missing".into()),
                    "A".into(),
                    -1,
                    1,
                    "BTREE".into(),
                    0,
                    "YES".into(),
                    String::new()
                ))
                .is_err()
        );
        assert!(
            fields
                .column((
                    "t".into(),
                    "id".into(),
                    2,
                    None,
                    "NO".into(),
                    "int".into(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new()
                ))
                .is_err()
        );
    }
}
