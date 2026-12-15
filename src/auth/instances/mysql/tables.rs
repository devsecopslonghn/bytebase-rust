//! MySQL 8 InnoDB tables. Read in batches, retaining the driver's ordinal
//! column order and binary index-name order independently of server collation.
use super::sync_error;
use connectrpc::ConnectError;
use mysql_async::{Conn, prelude::Queryable};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported MySQL table definition")
}

fn quote(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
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
    clauses: Vec<String>,
    keys: BTreeMap<String, Index>,
}

#[derive(Default)]
struct Index {
    unique: bool,
    columns: Vec<String>,
    lengths: Vec<String>,
    descending: Vec<bool>,
    parts: Vec<String>,
}

fn attribute(meta: &mut Value, key: &str, value: &str) {
    if !value.is_empty() {
        meta[key] = value.into();
    }
}

impl Fields {
    fn column(&mut self, row: Column) -> Result<(), ConnectError> {
        let (_, name, pos, default, nullable, ty, charset, collation, comment, extra, expr) = row;
        let base = ty.split(['(', ' ']).next().unwrap_or_default();
        if !matches!(
            base,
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
        ) || name.eq_ignore_ascii_case("my_row_id")
            || pos as usize != self.columns.len() + 1
            || !ty
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" (),".contains(&c))
        {
            return Err(unsupported());
        }
        let mut sql = format!("  {} {ty}", quote(&name));
        let mut meta = json!({"name":name,"position":pos,"type":ty});
        attribute(&mut meta, "characterSet", &charset);
        attribute(&mut meta, "collation", &collation);
        attribute(&mut meta, "comment", &comment);
        let generated = match extra.as_str() {
            "" | "auto_increment" => false,
            "STORED GENERATED" | "VIRTUAL GENERATED"
                if !expr.is_empty() && !expr.contains(['\\', '\n', ';']) =>
            {
                let kind = extra.trim_end_matches(" GENERATED");
                meta["generation"] = json!({"type":format!("TYPE_{kind}"),"expression":expr});
                sql.push_str(&format!(" GENERATED ALWAYS AS ({expr}) {kind}"));
                true
            }
            _ => return Err(unsupported()),
        };
        if nullable == "YES" {
            meta["nullable"] = true.into();
        } else {
            sql.push_str(" NOT NULL");
        }
        if extra == "auto_increment" {
            meta["default"] = "AUTO_INCREMENT".into();
            sql.push_str(" AUTO_INCREMENT");
        } else if let Some(value) =
            default.or_else(|| (nullable == "YES").then(|| "NULL".to_owned()))
        {
            if !generated {
                sql.push_str(&format!(" DEFAULT {value}"));
            }
            meta["default"] = value.into();
        }
        if !comment.is_empty() {
            sql.push_str(&format!(" COMMENT '{comment}'"));
        }
        self.columns.push(meta);
        self.clauses.push(sql);
        Ok(())
    }

    fn key(&mut self, row: Key) -> Result<(), ConnectError> {
        let (_, name, col, direction, length, seq, ty, non_unique, visible, comment) = row;
        let col = col.ok_or_else(unsupported)?;
        if ty != "BTREE"
            || visible != "YES"
            || !comment.is_empty()
            || !matches!(direction.as_str(), "A" | "D")
            || !self.columns.iter().any(|c| c["name"] == col)
        {
            return Err(unsupported());
        }
        let index = self.keys.entry(name).or_default();
        if seq as usize != index.parts.len() + 1 {
            return Err(unsupported());
        }
        let mut part = quote(&col);
        if length > 0 {
            part.push_str(&format!("({length})"));
        }
        if direction == "D" {
            part.push_str(" DESC");
        }
        index.unique = non_unique == 0;
        index.columns.push(col);
        index.lengths.push(length.to_string());
        index.descending.push(direction == "D");
        index.parts.push(part);
        Ok(())
    }

    fn render(mut self, row: Table, dump: &mut String) -> Result<Value, ConnectError> {
        let (name, kind, engine, charset, collation, options, comment, count, data, size, free) =
            row;
        if kind != "BASE TABLE"
            || engine != "InnoDB"
            || !options.is_empty()
            || self.columns.is_empty()
            || !self.keys.contains_key("PRIMARY")
            || self.columns.iter().any(|c| {
                c.get("collation").is_some()
                    && (c["collation"] != collation || c["characterSet"] != charset)
            })
        {
            return Err(unsupported());
        }
        let mut indexes = Vec::new();
        let mut secondary = Vec::new();
        for (key, index) in self.keys {
            let primary = key == "PRIMARY";
            let mut meta = json!({"name":key,"type":"BTREE","visible":true,"expressions":index.columns,"keyLength":index.lengths,"descending":index.descending});
            if index.unique {
                meta["unique"] = true.into();
            }
            let parts = index.parts.join(", ");
            if primary {
                meta["primary"] = true.into();
                self.clauses.push(format!("  PRIMARY KEY ({parts})"));
            } else {
                let prefix = if index.unique { "UNIQUE " } else { "" };
                secondary.push(format!("  {prefix}KEY {} ({parts})", quote(&key)));
            }
            indexes.push(meta);
        }
        self.clauses.extend(secondary);
        let mut table = json!({"name":name,"columns":self.columns,"indexes":indexes,"engine":engine,"charset":charset,"collation":collation});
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
        let id = quote(&name);
        dump.push_str(&format!("--\n-- Table structure for {id}\n--\nCREATE TABLE {id} (\n{}\n) ENGINE={engine} DEFAULT CHARSET={charset} COLLATE={collation}",self.clauses.join(",\n")));
        if !comment.is_empty() {
            dump.push_str(&format!(" COMMENT='{comment}'"));
        }
        dump.push_str(";\n\n");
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

pub(super) async fn read(client: &mut Conn) -> Result<(Value, String), ConnectError> {
    let tables:Vec<Table>=rows(client,"SELECT t.TABLE_NAME,t.TABLE_TYPE,IFNULL(t.ENGINE,''),
        IFNULL(c.CHARACTER_SET_NAME,''),IFNULL(t.TABLE_COLLATION,''),IFNULL(t.CREATE_OPTIONS,''),
        SUBSTRING(QUOTE(t.TABLE_COMMENT),2,CHAR_LENGTH(QUOTE(t.TABLE_COMMENT))-2),
        IFNULL(t.TABLE_ROWS,0),IFNULL(t.DATA_LENGTH,0),IFNULL(t.INDEX_LENGTH,0),IFNULL(t.DATA_FREE,0)
        FROM information_schema.TABLES t LEFT JOIN information_schema.COLLATION_CHARACTER_SET_APPLICABILITY c
        ON t.TABLE_COLLATION=c.COLLATION_NAME WHERE t.TABLE_SCHEMA=DATABASE() ORDER BY t.TABLE_NAME LIMIT 1025")
        .await?;
    if tables.is_empty() {
        return Ok((json!({}), String::new()));
    }
    if tables.len() > 1024 {
        return Err(unsupported());
    }
    let mut fields = HashMap::<String, Fields>::new();
    let columns:Vec<Column>=rows(client,"SELECT TABLE_NAME,COLUMN_NAME,ORDINAL_POSITION,
        IF(COLUMN_DEFAULT IS NULL,NULL,QUOTE(COLUMN_DEFAULT)),IS_NULLABLE,COLUMN_TYPE,
        IFNULL(CHARACTER_SET_NAME,''),IFNULL(COLLATION_NAME,''),
        SUBSTRING(QUOTE(COLUMN_COMMENT),2,CHAR_LENGTH(QUOTE(COLUMN_COMMENT))-2),EXTRA,GENERATION_EXPRESSION
        FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME,ORDINAL_POSITION LIMIT 16385")
        .await?;
    if columns.len() > 16384 {
        return Err(unsupported());
    }
    for row in columns {
        fields.entry(row.0.clone()).or_default().column(row)?;
    }
    let keys: Vec<Key> = rows(
        client,
        "SELECT TABLE_NAME,INDEX_NAME,COLUMN_NAME,IFNULL(COLLATION,''),
        IFNULL(SUB_PART,-1),SEQ_IN_INDEX,INDEX_TYPE,NON_UNIQUE,IS_VISIBLE,INDEX_COMMENT
        FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()
        ORDER BY TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX LIMIT 16385",
    )
    .await?;
    if keys.len() > 16384 {
        return Err(unsupported());
    }
    for row in keys {
        fields.get_mut(&row.0).ok_or_else(unsupported)?.key(row)?;
    }
    let mut dump = String::new();
    let mut metadata = Vec::new();
    for row in tables {
        let table = fields.remove(&row.0).ok_or_else(unsupported)?;
        metadata.push(table.render(row, &mut dump)?);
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
        assert_eq!(quote("a`b"), "`a``b`");
    }
}
