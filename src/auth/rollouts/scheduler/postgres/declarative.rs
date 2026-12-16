//! Additive SDL for one plain PostgreSQL table. Reject any catalog shape
//! whose objects or attributes would be implicitly dropped by the diff.
use super::{Attempt, Client, Error, Row, Value, json};
use crate::auth::postgres_types::preview_identifier;
use sha2::{Digest, Sha256};
use tokio_postgres::Transaction;

pub(super) struct Change {
    pub name: String,
    pub version: String,
    sha: String,
    source: Option<String>,
    pub commands: Vec<String>,
}

fn only(value: &Value, fields: &[&str]) -> Option<()> {
    value
        .as_object()?
        .keys()
        .all(|k| fields.contains(&k.as_str()))
        .then_some(())
}

fn existing_columns(
    tables: &[Value],
    table: &str,
    columns: &[(&str, &str, &str)],
) -> Option<usize> {
    let [current] = tables else { return None };
    only(
        current,
        &[
            "name",
            "owner",
            "columns",
            "dataSize",
            "indexSize",
            "rowCount",
        ],
    )?;
    if current["name"] != table {
        return None;
    }
    let old = current["columns"].as_array()?;
    if old.is_empty() || old.len() > columns.len() {
        return None;
    }
    for (index, col) in old.iter().enumerate() {
        only(
            col,
            &[
                "name",
                "position",
                "type",
                "nullable",
                "notNullConstraintName",
            ],
        )?;
        let (name, decl, ty) = columns[index];
        let nullable = match col.get("nullable") {
            Some(v) => v.as_bool()?,
            None => false,
        };
        if col["name"] != name
            || col["type"] != ty
            || col["position"] != index + 1
            || nullable != (decl == ty)
        {
            return None;
        }
    }
    Some(old.len())
}

fn diff(sheet: &str, source: &str) -> Option<Vec<String>> {
    let (table, fields) = sheet
        .trim_ascii()
        .strip_prefix("CREATE TABLE public.")?
        .strip_suffix(");")?
        .split_once(" (")?;
    if !preview_identifier(table) {
        return None;
    }
    let mut columns = Vec::new();
    for field in fields.split(", ") {
        let (name, declaration) = field.split_once(' ')?;
        let ty = declaration.strip_suffix(" NOT NULL").unwrap_or(declaration);
        if columns.len() == 16
            || !preview_identifier(name)
            || !matches!(ty, "integer" | "bigint" | "text" | "boolean")
            || columns.iter().any(|(n, _, _)| *n == name)
        {
            return None;
        }
        columns.push((name, declaration, ty));
    }
    let meta: Value = serde_json::from_str(source).ok()?;
    only(
        &meta,
        &[
            "name",
            "schemas",
            "owner",
            "collation",
            "characterSet",
            "searchPath",
        ],
    )?;
    let [schema] = meta["schemas"].as_array()?.as_slice() else {
        return None;
    };
    only(schema, &["name", "owner", "tables", "comment"])?;
    let reset_comment = match schema.get("comment") {
        None => false,
        Some(value) if value == "standard public schema" => true,
        _ => return None,
    };
    let mut commands = Vec::new();
    if schema["name"] != "public" {
        return None;
    }
    let tables = match schema.get("tables") {
        None => &[][..],
        Some(t) => t.as_array()?.as_slice(),
    };
    if tables.is_empty() {
        let defs = columns
            .iter()
            .map(|(name, decl, _)| format!("    \"{name}\" {decl}"))
            .collect::<Vec<_>>()
            .join(",\n");
        commands.push(format!("CREATE TABLE \"public\".\"{table}\" (\n{defs}\n)"));
    } else {
        let count = existing_columns(tables, table, &columns)?;
        for (name, decl, _) in &columns[count..] {
            commands.push(format!(
                "ALTER TABLE public.{table} ADD COLUMN {name} {decl}"
            ));
        }
    }
    if reset_comment {
        commands.push("COMMENT ON SCHEMA \"public\" IS NULL".into());
    }
    Some(commands)
}

impl Change {
    pub(super) async fn load(tx: &Transaction<'_>, row: &Row) -> Option<Self> {
        let payload: Value = serde_json::from_str(row.get(17)).ok()?;
        let [file] = payload["files"].as_array()?.as_slice() else {
            return None;
        };
        let sha = file["sheetSha256"].as_str()?;
        let version = file["version"].as_str()?;
        if version.is_empty() || sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let baseline: bool = row.get(14);
        let sheet = tx
            .query_opt(
                "SELECT b.content, ds.metadata::text
           FROM sheet_blob b JOIN sheet_blob_ref r USING(sha256)
           LEFT JOIN db_schema ds ON ds.instance=$3 AND ds.db_name=$4 AND NOT $5
           WHERE r.project=$1 AND b.sha256=decode($2,'hex')
             AND octet_length(b.content) BETWEEN 1 AND 8192
             AND ($5 OR octet_length(ds.metadata::text)<=65536)",
                &[
                    &row.get::<_, &str>(0),
                    &sha,
                    &row.get::<_, &str>(4),
                    &row.get::<_, &str>(5),
                    &baseline,
                ],
            )
            .await
            .ok()??;
        let sql: &str = sheet.get(0);
        if data_encoding::HEXLOWER.encode(&Sha256::digest(sql.as_bytes())) != sha {
            return None;
        }
        let source: Option<String> = sheet.get(1);
        // The first run records the live catalog before computing the diff.
        // No previous schema is authoritative until that baseline is saved.
        let commands = match &source {
            Some(metadata) => diff(sql, metadata)?,
            None if baseline => Vec::new(),
            None => return None,
        };
        Some(Self {
            name: row.get(16),
            version: version.into(),
            sha: sha.into(),
            source,
            commands,
        })
    }

    pub(super) async fn current(
        &mut self,
        tx: &Transaction<'_>,
        project: &str,
        instance: &str,
        database: &str,
        live: &str,
    ) -> Result<bool, Error> {
        let row = tx
            .query_opt(
                "SELECT b.content FROM sheet_blob_ref r
            JOIN sheet_blob b USING(sha256)
            WHERE r.project=$1 AND b.sha256=decode($2,'hex')
            AND ($5::text IS NULL OR EXISTS (
              SELECT 1 FROM db_schema ds WHERE ds.instance=$3 AND ds.db_name=$4
              AND ds.metadata::text=$5 FOR KEY SHARE))
            AND octet_length(b.content)<=8192 FOR KEY SHARE OF r,b",
                &[&project, &self.sha, &instance, &database, &self.source],
            )
            .await?;
        let Some(row) = row else { return Ok(false) };
        let sql: &str = row.get(0);
        if data_encoding::HEXLOWER.encode(&Sha256::digest(sql.as_bytes())) != self.sha {
            return Ok(false);
        }
        if live.len() > 65536 {
            return Ok(false);
        }
        let Some(commands) = diff(sql, live) else {
            return Ok(false);
        };
        if self.source.is_some() && self.commands != commands {
            return Ok(false);
        }
        self.commands = commands;
        Ok(true)
    }

    pub(super) async fn log_file(&self, job: &Attempt, db: &Client) -> Result<(), Error> {
        job.log(
            db,
            json!({"type":"RELEASE_FILE_EXECUTE","releaseFileExecute":{"version":self.version}}),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserve_custom_comments_and_validate_all_append_operations() {
        let meta = r#"{"schemas":[{"name":"public","comment":"standard public schema","tables":[{"name":"items","columns":[{"name":"id","type":"integer","position":1}]}]}]}"#;
        let sql = "CREATE TABLE public.items (id integer NOT NULL, note text, num integer);";
        assert_eq!(
            diff(sql, meta).unwrap(),
            [
                "ALTER TABLE public.items ADD COLUMN note text",
                "ALTER TABLE public.items ADD COLUMN num integer",
                "COMMENT ON SCHEMA \"public\" IS NULL",
            ]
        );
        assert!(diff(sql, &meta.replace("standard public schema", "retain this")).is_none());
        assert!(diff(&sql.replace("num integer", "note integer"), meta).is_none());
        assert!(diff(&sql.replace("num integer", "num integer DEFAULT 1"), meta).is_none());
    }

    #[test]
    fn reject_partial_or_destructive_schema_diffs() {
        let meta = r#"{"schemas":[{"name":"public","tables":[{"name":"items","columns":[{"name":"id","type":"integer","position":1}]}]}]}"#;
        let sql = "CREATE TABLE public.items (id integer NOT NULL, note text);";
        assert_eq!(
            diff(sql, meta).unwrap(),
            ["ALTER TABLE public.items ADD COLUMN note text"]
        );
        assert_eq!(diff(&sql.replace(", note text", ""), meta), Some(vec![]));
        for bad in [
            "id bigint NOT NULL",
            "note text",
            "id integer",
            "id integer NOT NULL, id text",
            "id integer NOT NULL, note text DEFAULT 'x'",
        ] {
            assert!(diff(&format!("CREATE TABLE public.items ({bad});"), meta).is_none());
        }
        assert!(diff(&format!("{sql} DROP TABLE public.items;"), meta).is_none());
        assert!(
            diff(
                sql,
                &meta.replace("\"position\"", "\"comment\":\"keep\",\"position\"")
            )
            .is_none()
        );
    }
}
