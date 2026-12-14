//! Definition and declarative exports for the PostgreSQL metadata subset.
use super::{AuthService, internal};
use crate::auth::wire::bytebase::v1::{
    DatabaseSDLSchema, GetDatabaseSDLSchemaRequest, GetSchemaStringRequest, GetSchemaStringResponse,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::io::{Cursor, Write};

pub(in crate::auth) const SDL: &str = "/bytebase.v1.DatabaseService/GetDatabaseSDLSchema";
pub(in crate::auth) const STRING: &str = "/bytebase.v1.DatabaseService/GetSchemaString";
fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported schema definition")
}

impl AuthService {
    async fn definition_source(
        &self,
        ctx: &RequestContext,
        name: &str,
        sdl: bool,
    ) -> Result<Value, ConnectError> {
        let (method, suffix) = if sdl {
            (SDL, "/sdlSchema")
        } else {
            (STRING, "/schemaString")
        };
        let target = self
            .database_target(ctx, name, method, "bb.databases.getSchema", suffix)
            .await
            .map_err(|mut e| {
                if sdl
                    && e.code == connectrpc::ErrorCode::InvalidArgument
                    && let Some(message) = &mut e.message
                    && let Some(reason) =
                        message.strip_prefix(&format!("failed to parse {name:?}: "))
                {
                    *message = reason.to_owned();
                }
                e
            })?;
        let row=target.db.query_static(
            "SELECT i.metadata->>'engine',s.metadata::text FROM instance i
             JOIN db d ON d.instance=i.resource_id LEFT JOIN db_schema s ON s.instance=d.instance AND s.db_name=d.name
             WHERE i.workspace=$1 AND i.project IS NOT DISTINCT FROM $2::text
               AND d.instance=$3 AND d.name=$4 AND d.project=$5",
            vec![Box::new(target.access.claims.workspace_id.clone()),Box::new(target.owner.clone()),
              Box::new(target.instance.clone()),Box::new(target.database.clone()),Box::new(target.project.clone())])
            .await.map_err(internal)?.pop().ok_or_else(||ConnectError::not_found(format!("database {name:?} not found")))?;
        let raw = match row.get::<_, Option<String>>(1) {
            Some(raw) => raw,
            None if sdl => {
                let database = target.database.clone();
                super::stored_schema(self, target, Some(&database)).await?
            }
            None => "{}".into(),
        };
        let engine = row
            .get::<_, Option<&str>>(0)
            .unwrap_or("ENGINE_UNSPECIFIED");
        if engine != "POSTGRES" {
            if sdl && matches!(engine, "REDIS" | "CLICKHOUSE") {
                return Err(ConnectError::invalid_argument(format!(
                    "SDL schema export is not supported for engine {engine}"
                )));
            }
            return Err(unsupported());
        }
        if raw.len() > 4 * 1024 * 1024 {
            return Err(unsupported());
        }
        let meta =
            crate::store::metadata_json::decode("omni.metadata.DatabaseSchemaMetadata", &raw)
                .map_err(internal)?;
        Ok(json!(meta))
    }

    pub(in crate::auth) async fn get_definition(
        &self,
        ctx: RequestContext,
        req: GetSchemaStringRequest,
    ) -> ServiceResult<GetSchemaStringResponse> {
        let meta = self.definition_source(&ctx, &req.name, false).await?;
        let kind = req.r#type.to_i32();
        let schema_string = match kind {
            0 if req.metadata.as_option().is_none() => {
                return Err(ConnectError::invalid_argument("metadata is required"));
            }
            0 => return Err(unsupported()),
            1 => render(&meta, false)?.text,
            _ => {
                let schema = find(&meta, "schemas", &req.schema, "schema")?;
                let name = &req.schema;
                match kind {
                    2 => {
                        let mut selected = schema.clone();
                        selected["skipDump"] = json!(false);
                        render(&json!({"schemas":[selected]}), false)?.text
                    }
                    3 => table(name, find(schema, "tables", &req.object, "table")?, false)?,
                    4 => view(name, find(schema, "views", &req.object, "view")?, false)?,
                    5..=8 => {
                        let (field, object) = [
                            ("materializedViews", "materialized view"),
                            ("functions", "function"),
                            ("procedures", "procedure"),
                            ("sequences", "sequence"),
                        ][(kind - 5) as usize];
                        find(schema, field, &req.object, object)?;
                        return Err(unsupported());
                    }
                    _ => {
                        return Err(ConnectError::invalid_argument(format!(
                            "unsupported schema type {kind}"
                        )));
                    }
                }
            }
        };
        Ok(Response::new(GetSchemaStringResponse {
            schema_string,
            ..Default::default()
        }))
    }

    pub(in crate::auth) async fn get_sdl(
        &self,
        ctx: RequestContext,
        req: GetDatabaseSDLSchemaRequest,
    ) -> ServiceResult<DatabaseSDLSchema> {
        let meta = self.definition_source(&ctx, &req.name, true).await?;
        let (schema, content_type) = match req.format.to_i32() {
            0 | 1 => (
                render(&meta, true)?.text.into_bytes(),
                "text/plain; charset=utf-8",
            ),
            2 => (render(&meta, true)?.archive()?, "application/zip"),
            other => {
                return Err(ConnectError::invalid_argument(format!(
                    "unsupported SDL format: {other}"
                )));
            }
        };
        Ok(Response::new(DatabaseSDLSchema {
            schema,
            content_type: content_type.into(),
            ..Default::default()
        }))
    }
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map(Vec::as_slice).unwrap_or_default()
}
fn find<'a>(v: &'a Value, key: &str, name: &str, kind: &str) -> Result<&'a Value, ConnectError> {
    list(v, key)
        .iter()
        .find(|item| item["name"] == name)
        .ok_or_else(|| ConnectError::not_found(format!("{kind} {name:?} not found")))
}
fn only(v: &Value, allowed: &[&str]) -> Result<(), ConnectError> {
    if v.as_object()
        .is_some_and(|obj| obj.keys().all(|k| allowed.contains(&k.as_str())))
    {
        Ok(())
    } else {
        Err(unsupported())
    }
}
fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
fn name(v: &Value) -> Result<&str, ConnectError> {
    v["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(unsupported)
}

#[derive(Default)]
struct Export {
    text: String,
    files: Vec<(String, String)>,
}
impl Export {
    fn push(&mut self, path: String, statement: String) {
        self.text.push_str(&statement);
        if !statement.is_empty() {
            self.files.push((path, statement));
        }
    }
    fn archive(self) -> Result<Vec<u8>, ConnectError> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let mut names = std::collections::HashSet::new();
        for (path, text) in self.files {
            if path.contains(['\\', ':', '\0'])
                || path.split('/').any(|s| matches!(s, "" | "." | ".."))
                || !names.insert(path.clone())
            {
                return Err(unsupported());
            }
            zip.start_file(
                path,
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .map_err(internal)?;
            zip.write_all(text.as_bytes()).map_err(internal)?;
        }
        Ok(zip.finish().map_err(internal)?.into_inner())
    }
}

fn owner(v: &Value, object: &str, sdl: bool) -> String {
    if !sdl && let Some(role) = v["owner"].as_str() {
        return format!("ALTER {object} OWNER TO {};\n\n", quote(role));
    }
    String::new()
}

fn comment(v: &Value, object: &str) -> String {
    v["comment"]
        .as_str()
        .map(|c| format!("COMMENT ON {object} IS '{}';\n\n", c.replace('\'', "''")))
        .unwrap_or_default()
}

fn render(meta: &Value, sdl: bool) -> Result<Export, ConnectError> {
    only(
        meta,
        &[
            "name",
            "owner",
            "characterSet",
            "collation",
            "searchPath",
            "schemas",
        ],
    )?;
    let mut export = Export::default();
    let mut schemas = Vec::new();
    let mut count = 0;
    for ns in list(meta, "schemas") {
        let schema = name(ns)?;
        if ns["skipDump"] == true || sdl && schema == "bbdataarchive" {
            continue;
        }
        count += 1 + list(ns, "tables").len() + list(ns, "views").len();
        if count > 4096 {
            return Err(unsupported());
        }
        only(
            ns,
            &["name", "owner", "comment", "tables", "views", "skipDump"],
        )?;
        if schema.len() > 63 || schema.contains('/') {
            return Err(unsupported());
        }
        let object = format!("SCHEMA {}", quote(schema));
        let mut sql = String::new();
        if schema != "public" {
            sql = format!("CREATE SCHEMA IF NOT EXISTS {};\n\n", quote(schema));
            sql += &owner(ns, &object, sdl);
        }
        sql += &comment(ns, &object);
        export.push(format!("schemas/{schema}/schema.sql"), sql);
        schemas.push((schema, ns));
    }
    let mut objects = Vec::new();
    for (schema, ns) in schemas {
        for kind in ["tables", "views"] {
            for item in list(ns, kind) {
                let id = name(item)?;
                if id.contains('/') {
                    return Err(unsupported());
                }
                objects.push((schema, id, kind, item));
            }
        }
    }
    // Without dependency edges the dump orders qualified names. SDL walks
    // each schema in metadata order, with its tables followed by its views.
    if !sdl {
        objects.sort_by_key(|&(schema, id, _, _)| (schema, id));
    }
    for (schema, id, kind, item) in objects {
        let sql = if kind == "tables" {
            table(schema, item, sdl)?
        } else {
            view(schema, item, sdl)?
        };
        export.push(format!("schemas/{schema}/{kind}/{id}.sql"), sql);
        if sdl
            && kind == "views"
            && let Some((_, file)) = export.files.last_mut()
        {
            file.pop();
        }
    }
    Ok(export)
}

fn table(schema: &str, t: &Value, sdl: bool) -> Result<String, ConnectError> {
    only(
        t,
        &[
            "name",
            "owner",
            "columns",
            "indexes",
            "comment",
            "rowCount",
            "dataSize",
            "indexSize",
        ],
    )?;
    let id = name(t)?;
    if id.len() > 63 || schema.len() > 63 || list(t, "columns").len() > 1600 {
        return Err(unsupported());
    }
    let object = format!("{}.{}", quote(schema), quote(id));
    let mut lines = Vec::new();
    for c in list(t, "columns") {
        only(
            c,
            &[
                "name",
                "position",
                "type",
                "nullable",
                "notNullConstraintName",
            ],
        )?;
        let field = name(c)?;
        let ty = c["type"].as_str().ok_or_else(unsupported)?;
        let mut line = format!("    {} {ty}", quote(field));
        if c["nullable"] != true {
            if let Some(nn) = c["notNullConstraintName"].as_str()
                && nn != format!("{id}_{field}_not_null")
            {
                line += &format!(" CONSTRAINT {}", quote(nn));
            }
            line += " NOT NULL";
        }
        lines.push(line);
    }
    let mut alter = String::new();
    if lines.is_empty() || list(t, "indexes").len() > 1 {
        return Err(unsupported());
    }
    for key in list(t, "indexes") {
        only(
            key,
            &[
                "name",
                "primary",
                "unique",
                "expressions",
                "type",
                "isConstraint",
                "descending",
                "definition",
                "opclassNames",
                "opclassDefaults",
            ],
        )?;
        if list(key, "expressions").len() > 32
            || key["primary"] != true
            || list(key, "descending").iter().any(|v| v != false)
            || list(key, "opclassDefaults").iter().any(|v| v != true)
        {
            return Err(unsupported());
        }
        let fields = list(key, "expressions")
            .iter()
            .map(|expr| {
                let field = expr.as_str().ok_or_else(unsupported)?;
                if field.is_empty()
                    || !field
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    || !list(t, "columns").iter().any(|c| c["name"] == field)
                {
                    return Err(unsupported());
                }
                Ok(field)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if fields.is_empty() {
            return Err(unsupported());
        }
        let constraint = format!(
            "CONSTRAINT {} PRIMARY KEY ({})",
            quote(name(key)?),
            fields.join(", ")
        );
        if sdl {
            lines.push(format!("    {constraint}"));
        } else {
            alter = format!("ALTER TABLE ONLY {object} ADD {constraint};\n\n");
        }
    }
    let mut sql = format!("CREATE TABLE {object} (\n{}\n);\n\n", lines.join(",\n"));
    sql += &owner(t, &format!("TABLE {object}"), sdl);
    sql += &alter;
    sql += &comment(t, &format!("TABLE {object}"));
    Ok(sql)
}

fn view(schema: &str, v: &Value, sdl: bool) -> Result<String, ConnectError> {
    only(v, &["name", "definition", "owner"])?;
    let object = format!("VIEW {}.{}", quote(schema), quote(name(v)?));
    let def = v["definition"].as_str().ok_or_else(unsupported)?;
    if sdl {
        Ok(format!(
            "CREATE {object} AS {};\n\n",
            def.trim_end().trim_end_matches(';')
        ))
    } else {
        Ok(format!(
            "CREATE {object} AS \n{def}\n\n{}",
            owner(v, &object, false)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_exports_fail_closed() {
        for field in ["functions", "sequences", "materializedViews"] {
            assert!(
                render(
                    &json!({"schemas":[{"name":"public",field:[{"name":"obj"}]}]}),
                    true
                )
                .is_err()
            );
        }
        assert!(render(&json!({"schemas":[{"name":"../outside"}]}), true).is_err());
        let mut export = Export::default();
        for _ in 0..2 {
            export.push("same.sql".into(), "SELECT 1;".into());
        }
        assert!(export.archive().is_err());
    }
    #[test]
    fn primary_key_uses_index_order() {
        let t = json!({"name":"items","columns":[{"name":"id","type":"integer"},{"name":"tenant","type":"uuid"}],
                     "indexes":[{"primary":true,"name":"pk","expressions":["tenant","id"]}]});
        for sdl in [true, false] {
            let sql = table("public", &t, sdl).unwrap();
            assert!(sql.contains("PRIMARY KEY (tenant, id)"));
            assert_eq!(sql.contains("ALTER TABLE ONLY"), !sdl);
        }
    }
}
