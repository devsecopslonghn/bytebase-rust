//! Preview only. Never execute generated restore statements on a managed database.
use super::{
    AuthService, ConnectError, Path, RequestContext, RequestDb, Response, ServiceResult, Value,
    resource_ids,
};
use crate::auth::wire::bytebase::v1::{
    PreviewTaskRunRollbackRequest, PreviewTaskRunRollbackResponse,
};
mod mysql;
mod statements;

pub(crate) const ROLLBACK: &str = "/bytebase.v1.RolloutService/PreviewTaskRunRollback";
const INPUTS:&str="SELECT r.status,COALESCE((COALESCE(r.result->>'hasPriorBackup',r.result->>'has_prior_backup'))::boolean,false),
 (SELECT (l.payload#>'{priorBackupEnd,priorBackupDetail}')::text FROM task_run_log l
  WHERE l.project=r.project AND l.task_run_id=r.id AND l.payload->>'type'='PRIOR_BACKUP_END'
    AND l.payload->'priorBackupEnd' IS NOT NULL ORDER BY l.created_at,l.ctid LIMIT 1),
 t.instance,t.payload->>'sheetSha256',b.content,i.metadata->>'engine',
 COALESCE(i.metadata->>'mysqlLowerCaseTableNames',i.metadata->>'mysql_lower_case_table_names','0') <> '0'
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 LEFT JOIN (task_run r JOIN task rt ON rt.project=r.project AND rt.id=r.task_id)
 ON r.project=pl.project AND rt.plan_id=pl.id AND r.id=$4
 LEFT JOIN task t ON t.project=pl.project AND t.plan_id=pl.id AND t.id=$5
 LEFT JOIN instance i ON i.resource_id=t.instance AND i.workspace=p.workspace
 LEFT JOIN sheet_blob_ref ref ON ref.project=t.project AND ref.sha256=CASE
    WHEN t.payload->>'sheetSha256' ~ '^[a-fA-F0-9]{64}$' THEN decode(t.payload->>'sheetSha256','hex') END
 LEFT JOIN sheet_blob b ON b.sha256=ref.sha256
 WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3";

fn failure(detail: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(format!("failed to generate restore sql: {detail}"))
}

impl AuthService {
    pub(crate) async fn preview_task_run_rollback(
        &self,
        ctx: RequestContext,
        req: PreviewTaskRunRollbackRequest,
    ) -> ServiceResult<PreviewTaskRunRollbackResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                ROLLBACK,
                "bb.taskRuns.list",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let path = Path::parse(&req.name, true).map_err(|e| {
            ConnectError::invalid_argument(format!(
                "failed to get task run uid: {}",
                e.message.as_deref().unwrap_or_default()
            ))
        })?;
        let task = super::numeric(req.name.rsplit('/').nth(2).unwrap_or_default(), "task")?;
        let project = path.project;
        let plan = path.plan;
        let run = path.run.unwrap_or_default();
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = db
            .query(
                INPUTS.into(),
                vec![
                    Box::new(access.claims.workspace_id),
                    Box::new(project.to_owned()),
                    Box::new(plan),
                    Box::new(run),
                    Box::new(task),
                ],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to list task runs"))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("plan {plan} not found in project {project}"))
        })?;
        let status = row
            .get::<_, Option<&str>>(0)
            .ok_or_else(|| ConnectError::not_found(format!("task run {run} not found")))?;
        if status != "DONE" {
            return Err(ConnectError::invalid_argument(format!(
                "task run {run} is not done"
            )));
        }
        if !row.get::<_, bool>(1) {
            return Err(ConnectError::invalid_argument(format!(
                "task run {run} has no rollback"
            )));
        }
        let detail = row.get::<_, Option<&str>>(2).ok_or_else(|| {
            ConnectError::invalid_argument(format!("task run {run} has no backup detail in logs"))
        })?;
        let detail: Value = serde_json::from_str(detail)
            .map_err(|_| ConnectError::internal("failed to list task run logs"))?;
        let instance = row.get::<_, Option<&str>>(3).ok_or_else(|| {
            ConnectError::not_found(format!("task {task} not found in plan {plan}"))
        })?;
        if row.get::<_, Option<&str>>(4).is_none_or(str::is_empty) {
            return Err(ConnectError::invalid_argument(format!(
                "task {task} has no sheet"
            )));
        }
        let sql = row
            .get::<_, Option<&str>>(5)
            .ok_or_else(|| ConnectError::not_found(format!("sheet not found for task {task}")))?;
        let mut statements = Vec::new();
        for item in detail["items"].as_array().into_iter().flatten() {
            statements.push(match row.get::<_, Option<&str>>(6) {
                Some("POSTGRES") => postgres(&db, instance, sql, item).await?,
                Some("MYSQL" | "MARIADB") => {
                    mysql::preview(&db, instance, sql, item, row.get(7)).await?
                }
                // The pinned BackupGenerator capability check precedes
                // even the validation of individual backup table names.
                Some(
                    engine @ ("BIGQUERY" | "CASSANDRA" | "CLICKHOUSE" | "COCKROACHDB" | "COSMOSDB"
                    | "DATABRICKS" | "DORIS" | "DYNAMODB" | "ELASTICSEARCH" | "HIVE"
                    | "MONGODB" | "OCEANBASE" | "REDIS" | "REDSHIFT" | "SNOWFLAKE"
                    | "SPANNER" | "STARROCKS" | "TRINO"),
                ) => {
                    return Err(failure(format!("engine {engine} is not supported")));
                }
                other => {
                    if matches!(other, Some("MSSQL" | "ORACLE" | "TIDB")) {
                        databases(item)?;
                    }
                    return Err(ConnectError::unimplemented(
                        "rollback preview for this engine is pending",
                    ));
                }
            });
        }
        Ok(Response::new(PreviewTaskRunRollbackResponse {
            statement: statements.join("\n"),
            ..Default::default()
        }))
    }
}

fn quote(id: &str) -> String {
    format!("\"{}\"", id.replace('"', "\"\""))
}
fn text<'a>(object: &'a Value, key: &str) -> &'a str {
    object[key].as_str().unwrap_or_default()
}
fn list<'a>(object: &'a Value, key: &str) -> &'a [Value] {
    object[key]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}
fn pos(item: &Value, key: &str) -> (u64, u64) {
    let p = &item[key];
    (
        p["line"].as_u64().unwrap_or_default(),
        p["column"].as_u64().unwrap_or_default(),
    )
}

fn databases(item: &Value) -> Result<[&str; 2], ConnectError> {
    let source = &item["sourceTable"];
    let backup = &item["targetTable"];
    if source.is_null() {
        return Err(failure("backup item source table is nil"));
    }
    if backup.is_null() {
        return Err(failure("backup item target table is nil"));
    }
    let mut ids = ["", ""];
    for (id, (label, table)) in ids.iter_mut().zip([("source", source), ("target", backup)]) {
        let name = text(table, "database");
        let value = resource_ids(name, ["instances", "databases"])
            .map(|[_, id]| id)
            .or_else(|_| {
                resource_ids(name, ["projects", "instances", "databases"]).map(|[_, _, id]| id)
            })
            .map_err(|err| {
                failure(format!(
                    "failed to get {label} database ID for {name}: {}",
                    err.message.as_deref().unwrap_or_default()
                ))
            })?;
        *id = value;
    }
    Ok(ids)
}

async fn postgres(
    db: &RequestDb,
    instance: &str,
    script: &str,
    item: &Value,
) -> Result<String, ConnectError> {
    let [database, _] = databases(item)?;
    let source = &item["sourceTable"];
    let backup = &item["targetTable"];
    let (start, end) = (pos(item, "startPosition"), pos(item, "endPosition"));
    let writes = statements::parse(script, start, end).ok_or_else(|| {
        ConnectError::unimplemented(
            "rollback preview requires supported PostgreSQL DELETE or UPDATE statements",
        )
    })?;
    if writes.is_empty() {
        return Err(failure("no original SQL"));
    }
    let rows=db.query("SELECT s.metadata::text FROM db_schema s JOIN db d ON d.instance=s.instance AND d.name=s.db_name WHERE s.instance=$1 AND s.db_name=$2 AND NOT d.deleted".into(),vec![Box::new(instance.to_owned()),Box::new(database.to_owned())]).await.map_err(|_|failure("failed to get database metadata"))?;
    let row = rows
        .first()
        .ok_or_else(|| failure(format!("database metadata not found for {database}")))?;
    let meta: Value =
        serde_json::from_str(row.get(0)).map_err(|_| failure("invalid database metadata"))?;
    let schema = source["schema"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("public");
    let name = text(source, "table");
    let namespace = list(&meta, "schemas")
        .iter()
        .find(|s| s["name"] == schema)
        .ok_or_else(|| failure(format!("schema metadata not found for {schema}")))?;
    let table = list(namespace, "tables")
        .iter()
        .find(|t| t["name"] == name)
        .ok_or_else(|| failure(format!("table metadata not found for {schema}.{name}")))?;
    let mut fields = Vec::new();
    let mut matched = false;
    let resolved = std::cell::OnceCell::new();
    for write in &writes {
        if write.table != name {
            continue;
        }
        let namespace = write.schema.as_deref().or_else(|| {
            resolved
                .get_or_init(|| unqualified_schema(&meta, name))
                .as_deref()
        });
        if namespace != Some(schema) {
            continue;
        }
        matched = true;
        for field in &write.fields {
            if !fields.contains(field) {
                fields.push(field.clone());
            }
        }
    }
    if !matched {
        return Err(failure(format!(
            "could not find statement at position (line {}:{} - {}:{})",
            start.0, start.1, end.0, end.1
        )));
    }
    restore(
        table,
        schema,
        name,
        backup,
        &statements::comment(&writes),
        &fields,
    )
}

fn restore(
    table: &Value,
    schema: &str,
    name: &str,
    backup: &Value,
    original: &str,
    fields: &[String],
) -> Result<String, ConnectError> {
    let columns = list(table, "columns");
    let mut names = Vec::new();
    let mut overriding = "";
    for col in columns {
        if !col["generation"].is_null() {
            continue;
        }
        let key = text(col, "name");
        if col["identityGeneration"] == "ALWAYS" {
            if fields.iter().any(|field| field == key) {
                return Err(failure(format!(
                    "cannot restore an UPDATE of {key:?}, a GENERATED ALWAYS identity column"
                )));
            }
            overriding = " OVERRIDING SYSTEM VALUE";
        }
        names.push(quote(key));
    }
    let names = names.join(", ");
    let mut out = format!(
        "/*\nOriginal SQL:\n{original}\n*/\nINSERT INTO {}.{} ({names}){overriding} SELECT {names} FROM {}.{}",
        quote(schema),
        quote(name),
        quote(text(backup, "schema")),
        quote(text(backup, "table"))
    );
    if !fields.is_empty() {
        let indexes = list(table, "indexes");
        let target = indexes
            .iter()
            .filter(|i| i["primary"] == true)
            .chain(
                indexes
                    .iter()
                    .filter(|i| i["primary"] != true && i["unique"] == true),
            )
            .find_map(|index| {
                let parts = list(index, "expressions")
                    .iter()
                    .map(|v| {
                        let col = columns
                            .iter()
                            .map(|c| text(c, "name"))
                            .find(|key| v == key || v == &quote(key))?;
                        (!fields.iter().any(|field| field == col)).then(|| quote(col))
                    })
                    .collect::<Option<Vec<_>>>()?;
                if index["primary"] == true || index["isConstraint"] == true {
                    return Some(format!("ON CONSTRAINT {}", quote(text(index, "name"))));
                }
                let def = text(index, "definition");
                (!def.is_empty() && !def.contains(" WHERE "))
                    .then(|| format!("({})", parts.join(", ")))
            })
            .ok_or_else(|| failure("no disjoint unique key found for table"))?;
        let assignments = fields
            .iter()
            .map(|field| {
                let f = quote(field);
                format!("{f} = EXCLUDED.{f}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            " ON CONFLICT {target} DO UPDATE SET {assignments}"
        ));
    }
    out.push(';');
    Ok(out)
}

// A view or sequence can hide a table later in the catalog search path.
fn unqualified_schema(meta: &Value, name: &str) -> Option<String> {
    let mut quoted = None;
    let mut entries = Vec::new();
    let mut start = 0;
    let path = text(meta, "searchPath");
    let mut chars = path.char_indices().peekable();
    while let Some((pos, ch)) = chars.next() {
        match quoted {
            Some(q) if ch == q => {
                if chars.next_if(|(_, next)| *next == q).is_none() {
                    quoted = None
                }
            }
            Some(_) => {}
            None if matches!(ch, '"' | '\'') => quoted = Some(ch),
            None if ch == ',' => {
                entries.push(&path[start..pos]);
                start = pos + 1;
            }
            None => {}
        }
    }
    if quoted.is_some() {
        return None;
    }
    entries.push(&path[start..]);
    let mut names = entries
        .into_iter()
        .map(|part| {
            let part = part.trim();
            for delim in ['"', '\''] {
                if let Some(inner) = part.strip_prefix(delim).and_then(|s| s.strip_suffix(delim)) {
                    return inner.replace(&format!("{delim}{delim}"), &delim.to_string());
                }
            }
            part.to_lowercase()
        })
        .filter(|schema| {
            !schema.is_empty()
                && schema != "$user"
                && ![
                    "pg_catalog",
                    "information_schema",
                    "pg_toast",
                    "pg_temp_1",
                    "pg_temp_2",
                    "pg_global",
                ]
                .iter()
                .any(|system| schema.eq_ignore_ascii_case(system))
        })
        .peekable();
    if names.peek().is_none() {
        return Some("public".into());
    }
    names.find(|schema| {
        list(meta, "schemas").iter().any(|s| {
            s["name"] == schema.as_str()
                && [
                    "tables",
                    "views",
                    "materializedViews",
                    "externalTables",
                    "sequences",
                ]
                .iter()
                .any(|kind| {
                    list(s, kind)
                        .iter()
                        .any(|relation| relation["name"] == name)
                })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn lookup_obeys_quoted_path_and_shadowing() {
        let mut meta = json!({"searchPath":r#""$user", pg_catalog, "A,""B", PUBLIC"#,
             "schemas":[{"name":"public","tables":[{"name":"t"}]},
                        {"name":"A,\"B","sequences":[{"name":"t"}]}]});
        assert_eq!(unqualified_schema(&meta, "t").as_deref(), Some("A,\"B"));
        meta["searchPath"] = json!("missing");
        assert!(unqualified_schema(&meta, "t").is_none());
        meta["searchPath"] = json!("$user, pg_catalog");
        assert_eq!(unqualified_schema(&meta, "t").as_deref(), Some("public"));
    }
}
