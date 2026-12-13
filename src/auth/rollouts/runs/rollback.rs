//! Preview only. Never execute generated restore statements on a managed database.
use super::{
    AuthService, ConnectError, Path, RequestContext, RequestDb, Response, ServiceResult, Value,
    resource_ids,
};
use crate::auth::wire::bytebase::v1::{
    PreviewTaskRunRollbackRequest, PreviewTaskRunRollbackResponse,
};
use regex::Regex;
use std::sync::LazyLock;

pub(crate) const ROLLBACK: &str = "/bytebase.v1.RolloutService/PreviewTaskRunRollback";
const INPUTS:&str="SELECT r.status,COALESCE((COALESCE(r.result->>'hasPriorBackup',r.result->>'has_prior_backup'))::boolean,false),
 (SELECT (l.payload#>'{priorBackupEnd,priorBackupDetail}')::text FROM task_run_log l
  WHERE l.project=r.project AND l.task_run_id=r.id AND l.payload->>'type'='PRIOR_BACKUP_END'
    AND l.payload->'priorBackupEnd' IS NOT NULL ORDER BY l.created_at,l.ctid LIMIT 1),
 t.instance,t.payload->>'sheetSha256',b.content,i.metadata->>'engine'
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
            if row.get::<_, Option<&str>>(6) != Some("POSTGRES") {
                return Err(ConnectError::unimplemented(
                    "rollback preview for this engine is pending",
                ));
            }
            statements.push(postgres(&db, instance, sql, item).await?);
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

// Accept a single simple statement only. Do not guess a write set from
// compound SQL, expressions, quoted names or a partially matched script.
static SIMPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?ix)^(delete\s+from|update)\s+([a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?)(?:\s+set\s+([a-z_][a-z0-9_]*)\s*=\s*-?[0-9]+)?(?:\s+where\s+[a-z_][a-z0-9_]*\s*=\s*-?[0-9]+)?$").unwrap()
});

async fn postgres(
    db: &RequestDb,
    instance: &str,
    script: &str,
    item: &Value,
) -> Result<String, ConnectError> {
    let source = &item["sourceTable"];
    let backup = &item["targetTable"];
    if source.is_null() {
        return Err(failure("backup item source table is nil"));
    }
    if backup.is_null() {
        return Err(failure("backup item target table is nil"));
    }
    let mut database = String::new();
    for (label, table) in [("source", source), ("target", backup)] {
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
        if label == "source" {
            database = value.to_owned()
        }
    }
    let unsupported = || {
        ConnectError::unimplemented(
            "rollback preview requires a simple PostgreSQL DELETE or UPDATE",
        )
    };
    let script = script.trim_end();
    let original = script.strip_suffix(';').unwrap_or(script);
    if !original.is_ascii() || original.contains(['\n', '\r']) || original.len() > 1000 {
        return Err(unsupported());
    }
    let captures = SIMPLE.captures(original).ok_or_else(unsupported)?;
    let field = captures.get(3).map(|c| c.as_str().to_ascii_lowercase());
    if captures[1].eq_ignore_ascii_case("update") != field.is_some() {
        return Err(unsupported());
    }
    let (start, end) = (pos(item, "startPosition"), pos(item, "endPosition"));
    if start > (1, 0) || end < (1, script.len() as u64) {
        return Err(failure("no original SQL"));
    }
    let rows=db.query("SELECT s.metadata::text FROM db_schema s JOIN db d ON d.instance=s.instance AND d.name=s.db_name WHERE s.instance=$1 AND s.db_name=$2 AND NOT d.deleted".into(),vec![Box::new(instance.to_owned()),Box::new(database.clone())]).await.map_err(|_|failure("failed to get database metadata"))?;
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
    let relation = captures[2].to_ascii_lowercase();
    if relation != format!("{schema}.{name}")
        && !(schema == "public" && relation == name && list(&meta, "searchPath").is_empty())
    {
        return Err(failure(format!(
            "could not find statement at position (line {}:{} - {}:{})",
            start.0, start.1, end.0, end.1
        )));
    }
    restore(table, schema, name, backup, original, field.as_deref())
}

fn restore(
    table: &Value,
    schema: &str,
    name: &str,
    backup: &Value,
    original: &str,
    field: Option<&str>,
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
            if field == Some(key) {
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
    if let Some(field) = field {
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
                        (col != field).then(|| quote(col))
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
        let f = quote(field);
        out.push_str(&format!(
            " ON CONFLICT {target} DO UPDATE SET {f} = EXCLUDED.{f}"
        ));
    }
    out.push(';');
    Ok(out)
}
