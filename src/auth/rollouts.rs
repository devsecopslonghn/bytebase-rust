mod create;

// Execution and prior backup must select exactly the same primary keys.
// Rollback preview recognizes the same syntax without executing the sheet.
const MYSQL_ID: &str = r"-?(?:0|[1-9][0-9]{0,8})";

fn mysql_id_predicates() -> String {
    let id = MYSQL_ID;
    format!(
        r"(?:id IN \({id}(?:, ?{id}){{0,31}}\)|id BETWEEN {id} AND {id}|id >= {id} AND id <= {id})"
    )
}

fn mysql_keys(predicate: &str) -> Option<Vec<i64>> {
    use regex::Regex;
    use std::sync::LazyLock;
    static VALID: LazyLock<Regex> = LazyLock::new(|| {
        let choices = mysql_id_predicates();
        Regex::new(&format!(r"\A(?:id *= *{MYSQL_ID}|{choices})\z")).unwrap()
    });
    if !VALID.is_match(predicate) {
        return None;
    }
    if let Some(list) = predicate.strip_prefix("id IN (") {
        return list
            .strip_suffix(')')?
            .split(',')
            .map(|v| v.trim_ascii_start().parse().ok())
            .collect();
    }
    let bounds = predicate
        .strip_prefix("id BETWEEN ")
        .and_then(|s| s.split_once(" AND "))
        .or_else(|| predicate.strip_prefix("id >= ")?.split_once(" AND id <= "));
    if let Some((first, last)) = bounds {
        let first = first.parse::<i64>().ok()?;
        let last = last.parse::<i64>().ok()?;
        // Apply the same per-statement limit as IN before allocating.
        if !(0..32).contains(&(last - first)) {
            return None;
        }
        return Some((first..=last).collect());
    }
    Some(vec![
        predicate
            .split_once('=')?
            .1
            .trim_ascii_start()
            .parse()
            .ok()?,
    ])
}

fn mysql_identifier(name: &str) -> bool {
    !include_str!("review_run/worker/rules/mysql.txt")
        .split_ascii_whitespace()
        .any(|word| word == name)
}

// Only independent integer assignments are order-insensitive. Reject
// duplicate targets, primary key changes and references to other columns.
pub(super) fn mysql_update(head: &str) -> Option<(&str, Vec<&str>)> {
    use regex::Regex;
    use std::sync::LazyLock;
    static TABLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A[a-z_][a-z_0-9]{0,62}\z").unwrap());
    static SET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A([a-z_][a-z_0-9]{0,62}) *= *(?:DEFAULT|(?:([a-z_][a-z_0-9]{0,62}) [+-] )?-?(?:0|[1-9][0-9]{0,8}))\z").unwrap()
    });
    let (name, assignments) = head.strip_prefix("UPDATE ")?.split_once(" SET ")?;
    if !TABLE.is_match(name) || !mysql_identifier(name) {
        return None;
    }
    let mut fields = Vec::new();
    for pair in assignments.split(',') {
        if fields.len() >= 16 {
            return None;
        }
        let parts = SET.captures(pair.trim_ascii_start())?;
        let field = parts.get(1)?.as_str();
        if field == "id"
            || fields.contains(&field)
            || !mysql_identifier(field)
            || parts.get(2).is_some_and(|v| v.as_str() != field)
        {
            return None;
        }
        fields.push(field);
    }
    Some((name, fields))
}

pub(super) const MYSQL_DUPLICATE: &str = " ON DUPLICATE KEY UPDATE ";

// Rollback reconstruction still accepts only plain inserts. An upsert can
// change existing rows even when every supplied key is explicit.
pub(super) fn mysql_write_insert(body: &str) -> Option<(&str, Vec<&str>)> {
    mysql_write_insert_with(body, |_, _| {})
}

// Review collects typed operands only for sheets that pass the entire
// grammar, including every ON DUPLICATE KEY assignment.
pub(super) fn mysql_write_insert_with<'a>(
    body: &'a str,
    visit: impl FnMut(&'a str, &'a str),
) -> Option<(&'a str, Vec<&'a str>)> {
    let Some((insert, assignments)) = body.split_once(MYSQL_DUPLICATE) else {
        return mysql_insert_with(body, visit);
    };
    let (table, columns) = mysql_insert_with(insert, visit)?;
    let mut updated = Vec::new();
    for assignment in assignments.split(',') {
        let (field, value) = assignment.split_once('=')?;
        let field = field.trim_matches(' ');
        let source = value
            .trim_matches(' ')
            .strip_prefix("VALUES(")?
            .strip_suffix(')')?;
        if field == "id" || field != source || !columns.contains(&field) || updated.contains(&field)
        {
            return None;
        }
        updated.push(field);
    }
    Some((table, columns))
}

// Review and execution must agree on the entire INSERT. The caller
// supplies a single statement without its trailing semicolon.
pub(super) fn mysql_insert(body: &str) -> Option<(&str, Vec<&str>)> {
    mysql_insert_with(body, |_, _| {})
}

fn mysql_insert_with<'a>(
    body: &'a str,
    mut visit: impl FnMut(&'a str, &'a str),
) -> Option<(&'a str, Vec<&'a str>)> {
    use regex::Regex;
    use std::sync::LazyLock;
    static HEADER: LazyLock<Regex> = LazyLock::new(|| {
        let field = r"[a-z_][a-z_0-9]{0,62}";
        Regex::new(&format!(
            r"\AINSERT INTO ({field}) \(({field}(?:, ?{field}){{0,15}})\) VALUES "
        ))
        .unwrap()
    });
    static INTEGER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A-?(?:0|[1-9][0-9]{0,8})\z").unwrap());
    let parts = HEADER.captures(body)?;
    let table = parts.get(1)?.as_str();
    if !mysql_identifier(table) {
        return None;
    }
    let mut columns = Vec::new();
    for column in parts.get(2)?.as_str().split(',').map(str::trim_ascii_start) {
        if columns.contains(&column) || !mysql_identifier(column) {
            return None;
        }
        columns.push(column);
    }
    // Keep the key mandatory regardless of its ordinal. No quoting or
    // expressions are allowed, so a closing parenthesis always ends a row.
    if !columns.contains(&"id") {
        return None;
    }
    let rows = body[parts.get(0)?.end()..].strip_suffix(')')?;
    for (index, row) in rows.split("),").enumerate() {
        if index >= 32 {
            return None;
        }
        let row = row.strip_prefix(' ').unwrap_or(row).strip_prefix('(')?;
        let mut values = row.split(',');
        for &column in &columns {
            let value = values.next()?;
            let value = value.strip_prefix(' ').unwrap_or(value);
            visit(column, value);
            // Keep the key explicit. DEFAULT never substitutes for a key,
            // even when a release lists id after the other columns.
            if column != "id" && value == "DEFAULT" {
                continue;
            }
            if !INTEGER.is_match(value) {
                return None;
            }
        }
        if values.next().is_some() {
            return None;
        }
    }
    Some((table, columns))
}

pub(super) struct MysqlAddition<'a> {
    pub table: &'a str,
    pub column: &'a str,
    pub index: Option<&'a str>,
}

// Review and execution share the entire bounded ALTER statement.
pub(super) fn mysql_addition(body: &str) -> Option<MysqlAddition<'_>> {
    static ALTER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
        r"\AALTER TABLE ([a-z_][a-z_0-9]{0,62}) ADD (?:COLUMN ([a-z_][a-z_0-9]{0,62}) (?:INT|BIGINT) NOT NULL DEFAULT 0|INDEX ([a-z_][a-z_0-9]{0,62}) \(([a-z_][a-z_0-9]{0,62})\))\z"
    ).unwrap()
    });
    let parts = ALTER.captures(body)?;
    if parts.get(2).is_some_and(|m| m.as_str() == "id")
        || !parts
            .iter()
            .skip(1)
            .flatten()
            .all(|m| mysql_identifier(m.as_str()))
    {
        return None;
    }
    Some(MysqlAddition {
        table: parts.get(1)?.as_str(),
        column: parts.get(2).or_else(|| parts.get(4))?.as_str(),
        index: parts.get(3).map(|m| m.as_str()),
    })
}

mod postgres_dml;
pub(super) use postgres_dml::TEXT as POSTGRES_TEXT;
pub(super) mod runs;
mod scheduler;
mod sheet;
pub(super) const CREATE: &str = "/bytebase.v1.RolloutService/CreateRollout";
use super::{
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{GetRolloutRequest, ListRolloutsRequest, ListRolloutsResponse, Rollout},
};
use crate::store::{
    pagination::Page,
    request::{Parameters, RequestDb},
    rollout_filter,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::collections::HashMap;
use tokio_postgres::Row;

pub(super) const GET: &str = "/bytebase.v1.RolloutService/GetRollout";
pub(super) const LIST: &str = "/bytebase.v1.RolloutService/ListRollouts";

const PLANS: &str = "SELECT pl.id,pl.name,
 to_char(pl.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(pl.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 WHERE p.workspace=$1 AND pl.project=$2 AND pl.config->>'hasRollout'='true'";

// Retain tasks outside the current environment list for the rollout update clock.
const TASKS:&str="SELECT t.plan_id,t.id,t.instance,i.project,t.db_name,t.environment,t.type,t.payload::text,
 COALESCE(r.status,'NOT_STARTED'),
 to_char(r.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(r.run_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),env.position
 FROM task t JOIN instance i ON i.resource_id=t.instance
 JOIN project p ON p.resource_id=t.project
 LEFT JOIN setting s ON s.workspace=p.workspace AND s.name='ENVIRONMENT'
 LEFT JOIN LATERAL (
    SELECT MAX(n) AS position FROM jsonb_array_elements(s.value->'environments') WITH ORDINALITY e(item,n)
    WHERE e.item->>'id'=t.environment
 ) env ON true
 LEFT JOIN LATERAL (
    SELECT status,updated_at,run_at FROM task_run WHERE project=t.project AND task_id=t.id
    ORDER BY id DESC LIMIT 1
 ) r ON true
 WHERE p.workspace=$1 AND t.project=$2 AND t.plan_id=ANY($3)
 ORDER BY t.plan_id,env.position,t.id";

// Stored messages can use either JSON or proto field names. Normalize
// aliases, enum numbers, timestamps and 64-bit fields before projection.
fn stored(message: &str, raw: &str) -> serde_json::Result<Value> {
    serde_json::to_value(crate::store::metadata_json::decode(message, raw)?)
}

fn conversion_error() -> ConnectError {
    ConnectError::internal("failed to convert to rollout")
}

fn release_state(state: &Value) -> Value {
    let mut out = json!({});
    for key in [
        "appliedCount",
        "computeTime",
        "pendingRanges",
        "deletedRevisions",
    ] {
        if let Some(value) = state.get(key) {
            out[key] = value.clone()
        }
    }
    let count =
        out["pendingRanges"]
            .as_array()
            .into_iter()
            .flatten()
            .fold(0_i32, |count, range| {
                let start = range["start"].as_i64().unwrap_or_default() as i32;
                let end = range["end"].as_i64().unwrap_or_default() as i32;
                count.wrapping_add(end.wrapping_sub(start))
            });
    out["pendingCount"] = json!(count);
    if let Some(deleted) = out
        .get_mut("deletedRevisions")
        .and_then(Value::as_array_mut)
    {
        for revision in deleted {
            if let Some(email) = revision["deleter"].as_str().filter(|s| !s.is_empty()) {
                revision["deleter"] = json!(format!("users/{email}"))
            }
        }
    }
    out
}

fn task(project: &str, stage: &str, row: &Row) -> Result<Value, ConnectError> {
    let id: i64 = row.get(1);
    let instance: &str = row.get(2);
    let target = match row.get::<_, Option<&str>>(3) {
        None => format!("instances/{instance}"),
        Some(p) if p == project => format!("projects/{p}/instances/{instance}"),
        Some(p) => {
            return Err(ConnectError::internal(format!(
                "failed to convert to rollout: internal: failed to convert task: task instance {instance:?} belongs to project {p:?}, not {project:?}"
            )));
        }
    };
    let kind: &str = row.get(6);
    let data: Value = stored("bytebase.store.Task", row.get(7)).map_err(|_| conversion_error())?;
    let status = if data["skipped"] == true {
        "SKIPPED"
    } else {
        match row.get::<_, &str>(8) {
            "AVAILABLE" => "PENDING",
            s => s,
        }
    };
    let mut result = json!({"name":format!("{stage}/tasks/{id}"),"type":kind,"status":status});
    for key in ["specId", "skippedReason", "skipTime"] {
        if let Some(value) = data.get(key) {
            result[key] = value.clone()
        }
    }
    if let Some(email) = data["skipper"].as_str().filter(|s| !s.is_empty()) {
        result["skipper"] = json!(format!("users/{email}"))
    }
    for (index, key) in [(9, "updateTime"), (10, "runTime")] {
        if let Some(t) = row.get::<_, Option<&str>>(index) {
            result[key] = json!(t)
        }
    }
    let sha = data["sheetSha256"].as_str().unwrap_or_default();
    let sheet = format!("projects/{project}/sheets/{sha}");
    match kind {
        "DATABASE_CREATE" => {
            result["target"] = json!(target);
            result["databaseCreate"] = json!({"sheet":sheet});
        }
        "DATABASE_MIGRATE" => {
            let db=row.get::<_,Option<&str>>(4).ok_or_else(||ConnectError::internal("failed to convert to rollout: internal: failed to convert task: schema update task database is nil"))?;
            result["target"] = json!(format!("{target}/databases/{db}"));
            let mut update = json!({});
            if let Some(release) = data["release"].as_str().filter(|s| !s.is_empty()) {
                update["release"] = json!(release);
                if data["releaseState"].is_object() {
                    update["releaseState"] = release_state(&data["releaseState"])
                }
            } else if !sha.is_empty() {
                update["sheet"] = json!(sheet)
            }
            result["databaseUpdate"] = update;
        }
        _ => return Err(conversion_error()),
    }
    Ok(result)
}

fn render(project: &str, plan: &Row, rows: &[Row]) -> Result<Rollout, ConnectError> {
    let id: i64 = plan.get(0);
    let name = format!("projects/{project}/plans/{id}/rollout");
    let updated = rows
        .iter()
        .filter_map(|r| r.get::<_, Option<&str>>(9))
        .fold(plan.get::<_, &str>(3), std::cmp::max);
    let mut stages = Vec::new();
    for group in rows.chunk_by(|a, b| a.get::<_, Option<i64>>(11) == b.get::<_, Option<i64>>(11)) {
        if group[0].get::<_, Option<i64>>(11).is_none() {
            continue;
        }
        let env = group[0].get::<_, &str>(5);
        let stage = if env.is_empty() { "-" } else { env };
        let path = format!("{name}/stages/{stage}");
        let tasks = group
            .iter()
            .map(|r| task(project, &path, r))
            .collect::<Result<Vec<_>, _>>()?;
        stages.push(json!({"id":stage,"name":path,"environment":format!("environments/{stage}"),"tasks":tasks}));
    }
    serde_json::from_value(json!({"name":name,"title":plan.get::<_,&str>(1),"createTime":plan.get::<_,&str>(2),"updateTime":updated,"stages":stages})).map_err(|_|conversion_error())
}

async fn populate(
    db: &RequestDb,
    ws: &str,
    project: &str,
    plans: &[Row],
    single: bool,
) -> Result<Vec<Rollout>, ConnectError> {
    if plans.is_empty() {
        return Ok(Vec::new());
    }
    let ids = plans
        .iter()
        .map(|row| row.get::<_, i64>(0))
        .collect::<Vec<_>>();
    let tasks = db
        .query(
            TASKS.into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(project.to_owned()),
                Box::new(ids),
            ],
        )
        .await
        .map_err(|_| {
            ConnectError::internal(if single {
                "failed to get tasks"
            } else {
                "failed to list tasks"
            })
        })?;
    let mut by_plan = HashMap::new();
    for group in tasks.chunk_by(|a, b| a.get::<_, i64>(0) == b.get::<_, i64>(0)) {
        by_plan.insert(group[0].get::<_, i64>(0), group);
    }
    plans
        .iter()
        .map(|plan| {
            let tasks = by_plan
                .get(&plan.get::<_, i64>(0))
                .copied()
                .unwrap_or_default();
            render(project, plan, tasks)
        })
        .collect()
}

impl AuthService {
    pub(crate) async fn get_rollout(
        &self,
        ctx: RequestContext,
        req: GetRolloutRequest,
    ) -> ServiceResult<Rollout> {
        let access = self
            .authorize_projects(
                &ctx,
                GET,
                "bb.rollouts.get",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let plan = req.name.strip_suffix("/rollout").ok_or_else(|| {
            ConnectError::invalid_argument(format!(
                "invalid rollout name {:?}, expected suffix /rollout",
                req.name
            ))
        })?;
        let [project, raw] = resource_ids(plan, ["projects", "plans"])?;
        let id = raw
            .parse::<i64>()
            .map_err(|_| ConnectError::invalid_argument(format!("invalid plan ID {raw:?}")))?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = &access.claims.workspace_id;
        let plans = db
            .query(
                format!("{PLANS} AND pl.id=$3"),
                vec![
                    Box::new(ws.clone()),
                    Box::new(project.to_owned()),
                    Box::new(id),
                ],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get plan"))?;
        let rollout = populate(&db, ws, project, &plans, true)
            .await?
            .pop()
            .ok_or_else(|| {
                ConnectError::not_found(format!("rollout {id} not found in project {project}"))
            })?;
        Ok(Response::new(rollout))
    }

    pub(crate) async fn list_rollouts(
        &self,
        ctx: RequestContext,
        req: ListRolloutsRequest,
    ) -> ServiceResult<ListRolloutsResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                LIST,
                "bb.rollouts.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let [project] = resource_ids(&req.parent, ["projects"])?;
        if access.rows.is_empty() {
            return Err(ConnectError::not_found(format!(
                "project {project:?} not found"
            )));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = &access.claims.workspace_id;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut args: Parameters = vec![
            Box::new(ws.clone()),
            Box::new(project.to_owned()),
            Box::new(page.limit + 1),
            Box::new(page.offset),
        ];
        let filter = rollout_filter::predicate(&req.filter, &mut args)
            .map_err(ConnectError::invalid_argument)?;
        let sql = format!(
            "{PLANS} AND ({filter}) ORDER BY pl.id DESC,pl.project DESC LIMIT $3::int OFFSET $4::int"
        );
        let mut plans = db
            .query(sql, args)
            .await
            .map_err(|_| ConnectError::internal("failed to list plans"))?;
        let mut out = ListRolloutsResponse::default();
        if plans.len() > page.limit as usize {
            plans.pop();
            out.next_page_token = page.next_token()
        }
        out.rollouts = populate(&db, ws, project, &plans, false).await?;
        Ok(Response::new(out))
    }
}
