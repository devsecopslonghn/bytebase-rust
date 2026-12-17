mod create;
pub(super) mod directive;
pub(super) mod queue;
mod specs;
mod worker;
pub(in crate::auth) use worker::Completion;
pub(in crate::auth) use worker::constant_projections;
pub(super) const CREATE: &str = "/bytebase.v1.PlanService/CreatePlan";
mod update;
pub(super) const UPDATE: &str = "/bytebase.v1.PlanService/UpdatePlan";
use super::{
    issues::approval_status,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{GetPlanRequest, ListPlansRequest, ListPlansResponse, Plan},
};
use crate::store::{
    pagination::Page,
    plan_filter,
    request::{Parameters, RequestDb},
};
pub(super) const LIST: &str = "/bytebase.v1.PlanService/ListPlans";
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) const GET: &str = "/bytebase.v1.PlanService/GetPlan";

const SELECT:&str="SELECT pl.project,pl.id,pl.name,pl.description,pl.creator,COALESCE(pl.last_plan_editor,pl.creator),
 to_char(pl.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(pl.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 pl.deleted,pl.config::text,i.id,i.status,i.payload::text,cr.status,cr.result::text
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 LEFT JOIN issue i ON (i.project,i.plan_id)=(pl.project,pl.id)
 LEFT JOIN plan_check_run cr ON (cr.project,cr.plan_id)=(pl.project,pl.id)";

const TASKS:&str="SELECT env.item->>'id',CASE WHEN (t.payload->>'skipped')::boolean THEN 'SKIPPED'
 WHEN latest.status IS NULL THEN 'NOT_STARTED' WHEN latest.status='AVAILABLE' THEN 'PENDING' ELSE latest.status END AS status,
 count(*)::int,env.n,t.plan_id
 FROM task t JOIN project p ON p.resource_id=t.project
 JOIN setting s ON s.workspace=p.workspace AND s.name='ENVIRONMENT'
 CROSS JOIN LATERAL jsonb_array_elements(s.value->'environments') WITH ORDINALITY env(item,n)
 LEFT JOIN LATERAL(SELECT status FROM task_run WHERE project=t.project AND task_id=t.id ORDER BY id DESC LIMIT 1) latest ON true
 WHERE p.workspace=$1 AND t.project=$2 AND t.plan_id=ANY($3) AND env.item->>'id'=t.environment
 GROUP BY 1,2,4,5 ORDER BY 5,4";

fn specs(project: &str, config: &Value) -> Vec<Value> {
    config["specs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|spec| {
            let mut out = json!({});
            if let Some(id) = spec.get("id") {
                out["id"] = id.clone()
            }
            for (kind, fields) in [
                (
                    "createDatabaseConfig",
                    &[
                        "target",
                        "database",
                        "table",
                        "characterSet",
                        "collation",
                        "cluster",
                        "owner",
                        "environment",
                    ][..],
                ),
                (
                    "changeDatabaseConfig",
                    &["targets", "release", "enablePriorBackup"][..],
                ),
            ] {
                if let Some(config) = spec.get(kind) {
                    out[kind] = json!({});
                    for key in fields {
                        if let Some(value) = config.get(*key) {
                            out[kind][*key] = value.clone()
                        }
                    }
                    if kind == "changeDatabaseConfig"
                        && let Some(hash) = config["sheetSha256"].as_str().filter(|v| !v.is_empty())
                    {
                        out[kind]["sheet"] = json!(format!("projects/{project}/sheets/{hash}"))
                    }
                }
            }
            out
        })
        .collect()
}

fn invalid() -> ConnectError {
    ConnectError::internal("failed to convert to plan")
}

fn check_counts(status: &str, raw: &str) -> Result<BTreeMap<String, i32>, ConnectError> {
    let mut counts = BTreeMap::from([(status.to_owned(), 1)]);
    let result: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    for advice in result["results"].as_array().into_iter().flatten() {
        let status = match &advice["status"] {
            Value::String(s) => s.as_str(),
            v if *v == 1 => "SUCCESS",
            v if *v == 2 => "WARNING",
            v if *v == 3 => "ERROR",
            _ => "STATUS_UNSPECIFIED",
        };
        *counts.entry(status.to_owned()).or_default() += 1;
    }
    Ok(counts)
}

fn convert(row: &tokio_postgres::Row) -> Result<Plan, ConnectError> {
    let project: &str = row.get(0);
    let id: i64 = row.get(1);
    let config: Value = serde_json::from_str(row.get(9)).map_err(|_| invalid())?;
    let state = if row.get::<_, bool>(8) {
        "DELETED"
    } else {
        "ACTIVE"
    };
    let mut v = json!({"name":format!("projects/{project}/plans/{id}"),"state":state,
 "title":row.get::<_,&str>(2),"description":row.get::<_,&str>(3),
 "creator":format!("users/{}",row.get::<_,&str>(4)),"lastPlanEditor":format!("users/{}",row.get::<_,&str>(5)),
 "createTime":row.get::<_,&str>(6),"updateTime":row.get::<_,&str>(7),
 "hasRollout":config["hasRollout"]==true,"specs":specs(project,&config)});
    if let Some(issue) = row.get::<_, Option<i64>>(10) {
        v["issue"] = json!(format!("projects/{project}/issues/{issue}"));
        v["issueStatus"] = json!(row.get::<_, &str>(11));
        let payload: Value = serde_json::from_str(row.get(12)).map_err(|_| invalid())?;
        if payload["draft"] != true {
            v["approvalStatus"] = json!(approval_status(&payload["approval"]))
        }
    }
    if let Some(status) = row.get::<_, Option<&str>>(13) {
        v["planCheckRunStatusCount"] = json!(check_counts(status, row.get(14))?);
    }
    serde_json::from_value(v).map_err(|_| invalid())
}

impl AuthService {
    pub(crate) async fn get_plan(
        &self,
        ctx: RequestContext,
        req: GetPlanRequest,
    ) -> ServiceResult<Plan> {
        let access = self
            .authorize_projects(&ctx, GET, "bb.plans.get", std::slice::from_ref(&req.name))
            .await?;
        let [project, raw] = resource_ids(&req.name, ["projects", "plans"])?;
        let id = raw
            .parse::<i64>()
            .map_err(|_| ConnectError::invalid_argument(format!("invalid plan ID {raw:?}")))?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let params = || -> crate::store::request::Parameters {
            vec![
                Box::new(access.claims.workspace_id.clone()),
                Box::new(project.to_owned()),
                Box::new(id),
            ]
        };
        let rows = db
            .query(
                format!("{SELECT} WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3"),
                params(),
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get plan"))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("plan {id} not found in project {project}"))
        })?;
        let mut plan = convert(row)?;
        summaries(
            &db,
            &access.claims.workspace_id,
            project,
            std::iter::once((id, &mut plan)),
        )
        .await?;
        Ok(Response::new(plan))
    }

    pub(crate) async fn list_plans(
        &self,
        ctx: RequestContext,
        req: ListPlansRequest,
    ) -> ServiceResult<ListPlansResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                LIST,
                "bb.plans.list",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let [project] = resource_ids(&req.parent, ["projects"])?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let ws = access.claims.workspace_id;
        let mut args: Parameters = vec![
            Box::new(ws.clone()),
            Box::new(project.to_owned()),
            Box::new(page.limit + 1),
            Box::new(page.offset),
        ];
        let filter = plan_filter::predicate(&req.filter, &mut args)
            .map_err(ConnectError::invalid_argument)?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let query = format!(
            "{SELECT} WHERE p.workspace=$1 AND pl.project=$2
            AND ({VISIBLE}) AND ({filter})
            ORDER BY pl.id DESC,pl.project DESC LIMIT $3::int OFFSET $4::int"
        );
        let rows = db
            .query(query, args)
            .await
            .map_err(|_| ConnectError::internal("failed to list plans"))?;
        let mut result = ListPlansResponse::default();
        if rows.len() > page.limit as usize {
            result.next_page_token = page.next_token()
        }
        for row in rows.iter().take(page.limit as usize) {
            result.plans.push(convert(row)?);
        }
        summaries(
            &db,
            &ws,
            project,
            rows.iter()
                .map(|row| row.get(1))
                .zip(result.plans.iter_mut()),
        )
        .await?;
        Ok(Response::new(result))
    }
}

// Unlinked database specs are visible only for deleted plans or release-based changes.
const VISIBLE:&str="pl.deleted OR i.id IS NOT NULL OR NOT EXISTS (
 SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec
 WHERE spec->'createDatabaseConfig' IS NOT NULL OR spec->'changeDatabaseConfig' IS NOT NULL)
 OR (NOT EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec WHERE spec->'changeDatabaseConfig' IS NULL)
 AND EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec WHERE NULLIF(spec->'changeDatabaseConfig'->>'release','') IS NOT NULL))";

async fn summaries<'a>(
    db: &RequestDb,
    workspace: &str,
    project: &str,
    plans: impl Iterator<Item = (i64, &'a mut Plan)>,
) -> Result<(), ConnectError> {
    let mut by_id: BTreeMap<_, _> = plans.filter(|(_, p)| p.has_rollout).collect();
    if by_id.is_empty() {
        return Ok(());
    }
    let ids: Vec<i64> = by_id.keys().copied().collect();
    let rows = db
        .query(
            TASKS.into(),
            vec![
                Box::new(workspace.to_owned()),
                Box::new(project.to_owned()),
                Box::new(ids),
            ],
        )
        .await
        .map_err(|_| invalid())?;
    for tasks in rows.chunk_by(|a, b| a.get::<_, i64>(4) == b.get::<_, i64>(4)) {
        let plan = by_id
            .get_mut(&tasks[0].get::<_, i64>(4))
            .ok_or_else(invalid)?;
        for group in tasks.chunk_by(|a, b| a.get::<_, &str>(0) == b.get::<_, &str>(0)) {
            let env = group[0].get::<_, &str>(0);
            let stage = if env.is_empty() { "-" } else { env };
            let mut counts = Vec::new();
            for status in [
                "NOT_STARTED",
                "PENDING",
                "RUNNING",
                "DONE",
                "FAILED",
                "CANCELED",
                "SKIPPED",
            ] {
                if let Some(row) = group.iter().find(|r| r.get::<_, &str>(1) == status) {
                    counts.push(json!({"status":status,"count":row.get::<_,i32>(2)}))
                }
            }
            let summary = json!({"stage":format!("{}/rollout/stages/{stage}",plan.name),"taskStatusCounts":counts});
            plan.rollout_stage_summaries
                .push(serde_json::from_value(summary).map_err(|_| invalid())?);
        }
    }
    Ok(())
}

use super::wire::bytebase::v1::{GetPlanCheckRunRequest, PlanCheckRun};
pub(super) const CHECK: &str = "/bytebase.v1.PlanService/GetPlanCheckRun";

impl AuthService {
    pub(crate) async fn get_plan_check_run(
        &self,
        ctx: RequestContext,
        req: GetPlanCheckRunRequest,
    ) -> ServiceResult<PlanCheckRun> {
        let access = self
            .authorize_projects(
                &ctx,
                CHECK,
                "bb.planCheckRuns.get",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let (project, id) = check_name(&req.name)?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let internal = || ConnectError::internal("failed to get plan check run");
        let rows=db.query("SELECT r.status,r.result::text,to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
 FROM plan_check_run r JOIN project p ON p.resource_id=r.project
 WHERE p.workspace=$1 AND r.project=$2 AND r.plan_id=$3".into(),vec![Box::new(access.claims.workspace_id),Box::new(project.to_owned()),Box::new(id)]).await.map_err(|_|internal())?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("plan check run not found for plan {id}"))
        })?;
        let data: Value = serde_json::from_str(row.get(1)).map_err(|_| internal())?;
        let results = data["results"]
            .as_array()
            .into_iter()
            .flatten()
            .map(check_result)
            .collect::<Vec<_>>();
        let mut run = json!({"name":format!("projects/{project}/plans/{id}/planCheckRun"),"results":results,"createTime":row.get::<_,&str>(2),"error":data["error"].as_str().unwrap_or_default()});
        if let status @ ("DONE" | "RUNNING" | "FAILED" | "CANCELED") = row.get::<_, &str>(0) {
            run["status"] = json!(status)
        }
        Ok(Response::new(
            serde_json::from_value(run).map_err(|_| internal())?,
        ))
    }
}

fn check_result(value: &Value) -> Value {
    let mut out = json!({});
    for field in ["title", "content", "target", "code", "sheetSha256"] {
        if let Some(data) = value.get(field) {
            out[field] = data.clone()
        }
    }
    for (key, prefix, variants) in [
        (
            "type",
            "PLAN_CHECK_TYPE_",
            ["STATEMENT_ADVISE", "STATEMENT_SUMMARY_REPORT", "GHOST_SYNC"],
        ),
        ("status", "", ["SUCCESS", "WARNING", "ERROR"]),
    ] {
        let v = &value[key];
        if let Some(name) = v
            .as_str()
            .and_then(|s| s.strip_prefix(prefix))
            .filter(|s| variants.contains(s))
        {
            out[key] = json!(name)
        } else if let Some(n @ 1..=3) = v.as_u64() {
            out[key] = json!(n)
        }
    }
    for (report, fields) in [
        ("sqlSummaryReport", ["affectedRows", "statementTypes"]),
        ("sqlReviewReport", ["startPosition", "endPosition"]),
    ] {
        if let Some(data) = value.get(report) {
            out[report] = json!({});
            for field in fields {
                if let Some(field_value) = data.get(field) {
                    out[report][field] = field_value.clone()
                }
            }
        }
    }
    out
}

fn check_name(resource: &str) -> Result<(&str, i64), ConnectError> {
    let name = resource.strip_suffix("/planCheckRun").ok_or_else(|| {
        ConnectError::invalid_argument(format!(
            "invalid plan check run name {:?}, expected suffix /planCheckRun",
            resource
        ))
    })?;
    let [project, raw] = resource_ids(name, ["projects", "plans"])?;
    let id = raw
        .parse::<i64>()
        .map_err(|_| ConnectError::invalid_argument(format!("invalid plan ID {raw:?}")))?;
    Ok((project, id))
}

use super::{
    project_create::ProjectAudit,
    wire::bytebase::v1::{CancelPlanCheckRunRequest, CancelPlanCheckRunResponse},
};
pub(super) const CANCEL: &str = "/bytebase.v1.PlanService/CancelPlanCheckRun";

impl AuthService {
    pub(crate) async fn cancel_plan_check_run(
        &self,
        ctx: RequestContext,
        req: CancelPlanCheckRunRequest,
    ) -> ServiceResult<CancelPlanCheckRunResponse> {
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                CANCEL,
                "bb.planCheckRuns.run",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let project = req.name.split('/').nth(1).unwrap_or_default();
        let result = async {
            let (project, id) = check_name(&req.name)?;
            if access.rows.is_empty() {
                return Err(ConnectError::not_found(format!(
                    "project {project} not found"
                )));
            }
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            let ws = &access.claims.workspace_id;
            let rows = db
                .query(
                    CHECK_VERSION.into(),
                    vec![
                        Box::new(ws.clone()),
                        Box::new(project.to_owned()),
                        Box::new(id),
                    ],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to get plan check run"))?;
            let row = rows.first().ok_or_else(|| {
                ConnectError::not_found(format!("plan check run not found for plan {id}"))
            })?;
            if !matches!(row.get::<_, &str>(1), "AVAILABLE" | "RUNNING") {
                return Err(ConnectError::invalid_argument(
                    "plan check run is not running or available",
                ));
            }
            let uid: i64 = row.get(0);
            let version: i64 = row.get(2);
            let changed = db
                .query(
                    CANCEL_CURRENT.into(),
                    vec![
                        Box::new(ws.clone()),
                        Box::new(project.to_owned()),
                        Box::new(uid),
                        Box::new(version),
                    ],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to cancel plan check run"))?;
            if changed.is_empty() {
                return Err(ConnectError::failed_precondition(
                    "cannot cancel because plan check run is stale",
                ));
            }
            // A stale request must never interrupt a later input generation.
            self.signals.cancel_check(project, uid, version);
            // Signal other replicas only after committing the conditional update.
            let mut signal =
                json!({"type":"CANCEL_PLAN_CHECK_RUN","project":project,"uid":uid.to_string()});
            if version != 0 {
                signal["approvalInputVersion"] = json!(version.to_string())
            }
            if db
                .query(
                    "SELECT pg_notify('bytebase_signal',$1)".into(),
                    vec![Box::new(signal.to_string())],
                )
                .await
                .is_err()
            {
                eprintln!("failed to broadcast plan check cancellation");
            }
            Ok(CancelPlanCheckRunResponse::default())
        }
        .await;
        ProjectAudit {
            started,
            method: CANCEL,
            parent: format!("projects/{project}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}
const CHECK_VERSION: &str =
    "SELECT r.id,r.status,COALESCE((r.result->>'approvalInputVersion')::bigint,0)
 FROM plan_check_run r JOIN project p ON p.resource_id=r.project
 WHERE p.workspace=$1 AND r.project=$2 AND r.plan_id=$3";
const CANCEL_CURRENT:&str="UPDATE plan_check_run r SET status='CANCELED',updated_at=clock_timestamp()
 FROM project p WHERE p.workspace=$1 AND p.resource_id=r.project AND r.project=$2 AND r.id=$3
 AND r.status IN ('RUNNING','AVAILABLE') AND COALESCE((r.result->>'approvalInputVersion')::bigint,0)=$4
 RETURNING r.id";
