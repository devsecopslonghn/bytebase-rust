use super::{AuthService, Path, RequestDb, cancel::Stage, numeric, resource_ids};
use crate::{
    auth::{
        headers,
        project_create::ProjectAudit,
        validation,
        wire::bytebase::v1::{BatchSkipTasksRequest, BatchSkipTasksResponse},
    },
    store::projects::ProjectQuery,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::{
    collections::{BTreeSet, HashMap},
    time::Instant,
};

pub(crate) const SKIP: &str = "/bytebase.v1.RolloutService/BatchSkipTasks";

const TASKS:&str="SELECT t.id,COALESCE(t.environment,''),COALESCE((t.payload->>'skipped')::boolean,false),
 COALESCE((SELECT status FROM task_run r WHERE r.project=t.project AND r.task_id=t.id ORDER BY id DESC LIMIT 1),'NOT_STARTED')
 FROM task t WHERE t.project=$1 AND t.plan_id=$2";

pub(super) fn parent_id(name: &str) -> Result<i64, ConnectError> {
    let mut parts = name.split("/rollout");
    let prefix = parts.next().unwrap_or_default();
    let suffix = parts
        .next()
        .filter(|_| parts.next().is_none())
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid rollout stage name {name:?}"))
        })?;
    let [_, raw] = resource_ids(prefix, ["projects", "plans"])?;
    let id = numeric(raw, "plan")?;
    let stage = suffix.strip_prefix('/').unwrap_or(suffix);
    if !matches!(stage.split_once('/'),Some(("stages",id)) if !id.contains('/')) {
        return Err(ConnectError::invalid_argument(format!(
            "invalid stage suffix {suffix:?}"
        )));
    }
    Ok(id)
}

const MARK: &str = "UPDATE task SET payload=payload || jsonb_build_object(
 'skipped',true,'skippedReason',$3::text,'skipper',$4::text,
 'skipTime',to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))
 WHERE project=$1 AND id=ANY($2)";
pub(in crate::auth::rollouts) const CLAIM: &str =
    "INSERT INTO plan_webhook_delivery(project,plan_id,event_type)
 SELECT pl.project,pl.id,'PIPELINE_COMPLETED' FROM plan pl
 WHERE pl.project=$1 AND pl.id=$2 AND NOT EXISTS (
   SELECT 1 FROM task t WHERE t.project=pl.project AND t.plan_id=pl.id
   AND COALESCE(t.payload->>'skipped','false')!='true'
   AND (SELECT status FROM task_run r WHERE r.project=t.project AND r.task_id=t.id
        ORDER BY id DESC LIMIT 1) IS DISTINCT FROM 'DONE')
 ON CONFLICT (project,plan_id) DO NOTHING RETURNING plan_id";
pub(in crate::auth::rollouts) const RESOLVE: &str =
    "UPDATE issue i SET status='DONE',updated_at=now()
 FROM plan pl WHERE i.project=$1 AND i.plan_id=$2 AND i.status='OPEN'
 AND pl.project=i.project AND pl.id=i.plan_id
 AND jsonb_array_length(pl.config->'specs')>0
 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec
                 WHERE spec->'createDatabaseConfig' IS NULL)";

async fn record_skip(
    service: &AuthService,
    db: &RequestDb,
    project: &str,
    plan: i64,
    ids: Vec<i64>,
    reason: String,
    actor: String,
) -> Result<(), ConnectError> {
    let key = project.to_owned();
    use crate::store::request::Error;
    let blocking = db
        .run(move |client| {
            Box::pin(async move {
                let failure = |operation: &str, e: tokio_postgres::Error| {
                    Error::Other(format!("failed to {operation}: {}", Error::Database(e)))
                };
                let tx = client
                    .transaction()
                    .await
                    .map_err(|e| failure("begin tx", e))?;
                let lock =
                    "SELECT id FROM task WHERE project=$1 AND id=ANY($2) ORDER BY id FOR UPDATE";
                tx.query(lock, &[&key, &ids])
                    .await
                    .map_err(|e| failure("lock tasks", e))?;
                // A separate statement sees attempts committed during the lock wait.
                let check =
                    "SELECT task_id FROM task_run WHERE project=$1 AND task_id=ANY($2::bigint[])
                AND status IN ('PENDING','AVAILABLE','RUNNING','DONE') ORDER BY task_id LIMIT 1";
                let row = tx
                    .query_opt(check, &[&key, &ids])
                    .await
                    .map_err(|e| failure("check task runs", e))?;
                if let Some(row) = row {
                    return Ok(Some(row.get::<_, i32>(0)));
                }
                tx.execute(MARK, &[&key, &ids, &reason, &actor])
                    .await
                    .map_err(|e| failure("batch skip tasks", e))?;
                tx.commit().await.map_err(|e| failure("commit tx", e))?;
                Ok(None)
            })
        })
        .await
        .map_err(|e| ConnectError::internal(format!("failed to skip tasks: {e}")))?;
    if let Some(id) = blocking {
        return Err(ConnectError::failed_precondition(format!(
            "task {id} cannot be skipped because it has a task run in a blocking status"
        )));
    }
    let params = || -> crate::store::request::Parameters {
        vec![Box::new(project.to_owned()), Box::new(plan)]
    };
    if db
        .query(
            "DELETE FROM plan_webhook_delivery WHERE project=$1 AND plan_id=$2".into(),
            params(),
        )
        .await
        .is_err()
    {
        eprintln!("failed to reset plan webhook delivery")
    }
    // The completion ledger is shared by replicas. Only the claimant
    // notifies subscribers and resolves a deferred create-database issue.
    match db.query(CLAIM.into(), params()).await {
        Ok(rows) if !rows.is_empty() => {
            service.rollout_notification(project, plan, None);
            if db.query(RESOLVE.into(), params()).await.is_err() {
                eprintln!("failed to resolve deferred rollout issue")
            }
        }
        Err(_) => eprintln!("failed to claim rollout completion"),
        _ => {}
    }
    Ok(())
}
impl AuthService {
    pub(crate) async fn batch_skip_tasks(
        &self,
        ctx: RequestContext,
        req: BatchSkipTasksRequest,
    ) -> ServiceResult<BatchSkipTasksResponse> {
        validation::skip_reason(&req.reason)?;
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let project = req
            .parent
            .strip_prefix("projects/")
            .and_then(|s| s.split('/').next())
            .unwrap_or_default();
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let projects = ProjectQuery::by_ids(ws, vec![project.to_owned()])
            .execute(&db)
            .await
            .map_err(|_| ConnectError::internal("failed to find project"))?;
        let row = projects
            .projects
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("project {project:?} not found")))?;
        let result = async {
            if req.tasks.is_empty() {
                return Err(ConnectError::invalid_argument(
                    "The tasks in request cannot be empty",
                ));
            }
            let plan = parent_id(&req.parent)?;
            let plans = db
                .query(
                    "SELECT 1 FROM plan WHERE project=$1 AND id=$2".into(),
                    vec![Box::new(project.to_owned()), Box::new(plan)],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to find plan for rollout"))?;
            if plans.is_empty() {
                return Err(ConnectError::not_found(format!(
                    "rollout (plan) {plan} not found"
                )));
            }
            let tasks = db
                .query(
                    TASKS.into(),
                    vec![Box::new(project.to_owned()), Box::new(plan)],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to list tasks"))?;
            let by_id = tasks
                .iter()
                .map(|t| (t.get::<_, i64>(0), t))
                .collect::<HashMap<_, _>>();
            let mut environments = BTreeSet::new();
            let mut requested = Vec::new();
            for name in &req.tasks {
                let path = Path::parse(name, false)?;
                let id = path
                    .task
                    .ok_or_else(|| ConnectError::invalid_argument("invalid task ID \"-\""))?;
                let task = by_id.get(&id).ok_or_else(|| {
                    ConnectError::not_found(format!("task {id} not found in the rollout"))
                })?;
                environments.insert(task.get::<_, &str>(1));
                requested.push((id, task));
            }
            // Authorize each stored environment even for an already skipped
            // task or a wildcard stage parent.
            for env in environments {
                let stage = Stage {
                    ws,
                    project: row,
                    plan,
                    env,
                    db: &db,
                };
                if !stage.permitted(self, &user).await.map_err(|_| {
                    ConnectError::internal("failed to check if the user can skip tasks")
                })? {
                    return Err(ConnectError::permission_denied(format!(
                        "not allowed to skip tasks in environment {env:?}"
                    )));
                }
            }
            let mut ids = Vec::new();
            for (id, task) in requested {
                if task.get::<_, bool>(2) {
                    continue;
                }
                match task.get::<_, &str>(3) {
                    "NOT_STARTED" | "FAILED" | "CANCELED" => ids.push(id),
                    other => {
                        let status = if other == "AVAILABLE" {
                            "PENDING"
                        } else {
                            other
                        };
                        return Err(ConnectError::failed_precondition(format!(
                            "task {id} cannot be skipped in status {status}"
                        )));
                    }
                }
            }
            if !ids.is_empty() {
                record_skip(
                    self,
                    &db,
                    project,
                    plan,
                    ids,
                    req.reason.clone(),
                    user.email.clone(),
                )
                .await?
            }
            Ok(BatchSkipTasksResponse::default())
        }
        .await;
        ProjectAudit {
            started,
            method: SKIP,
            parent: format!("projects/{project}"),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &result)
        .await;
        result.map(Response::new)
    }
}
