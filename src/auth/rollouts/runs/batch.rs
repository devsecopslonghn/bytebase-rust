use super::super::{
    create::{approved, has_release, version},
    stored,
};
use super::{AuthService, Path, RequestDb, cancel::Stage, skip::parent_id};
use crate::{
    auth::{
        headers,
        project_create::ProjectAudit,
        wire::bytebase::v1::{BatchRunTasksRequest, BatchRunTasksResponse},
    },
    store::projects::ProjectQuery,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::{collections::BTreeSet, time::Instant};

pub(crate) const RUN: &str = "/bytebase.v1.RolloutService/BatchRunTasks";

const APPROVAL: &str =
    "cannot run the tasks because issue approval is required but the issue is not approved";

const PLAN: &str = "SELECT p.config::text,i.payload::text
 FROM plan p
 LEFT JOIN issue i ON i.project=p.project AND i.plan_id=p.id
 WHERE p.project=$1 AND p.id=$2";
const TASKS: &str = "SELECT id,type,payload @> '{\"skipped\":true}'
 FROM task
 WHERE project=$1 AND plan_id=$2 AND COALESCE(environment,'')=$3 ORDER BY id";
const RESET: &str = "DELETE
 FROM plan_webhook_delivery
 WHERE project=$1 AND plan_id=$2 RETURNING plan_id";
const INSTANCES: &str = "SELECT DISTINCT instance
 FROM task
 WHERE project=$1 AND id=ANY($2)";
const LOCK: &str = "SELECT id,instance
 FROM task
 WHERE project=$1 AND id=ANY($2) ORDER BY id FOR UPDATE";
const PROJECT_LOCK: &str = "SELECT resource_id
 FROM project
 WHERE resource_id=$1 AND NOT deleted FOR NO KEY UPDATE";
impl AuthService {
    pub(crate) async fn batch_run_tasks(
        &self,
        ctx: RequestContext,
        req: BatchRunTasksRequest,
    ) -> ServiceResult<BatchRunTasksResponse> {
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
                    PLAN.into(),
                    vec![Box::new(project.to_owned()), Box::new(plan)],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to find plan for rollout"))?;
            let plan_row = plans.first().ok_or_else(|| {
                ConnectError::not_found(format!("rollout (plan) {plan} not found"))
            })?;
            let mut requested = BTreeSet::new();
            let mut environments = BTreeSet::new();
            for name in &req.tasks {
                let path = Path::parse(name, false)?;
                requested.insert(
                    path.task
                        .ok_or_else(|| ConnectError::invalid_argument("invalid task ID \"-\""))?,
                );
                environments.insert(path.environment.unwrap_or_default());
            }
            if environments.len() > 1 {
                return Err(ConnectError::invalid_argument(
                    "tasks should be in the same environment",
                ));
            }
            let env = environments.first().copied().unwrap_or_default();
            let tasks = db
                .query(
                    TASKS.into(),
                    vec![
                        Box::new(project.to_owned()),
                        Box::new(plan),
                        Box::new(env.to_owned()),
                    ],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to list tasks"))?;
            if tasks.is_empty() {
                return Err(ConnectError::invalid_argument(
                    "No tasks to run in the stage",
                ));
            }
            for task in &tasks {
                let kind: &str = task.get(1);
                if !matches!(kind, "DATABASE_CREATE" | "DATABASE_MIGRATE" | "TASK_TYPE_UNSPECIFIED") {
                    return Err(ConnectError::internal(format!(
                        "failed to list tasks: failed to list tasks: invalid task type string: {kind}"
                    )));
                }
            }
            let stage = Stage {
                ws,
                project: row,
                plan,
                env,
                db: &db,
            };
            if !stage
                .permitted(self, &user)
                .await
                .map_err(|_| ConnectError::internal("failed to check if the user can run tasks"))?
            {
                return Err(ConnectError::permission_denied("Not allowed to run tasks"));
            }
            if row
                .settings()
                .map_err(|_| ConnectError::internal("failed to find project"))?["requireIssueApproval"]
                == true
            {
                let config = stored("bytebase.store.PlanConfig", plan_row.get(0))
                    .map_err(|_| ConnectError::internal("failed to find plan for rollout"))?;
                if let Some(raw) = plan_row.get::<_, Option<&str>>(1) {
                    let payload = stored("bytebase.store.Issue", raw)
                        .map_err(|_| ConnectError::internal("failed to find issue"))?;
                    if !approved(&payload["approval"], version(&config))? {
                        return Err(ConnectError::failed_precondition(APPROVAL));
                    }
                } else if !has_release(&config) {
                    return Err(ConnectError::failed_precondition(
                        "cannot run the tasks because the project requires issue approval and the plan has no issue",
                    ));
                }
            }
            let mut ids = Vec::new();
            for task in tasks {
                let id: i64 = task.get(0);
                if requested.contains(&id) {
                    if task.get::<_, bool>(2) {
                        return Err(ConnectError::failed_precondition(format!(
                            "task {id} has been skipped and cannot be run"
                        )));
                    }
                    ids.push(id)
                }
            }
            // The scheduler must see a fresh notification ledger before any retry.
            // Reset is best effort and intentionally commits outside the insert.
            let _ = db
                .query(
                    RESET.into(),
                    vec![Box::new(project.to_owned()), Box::new(plan)],
                )
                .await;
            // pgx truncates fractional microseconds before writing timestamptz.
            let at = req.run_time.as_option().cloned().and_then(|mut t| {
                t.nanos -= t.nanos % 1000;
                json!(t).as_str().map(str::to_owned)
            });
            pending(
                &db,
                project,
                ids,
                Some(user.email.clone()),
                at,
                req.skip_prior_backup,
            )
            .await?;
            Ok(BatchRunTasksResponse::default())
        }
        .await;
        if result.is_ok() {
            self.pending_tasks.notify_one();
        }
        ProjectAudit {
            started,
            method: RUN,
            parent: format!("projects/{project}"),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &result)
        .await;
        result.map(Response::new)
    }
}

const INSERT: &str = r#"INSERT INTO task_run(project,id,task_id,creator,run_at,attempt,status,payload)
SELECT $1,(SELECT greatest(coalesce(max(id),0),100) FROM task_run WHERE project=$1)
 + row_number() OVER (ORDER BY t.id),t.id,$3,$4::text::timestamptz,
 (SELECT coalesce(max(attempt)+1,0) FROM task_run WHERE project=$1 AND task_id=t.id),
 'PENDING',$5::text::jsonb
 FROM task t WHERE t.project=$1 AND t.id=ANY($2)
 AND (t.payload->>'skipped')::boolean IS NOT TRUE
 AND NOT EXISTS(SELECT 1 FROM task_run r WHERE r.project=$1 AND r.task_id=t.id
 AND r.status IN ('PENDING','AVAILABLE','RUNNING','DONE'))
 ON CONFLICT (project,task_id,attempt) DO NOTHING"#;

pub(in crate::auth::rollouts) async fn pending(
    db: &RequestDb,
    project: &str,
    ids: Vec<i64>,
    creator: Option<String>,
    at: Option<String>,
    skip: bool,
) -> Result<(), ConnectError> {
    if ids.is_empty() {
        return Ok(());
    }
    let project = project.to_owned();
    let payload = if skip {
        r#"{"skipPriorBackup":true}"#
    } else {
        "{}"
    };
    db.run(move |client| {
        Box::pin(async move {
            let initial = client.query(INSTANCES, &[&project, &ids]).await?;
            let expected = initial
                .iter()
                .map(|r| r.get::<_, &str>(0))
                .collect::<BTreeSet<_>>();
            let tx = client.transaction().await?;
            let locked = tx.query(LOCK, &[&project, &ids]).await?;
            if locked.is_empty() {
                return Ok(Ok(()));
            }
            let mut instances = BTreeSet::new();
            for row in &locked {
                let instance: &str = row.get(1);
                if !expected.contains(instance) {
                    let id: i64 = row.get(0);
                    return Ok(Err(ConnectError::failed_precondition(format!(
                        "task {project}/{id} changed to instance {instance}; retry"
                    ))));
                }
                instances.insert(instance);
            }
            for instance in instances {
                let row = tx
                    .query_one(
                        "SELECT deleted FROM instance WHERE resource_id=$1",
                        &[&instance],
                    )
                    .await?;
                if row.get::<_, bool>(0) {
                    return Ok(Err(ConnectError::failed_precondition(format!(
                        "instance {instance} is archived"
                    ))));
                }
            }
            // Serialize project ID allocation. Re-read attempts in a fresh snapshot
            // after waiting for competing run, cancel or skip transactions.
            tx.query_one(PROJECT_LOCK, &[&project]).await?;
            tx.execute(INSERT, &[&project, &ids, &creator, &at, &payload])
                .await
                .map_err(|e| {
                    use crate::store::request::Error;
                    Error::Other(format!(
                        "failed to create pending task runs: {}",
                        Error::Database(e)
                    ))
                })?;
            tx.commit().await?;
            Ok(Ok(()))
        })
    })
    .await
    .map_err(|e| ConnectError::internal(format!("failed to create pending task runs, error {e}")))?
}
