use super::{AuthService, Path, RequestDb};
use crate::{
    auth::{
        headers,
        principal::{Principal, PrincipalKind, PrincipalResolver},
        project_create::ProjectAudit,
        wire::bytebase::v1::{BatchCancelTaskRunsRequest, BatchCancelTaskRunsResponse},
    },
    store::projects::{Project, ProjectQuery},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Instant};

pub(crate) const CANCEL: &str = "/bytebase.v1.RolloutService/BatchCancelTaskRuns";
const SCOPED: &str = "SELECT r.id,r.status FROM task_run r
 JOIN task t ON t.project=r.project AND t.id=r.task_id
 JOIN project p ON p.resource_id=r.project
 WHERE p.workspace=$1 AND r.project=$2 AND t.plan_id=$3 AND t.environment=$4
 AND r.id=ANY($5) ORDER BY r.id";
const PATCH: &str = "UPDATE task_run r SET status='CANCELED',updated_at=now()
 FROM task t JOIN project p ON p.resource_id=t.project
 WHERE p.workspace=$1 AND r.project=$2 AND t.plan_id=$3 AND t.environment=$4
 AND r.id=ANY($5) AND r.project=t.project AND r.task_id=t.id
 AND r.status IN ('PENDING','AVAILABLE')";
const POLICIES: &str = "SELECT type,payload::text FROM policy WHERE workspace=$1 AND
 ((type='IAM' AND resource_type='PROJECT' AND resource=$2) OR
 (type='ROLLOUT' AND resource_type='ENVIRONMENT' AND resource=$3))";

pub(super) struct Stage<'a> {
    pub(super) ws: &'a str,
    pub(super) project: &'a Project,
    pub(super) plan: i64,
    pub(super) env: &'a str,
    pub(super) db: &'a RequestDb,
}

fn policy_error() -> ConnectError {
    ConnectError::internal("failed to check if the user can run tasks")
}

impl Stage<'_> {
    pub(super) async fn permitted(
        &self,
        service: &AuthService,
        user: &Principal,
    ) -> Result<bool, ConnectError> {
        let resolver = PrincipalResolver::new(service.pool.clone());
        let perm = "bb.taskRuns.create";
        if resolver
            .check_workspace_permission(self.ws, user, service.saas, perm)
            .await
            .map_err(|_| policy_error())?
            || resolver
                .project_grants(self.ws, user, perm, std::slice::from_ref(self.project))
                .await
                .map_err(|_| policy_error())?
                .contains(&self.project.id)
        {
            return Ok(true);
        }
        let rows = self
            .db
            .query(
                POLICIES.into(),
                vec![
                    Box::new(self.ws.to_owned()),
                    Box::new(format!("projects/{}", self.project.id)),
                    Box::new(format!("environments/{}", self.env)),
                ],
            )
            .await
            .map_err(|_| policy_error())?;
        let mut iam = Value::Null;
        let mut rollout = Value::Null;
        for row in rows {
            let policy = serde_json::from_str(row.get(1)).map_err(|_| policy_error())?;
            if row.get::<_, &str>(0) == "IAM" {
                iam = policy
            } else {
                rollout = policy
            }
        }
        let Some(roles) = rollout["roles"].as_array() else {
            return Ok(false);
        };
        let prefix = match user.kind {
            PrincipalKind::EndUser => "users",
            PrincipalKind::ServiceAccount => "serviceAccounts",
            PrincipalKind::WorkloadIdentity => "workloadIdentities",
        };
        let member = format!("{prefix}/{}", user.email);
        let workspace = resolver
            .iam_policy(self.ws)
            .await
            .map_err(|_| policy_error())?;
        let mut assigned = resolver.approval_roles(self.ws, &member, &iam).await;
        assigned.extend(resolver.approval_roles(self.ws, &member, &workspace).await);
        Ok(roles
            .iter()
            .filter_map(Value::as_str)
            .any(|role| assigned.contains(role)))
    }

    async fn cancel(
        &self,
        ids: Vec<i64>,
        stage: &str,
    ) -> Result<BatchCancelTaskRunsResponse, ConnectError> {
        let args = || -> crate::store::request::Parameters {
            vec![
                Box::new(self.ws.to_owned()),
                Box::new(self.project.id.clone()),
                Box::new(self.plan),
                Box::new(self.env.to_owned()),
                Box::new(ids.clone()),
            ]
        };
        let rows = self
            .db
            .query(SCOPED.into(), args())
            .await
            .map_err(|_| ConnectError::internal("failed to list task runs"))?;
        let runs = rows
            .iter()
            .map(|row| (row.get::<_, i64>(0), row.get::<_, &str>(1)))
            .collect::<BTreeMap<_, _>>();
        // Validate the whole batch before sending any signals. The stage in
        // the supplied name alone cannot determine the scope of a run.
        for id in &ids {
            if !runs.contains_key(id) {
                return Err(ConnectError::not_found(format!(
                    "task run {id} not found in stage {stage}"
                )));
            }
        }
        for (id, status) in &runs {
            if !matches!(*status, "PENDING" | "AVAILABLE" | "RUNNING") {
                return Err(ConnectError::invalid_argument(format!(
                    "taskRun {id} is not pending, available or running"
                )));
            }
        }
        for (id, status) in runs {
            if status == "RUNNING" {
                let signal = json!({"type":"CANCEL_TASK_RUN","project":self.project.id,"uid":id.to_string()});
                if self
                    .db
                    .query(
                        "SELECT pg_notify('bytebase_signal',$1)".into(),
                        vec![Box::new(signal.to_string())],
                    )
                    .await
                    .is_err()
                {
                    eprintln!("failed to broadcast task run cancellation")
                }
            }
        }
        self.db.query(PATCH.into(), args()).await.map_err(|_| {
            ConnectError::internal("failed to batch patch task run status to canceled")
        })?;
        Ok(BatchCancelTaskRunsResponse::default())
    }
}

impl AuthService {
    pub(crate) async fn batch_cancel_task_runs(
        &self,
        ctx: RequestContext,
        req: BatchCancelTaskRunsRequest,
    ) -> ServiceResult<BatchCancelTaskRunsResponse> {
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
            if req.task_runs.is_empty() {
                return Err(ConnectError::invalid_argument("task runs cannot be empty"));
            }
            let parent = Path::parse(&req.parent, false)?;
            let plan = parent.plan;
            let stage = parent.environment.unwrap_or("-");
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
            let mut ids = Vec::new();
            for name in &req.task_runs {
                let run = Path::parse(name, true)?;
                if run.environment != Some(stage) {
                    return Err(ConnectError::invalid_argument(format!(
                        "task run {name} is not in the specified stage {stage}"
                    )));
                }
                ids.push(run.run.unwrap_or_default());
            }
            let scope = Stage {
                ws,
                project: row,
                plan,
                env: parent.environment.unwrap_or_default(),
                db: &db,
            };
            if !scope.permitted(self, &user).await? {
                return Err(ConnectError::permission_denied(
                    "Not allowed to cancel tasks",
                ));
            }
            scope.cancel(ids, stage).await
        }
        .await;
        ProjectAudit {
            started,
            method: CANCEL,
            parent: format!("projects/{project}"),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &result)
        .await;
        result.map(Response::new)
    }
}
