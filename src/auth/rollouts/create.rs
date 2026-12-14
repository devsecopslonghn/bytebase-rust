//! Rollout creation. Resolve inputs before taking the plan review lock.
use super::{
    AuthService, CREATE, ConnectError, PLANS, RequestContext, RequestDb, Response, Rollout,
    ServiceResult, Value, json, populate, resource_ids,
};
use crate::auth::{
    headers, project_create::ProjectAudit, wire::bytebase::v1::CreateRolloutRequest,
};
use std::time::Instant;
mod automatic;
mod flags;
pub(super) mod pipeline;
mod write;

const DRAFT: &str = "cannot create rollout for a draft issue; submit it first";
const REQUIRED: &str = "cannot create rollout because the project requires issue approval and the plan has no issue; create an issue for the plan and have it approved";
const STALE: &str = "cannot create rollout because issue approval is stale";
const APPROVAL: &str =
    "cannot create rollout because issue approval is required but the issue is not approved";

pub(super) fn version(value: &Value) -> i64 {
    let v = &value["approvalInputVersion"];
    v.as_i64()
        .or_else(|| v.as_str()?.parse().ok())
        .unwrap_or_default()
}

pub(super) fn approved(approval: &Value, expected: i64) -> Result<bool, ConnectError> {
    if approval["approvalFindingDone"] != true || version(approval) != expected {
        return Ok(false);
    }
    let template = &approval["approvalTemplate"];
    if template.is_null() {
        return Ok(true);
    }
    let invalid = |reason: &str| {
        ConnectError::internal(format!(
            "failed to check if the issue is approved: {reason}"
        ))
    };
    if !template["flow"].is_object() {
        return Err(invalid("approval template flow cannot be nil"));
    }
    let roles = template["flow"]["roles"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if let Some(i) = roles
        .iter()
        .position(|v| v.as_str().unwrap_or_default().trim().is_empty())
    {
        return Err(invalid(&format!(
            "approval template role at position {} cannot be empty",
            i + 1
        )));
    }
    let votes = approval["approvers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    Ok(votes.len() >= roles.len()
        && !votes
            .iter()
            .take(roles.len())
            .any(|v| v["status"] == "REJECTED" || v["status"] == 3))
}

pub(super) fn has_release(config: &Value) -> bool {
    config["specs"].as_array().into_iter().flatten().any(|s| {
        s["changeDatabaseConfig"]["release"]
            .as_str()
            .is_some_and(|r| !r.is_empty())
    })
}

struct Input {
    automatic: Option<automatic::Guard>,
    project: String,
    plan: i64,
    required: bool,
    config: Value,
    issue: Option<i64>,
    approval: Value,
}

impl Input {
    fn validate(&self) -> Result<(), ConnectError> {
        if !self.required {
            return Ok(());
        }
        if self.issue.is_none() {
            let release = has_release(&self.config);
            if !release {
                return Err(ConnectError::failed_precondition(REQUIRED));
            }
        } else if !approved(&self.approval, version(&self.config))? {
            return Err(ConnectError::failed_precondition(APPROVAL));
        }
        Ok(())
    }
}

impl AuthService {
    pub(crate) async fn create_rollout(
        &self,
        ctx: RequestContext,
        req: CreateRolloutRequest,
    ) -> ServiceResult<Rollout> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let [project, raw] = resource_ids(&req.parent, ["projects", "plans"])?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows=db.query("SELECT setting::text FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted".into(),vec![Box::new(ws.clone()),Box::new(project.to_owned())]).await.map_err(|_|ConnectError::internal("failed to get project"))?;
        let project_row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("project {project:?} not found")))?;
        let result = async {
            let plan = raw
                .parse::<i64>()
                .map_err(|_| ConnectError::invalid_argument(format!("invalid plan ID {raw:?}")))?;
            let setting: Value = super::stored("bytebase.store.Project", project_row.get(0))
                .map_err(|_| ConnectError::internal("failed to get project"))?;
            let sql = "SELECT pl.config::text,i.id,i.payload::text FROM plan pl
                LEFT JOIN issue i ON i.project=pl.project AND i.plan_id=pl.id
                WHERE pl.project=$1 AND pl.id=$2 AND NOT pl.deleted";
            let rows = db
                .query(
                    sql.into(),
                    vec![Box::new(project.to_owned()), Box::new(plan)],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to get plan"))?;
            let row = rows.first().ok_or_else(|| {
                ConnectError::not_found(format!("plan {plan} not found in project {project}"))
            })?;
            let payload: Value = super::stored(
                "bytebase.store.Issue",
                row.get::<_, Option<&str>>(2).unwrap_or("{}"),
            )
            .map_err(|_| ConnectError::internal("failed to find issue"))?;
            if payload["draft"] == true {
                return Err(ConnectError::failed_precondition(DRAFT));
            }
            self.authorize_project_principal(
                &ctx,
                CREATE,
                "bb.rollouts.create",
                std::slice::from_ref(&req.parent),
                &user,
                &claims,
            )
            .await
            .map_err(|e| {
                if e.code == connectrpc::ErrorCode::PermissionDenied {
                    ConnectError::permission_denied("permission denied to create rollout")
                } else {
                    e
                }
            })?;
            let input = Input {
                automatic: None,
                project: project.into(),
                plan,
                required: setting["requireIssueApproval"] == true,
                config: super::stored("bytebase.store.PlanConfig", row.get(0))
                    .map_err(|_| ConnectError::internal("failed to get plan"))?,
                issue: row.get(1),
                approval: payload["approval"].clone(),
            };
            input.validate()?;
            let tasks =
                pipeline::build(&db, ws, project, &input.config, req.target.as_deref()).await?;
            write::commit(&db, input, tasks, &user.email).await?;
            let plans = db
                .query(
                    format!("{PLANS} AND pl.id=$3"),
                    vec![
                        Box::new(ws.clone()),
                        Box::new(project.to_owned()),
                        Box::new(plan),
                    ],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to get tasks"))?;
            populate(&db, ws, project, &plans, true)
                .await?
                .pop()
                .ok_or_else(super::conversion_error)
        }
        .await;
        if result.is_ok() {
            self.pending_tasks.notify_one();
        }
        ProjectAudit {
            started,
            method: CREATE,
            parent: format!("projects/{project}"),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &result)
        .await;
        result.map(Response::new)
    }
}
