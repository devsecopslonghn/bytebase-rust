//! Creator-only approval retry. A current finding must not wake rollout.
use super::{AuthService, Issue, SELECT, issue, issue_id, resource_ids};
use crate::auth::{
    headers, plans::Completion, project_create::ProjectAudit,
    wire::bytebase::v1::RetryIssueApprovalRequest,
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

impl AuthService {
    pub(in crate::auth) async fn retry_issue_approval(
        &self,
        ctx: RequestContext,
        req: RetryIssueApprovalRequest,
    ) -> ServiceResult<Issue> {
        let started = Instant::now();
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&access).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        // Project resolution precedes CUSTOM authorization and audit.
        if let Some(rest) = req.name.strip_prefix("projects/") {
            let project = rest
                .split('/')
                .next()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    ConnectError::invalid_argument(format!(
                        "invalid projects resource {:?}",
                        req.name
                    ))
                })?;
            if db
                .query_static(
                    "SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2",
                    vec![
                        Box::new(claims.workspace_id.clone()),
                        Box::new(project.to_owned()),
                    ],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to get project"))?
                .is_empty()
            {
                return Err(ConnectError::not_found(format!(
                    "project {project:?} not found"
                )));
            }
        }
        let result = self
            .retry_submitted(&db, &claims.workspace_id, &user.email, &req.name)
            .await;
        let project = req.name.split('/').nth(1).unwrap_or_default();
        ProjectAudit {
            started,
            method: super::RETRY,
            parent: format!("projects/{project}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &result)
        .await;
        result.map(Response::new)
    }

    async fn retry_submitted(
        &self,
        db: &RequestDb,
        workspace: &str,
        email: &str,
        name: &str,
    ) -> Result<Issue, ConnectError> {
        let [project, raw] = resource_ids(name, ["projects", "issues"])?;
        let id = issue_id(raw)?;
        let load = || {
            db.query(
                format!("{SELECT} WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3"),
                vec![
                    Box::new(workspace.to_owned()),
                    Box::new(project.to_owned()),
                    Box::new(id),
                ],
            )
        };
        let rows = load()
            .await
            .map_err(|_| ConnectError::internal("failed to get issue"))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("issue {id} not found in project {project}"))
        })?;
        let payload: Value = serde_json::from_str(row.get(9))
            .map_err(|_| ConnectError::internal("failed to get issue"))?;
        if payload["draft"] == true {
            return Err(ConnectError::failed_precondition(
                "draft issue must be submitted before approval actions are allowed",
            ));
        }
        if row.get::<_, &str>(6) != email {
            return Err(ConnectError::permission_denied(
                "only the issue creator can retry approval finding",
            ));
        }
        let approval = &payload["approval"];
        let done = approval["approvalFindingDone"] == true;
        let plan = row
            .get::<_, Option<i64>>(10)
            .filter(|_| row.get::<_, &str>(4) == "DATABASE_CHANGE");
        let Some(plan) = plan else {
            return if done {
                issue(row)
            } else if row.get::<_, &str>(4) == "DATABASE_CHANGE" {
                Err(ConnectError::failed_precondition(format!(
                    "approval finding still failing: failed to find approval template: expected plan UID in issue {id}"
                )))
            } else {
                Err(ConnectError::unimplemented(
                    "approval retry requires a database change plan",
                ))
            };
        };
        let plans = db.query(
            "SELECT COALESCE((pl.config->>'approvalInputVersion')::bigint,0),c.xmin::text::bigint
            FROM plan pl LEFT JOIN plan_check_run c ON pl.project=c.project AND pl.id=c.plan_id
            WHERE pl.project=$1 AND pl.id=$2 AND NOT pl.deleted".into(),
            vec![Box::new(project.to_owned()),Box::new(plan)],
        ).await
            .map_err(|_|ConnectError::internal("failed to get plan"))?;
        let current = plans
            .first()
            .ok_or_else(|| ConnectError::not_found("plan not found"))?;
        let version: i64 = current.get(0);
        let previous = &approval["approvalInputVersion"];
        let found = previous
            .as_i64()
            .or_else(|| previous.as_str()?.parse().ok())
            .unwrap_or_default();
        if done && found == version {
            return issue(row);
        }
        let event = Completion {
            project: project.into(),
            plan,
            version,
            generation: current.get(1),
        };
        let applied = self
            .retry_finding(db, event, workspace.into(), id, email.into())
            .await
            .map_err(|err| match err {
                crate::store::request::Error::Other(reason) => {
                    ConnectError::failed_precondition(format!(
                        "approval finding still failing: failed to find approval template: {reason}"
                    ))
                }
                _ => ConnectError::failed_precondition("approval finding still failing"),
            })?;
        let rows = load()
            .await
            .map_err(|_| ConnectError::internal("failed to refresh issue"))?;
        let row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found("issue not found after retry"))?;
        let result = issue(row)?;
        let payload: Value = serde_json::from_str(row.get(9))
            .map_err(|_| ConnectError::internal("failed to refresh issue"))?;
        let status = super::approval_status(&payload["approval"]);
        if applied
            && matches!(status, "SKIPPED" | "APPROVED")
            && let Some(sender) = &self.rollout_checks
            && sender.send((project.to_owned(), plan)).await.is_err()
        {
            eprintln!("failed to enqueue rollout after approval retry");
        }
        Ok(result)
    }
}
