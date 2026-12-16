//! Grant approval after creation and creator-only approval retries.
use super::{AuthService, Issue, SELECT, issue, issue_id, resource_ids};
use crate::auth::{
    headers, plans::Completion, project_create::ProjectAudit,
    wire::bytebase::v1::RetryIssueApprovalRequest,
};
use crate::store::request::{Error, RequestDb};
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
            .find_submitted_approval(&db, &claims.workspace_id, &user.email, &req.name, None)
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

    pub(super) async fn find_submitted_approval(
        &self,
        db: &RequestDb,
        workspace: &str,
        email: &str,
        name: &str,
        created_role: Option<&Value>,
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
        if let Some(initial) = created_role
            && (row.get::<_, &str>(4) != "ROLE_GRANT"
                || row.get::<_, &str>(5) != "OPEN"
                || initial != &payload)
        {
            return issue(row);
        }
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
            if done {
                return issue(row);
            }
            if row.get::<_, &str>(4) == "DATABASE_CHANGE" {
                return Err(ConnectError::failed_precondition(format!(
                    "approval finding still failing: failed to find approval template: expected plan UID in issue {id}"
                )));
            }
            let completion =
                super::grants::Completion::new(row.get(4), row.get(5), payload.clone())
                    .ok_or_else(|| ConnectError::unimplemented("unsupported issue type"))?;
            let service = self.clone();
            let ws = workspace.to_owned();
            let owner = email.to_owned();
            let key = project.to_owned();
            // Compare the entire grant request after any row-lock wait. A
            // competing retry that already wrote the finding owns activation.
            let observed: String = row.get(9);
            let original_kind: &str = row.get(4);
            let kind = original_kind.to_owned();
            let status: String = row.get(5);
            let applied=db.run(move |client| Box::pin(async move {
                let tx=client.transaction().await?;
                let mut patch=json!({"approval":{"approvalFindingDone":true},"riskLevel":"LOW"});
                if let Some(workflow)=service.approval_workflow(&tx,&ws).await? {
                    patch["approval"]=grant_approval(&tx,&workflow,&ws,&key,&kind,&observed).await?;
                }
                let skipped=patch["approval"].get("approvalTemplate").is_none();
                let count=tx.execute(
                    "UPDATE issue i SET updated_at=clock_timestamp(),
                     payload=i.payload || $8::text::jsonb
                     FROM project p WHERE p.workspace=$1 AND p.resource_id=i.project AND NOT p.deleted
                     AND i.project=$2 AND i.id=$3 AND i.creator=$4 AND i.type=$5 AND i.status=$6
                     AND i.plan_id IS NULL AND i.payload=$7::text::jsonb",
                    &[&ws,&key,&id,&owner,&kind,&status,&observed,&patch.to_string()]
                ).await?;
                tx.commit().await?;
                Ok(count==1 && skipped)
            })).await;
            // Creation preserves the open issue when template lookup fails.
            // An explicit retry reports the failure to the creator.
            let applied = match applied {
                Ok(value) => value,
                Err(_) if created_role.is_some() => false,
                Err(error) => return Err(finding_error(error)),
            };
            let rows = load()
                .await
                .map_err(|_| ConnectError::internal("failed to refresh issue"))?;
            let row = rows
                .first()
                .ok_or_else(|| ConnectError::not_found("issue not found after retry"))?;
            let refreshed = issue(row)?;
            let current: Value = serde_json::from_str(row.get(9))
                .map_err(|_| ConnectError::internal("failed to refresh issue"))?;
            if applied
                && row.get::<_, &str>(6) == email
                && row.get::<_, &str>(4) == original_kind
                && row.get::<_, &str>(5) == "OPEN"
                && row.get::<_, Option<i64>>(10).is_none()
                && current["accessGrantId"] == payload["accessGrantId"]
                && current["roleGrant"] == payload["roleGrant"]
                && super::approval_status(&current["approval"]) == "SKIPPED"
            {
                if let Some(result) = completion.complete(db, workspace, project, id, email).await {
                    return Ok(result);
                }
                if created_role.is_some() {
                    return Err(ConnectError::internal("failed to complete role grant"));
                }
            }
            return Ok(refreshed);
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
            .map_err(finding_error)?;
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

fn finding_error(err: Error) -> ConnectError {
    match err {
        crate::store::request::Error::Other(reason) => ConnectError::failed_precondition(format!(
            "approval finding still failing: failed to find approval template: {reason}"
        )),
        _ => ConnectError::failed_precondition("approval finding still failing"),
    }
}

// Only evaluate factors supported by the grant creation path. A missing
// target or unsupported rule must leave the previous finding untouched.
async fn grant_approval(
    tx: &tokio_postgres::Transaction<'_>,
    workflow: &Value,
    workspace: &str,
    project: &str,
    kind: &str,
    observed: &str,
) -> Result<Value, Error> {
    let invalid = || Error::Other("unsupported approval inputs for grant".into());
    let payload: Value = serde_json::from_str(observed).map_err(|_| invalid())?;
    use crate::auth::access_grants::GrantFactors;
    let factors = if kind == "ACCESS_GRANT" {
        let id = payload["accessGrantId"].as_str().ok_or_else(invalid)?;
        let row = tx
            .query_opt(
                "SELECT payload::text FROM access_grant WHERE project=$1 AND id=$2 FOR SHARE",
                &[&project, &id],
            )
            .await?
            .ok_or_else(invalid)?;
        let grant =
            crate::store::metadata_json::decode("bytebase.store.AccessGrantPayload", row.get(0))
                .map_err(|_| invalid())?;
        let grant = serde_json::to_value(grant).map_err(|_| invalid())?;
        let mut factors =
            GrantFactors::access(project, grant["unmask"] == true, grant["export"] == true);
        for target in grant["targets"].as_array().into_iter().flatten() {
            let name = target.as_str().ok_or_else(invalid)?;
            let (owner, instance, database) =
                if let Ok([i, d]) = resource_ids(name, ["instances", "databases"]) {
                    (None, i, d)
                } else {
                    let [p, i, d] = resource_ids(name, ["projects", "instances", "databases"])
                        .map_err(|_| invalid())?;
                    if p != project {
                        return Err(invalid());
                    }
                    (Some(p), i, d)
                };
            let target = tx
                .query_opt(
                    "SELECT COALESCE(d.environment,i.environment,''),i.metadata->>'engine'
                 FROM db d JOIN instance i ON i.resource_id=d.instance
                WHERE i.workspace=$1 AND d.project=$2 AND i.resource_id=$3 AND d.name=$4
                AND i.project IS NOT DISTINCT FROM $5 AND NOT i.deleted AND NOT d.deleted",
                    &[&workspace, &project, &instance, &database, &owner],
                )
                .await?
                .ok_or_else(invalid)?;
            let engine = target.get::<_, Option<&str>>(1).ok_or_else(invalid)?;
            factors.target(target.get(0), Some((instance, database, engine)));
        }
        factors
    } else {
        if !payload["roleGrant"].is_object()
            || payload["roleGrant"]["condition"]["expression"]
                .as_str()
                .is_some_and(|expr| {
                    !expr.is_empty() && crate::auth::iam_condition::validate(expr).is_err()
                })
        {
            return Err(invalid());
        }
        let grant = &payload["roleGrant"];
        let role = grant["role"]
            .as_str()
            .filter(|role| !role.is_empty())
            .ok_or_else(invalid)?;
        // The pinned evaluator truncates the requested duration to days.
        // Missing expiration means an indefinite request.
        let days = match grant.get("expiration") {
            None => i64::from(i32::MAX),
            Some(value) => {
                let duration: buffa_types::Duration =
                    serde_json::from_value(value.clone()).map_err(|_| invalid())?;
                let nanos =
                    i128::from(duration.seconds) * 1_000_000_000 + i128::from(duration.nanos);
                let nanos = nanos.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
                nanos / 86_400_000_000_000
            }
        };
        let mut factors = GrantFactors::role(project, role, days);
        for row in tx.query(
            "SELECT env->>'id' FROM setting s, jsonb_array_elements(s.value->'environments') env
             WHERE s.workspace=$1 AND s.name='ENVIRONMENT'", &[&workspace]).await? {
            factors.target(row.get::<_,Option<&str>>(0).ok_or_else(invalid)?,None);
        }
        factors
    };
    factors.finding(workflow).map_err(|_| invalid())
}
