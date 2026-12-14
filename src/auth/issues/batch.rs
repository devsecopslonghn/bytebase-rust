//! Batch lifecycle changes use the named issues for IAM, even for wildcard parents.
use super::{AuthService, BATCH_STATUS, issue_id, resource_ids};
use crate::auth::{
    headers,
    project_create::ProjectAudit,
    wire::bytebase::v1::{BatchUpdateIssuesStatusRequest, BatchUpdateIssuesStatusResponse},
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

impl AuthService {
    pub(crate) async fn batch_issue_status(
        &self,
        ctx: RequestContext,
        req: BatchUpdateIssuesStatusRequest,
    ) -> ServiceResult<BatchUpdateIssuesStatusResponse> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        // The IAM interceptor runs before the empty-list handler.
        if req.issues.is_empty() {
            return Err(ConnectError::internal(format!(
                "failed to check permission for method {BATCH_STATUS:?}, extra [], err: no resource found for IAM auth method"
            )));
        }
        let projects = self
            .authorize_project_principal(
                &ctx,
                BATCH_STATUS,
                "bb.issues.update",
                &req.issues,
                &user,
                &claims,
            )
            .await?;
        let mut parents = projects
            .iter()
            .map(|p| format!("projects/{}", p.id))
            .collect::<Vec<_>>();
        if parents.is_empty() {
            parents.push(format!("workspaces/{}", claims.workspace_id));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let result = update(&db, &user.email, &req)
            .await
            .map(|_| BatchUpdateIssuesStatusResponse::default());
        for parent in parents {
            ProjectAudit {
                started,
                method: BATCH_STATUS,
                parent,
                resource: req.parent.clone(),
                request: json!(req),
            }
            .write(self, &ctx, &user, claims.clone(), &result)
            .await;
        }
        result.map(Response::new)
    }
}

async fn update(
    db: &RequestDb,
    actor: &str,
    req: &BatchUpdateIssuesStatusRequest,
) -> Result<(), ConnectError> {
    let status = match json!(req.status) {
        serde_json::Value::String(s) if matches!(s.as_str(), "OPEN" | "CANCELED" | "DONE") => s,
        v => {
            return Err(ConnectError::invalid_argument(format!(
                "failed to convert to issue status, err: invalid issue status {}",
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string())
            )));
        }
    };
    let mut project = None;
    let mut ids = Vec::new();
    for name in &req.issues {
        let parsed =
            resource_ids(name, ["projects", "issues"]).and_then(|[p, id]| Ok((p, issue_id(id)?)));
        let (p, id) = parsed.map_err(|e| {
            ConnectError::invalid_argument(format!(
                "invalid issue name {name:?}: {}",
                e.message.as_deref().unwrap_or_default()
            ))
        })?;
        if let Some(first) = project
            && first != p
        {
            return Err(ConnectError::invalid_argument(format!(
                "all issues must belong to the same project, found {first:?} and {p:?}"
            )));
        }
        project = Some(p);
        ids.push(id);
    }
    ids.sort_unstable();
    ids.dedup();
    let p = project.unwrap_or_default().to_owned();
    let reason = req.reason.clone();
    let (project, events) = db
        .run(move |client| {
            Box::pin(async move {
                let tx = client.transaction().await?;
                let rows = tx
                    .query(
                        "SELECT id,status,COALESCE((payload->>'draft')::bool,false)
            FROM issue WHERE project=$1 AND id=ANY($2) ORDER BY id FOR UPDATE",
                        &[&p, &ids],
                    )
                    .await?;
                let mut events = Vec::new();
                for row in rows {
                    let id: i64 = row.get(0);
                    let old: &str = row.get(1);
                    if row.get::<_, bool>(2) {
                        return Ok(Err(ConnectError::failed_precondition(format!(
                            "cannot change status for draft issue {id}; submit the issue first"
                        ))));
                    }
                    if old == "DONE" && status != "DONE" {
                        return Ok(Err(ConnectError::failed_precondition(format!(
                            "cannot change status from DONE to {status} for issue {id}"
                        ))));
                    }
                    let mut payload = json!({"issueUpdate":{"fromStatus":old,"toStatus":status}});
                    if !reason.is_empty() {
                        payload["comment"] = json!(reason)
                    }
                    events.push(json!({"id":id,"payload":payload}));
                }
                if events.len() != ids.len() {
                    return Ok(Err(ConnectError::failed_precondition(format!(
                        "expected {} issues in project {p}, found {}",
                        ids.len(),
                        events.len()
                    ))));
                }
                tx.execute(
                    "UPDATE issue SET status=$3 WHERE project=$1 AND id=ANY($2)",
                    &[&p, &ids, &status],
                )
                .await?;
                tx.commit().await?;
                Ok(Ok((p, json!(events).to_string())))
            })
        })
        .await
        .map_err(|e| {
            ConnectError::internal(format!(
                "failed to batch update issues, err: failed to update: {e}"
            ))
        })??;
    if db
        .query_static(
            "INSERT INTO issue_comment(creator,project,issue_id,payload)
        SELECT $1,$2,(e->>'id')::bigint,e->'payload' FROM jsonb_array_elements($3::text::jsonb) e",
            vec![
                Box::new(actor.to_owned()),
                Box::new(project),
                Box::new(events),
            ],
        )
        .await
        .is_err()
    {
        eprintln!("failed to append issue status comments");
    }
    Ok(())
}
