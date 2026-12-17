use super::{AuthService, Scope, UPDATE, issue_id, resource_ids};
use crate::auth::{
    principal::PrincipalResolver,
    project_create::ProjectAudit,
    wire::bytebase::v1::{IssueComment, UpdateIssueCommentRequest},
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

impl AuthService {
    pub(crate) async fn update_issue_comment(
        &self,
        ctx: RequestContext,
        req: UpdateIssueCommentRequest,
    ) -> ServiceResult<IssueComment> {
        crate::auth::validation::issue_comment(
            "bytebase.v1.UpdateIssueCommentRequest",
            req.issue_comment.as_option(),
        )?;
        let started = Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                UPDATE,
                "bb.issueComments.update",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let request = json!(req);
        let result = async {
            let paths = req
                .update_mask
                .as_option()
                .map(|m| m.paths.as_slice())
                .unwrap_or_default();
            if paths.is_empty() {
                return Err(ConnectError::invalid_argument("update_mask is required"));
            }
            let c = req
                .issue_comment
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("issue_comment is required"))?;
            let invalid_parent = |e: ConnectError| {
                ConnectError::invalid_argument(format!(
                    "invalid parent {:?}: {}",
                    req.parent,
                    e.message.unwrap_or_default()
                ))
            };
            let [project, id] =
                resource_ids(&req.parent, ["projects", "issues"]).map_err(invalid_parent)?;
            let issue = issue_id(id).map_err(invalid_parent)?;
            let bad_name = |e: ConnectError| {
                ConnectError::invalid_argument(format!(
                    "invalid comment name {:?}: {}",
                    c.name,
                    e.message.unwrap_or_default()
                ))
            };
            let [p, i, comment] =
                resource_ids(&c.name, ["projects", "issues", "issueComments"]).map_err(bad_name)?;
            if issue_id(i).map_err(bad_name)? != issue || p != project {
                return Err(ConnectError::invalid_argument(format!(
                    "issue comment {:?} does not belong to parent {:?}",
                    c.name, req.parent
                )));
            }
            let scope = Scope {
                db: RequestDb::new(self.pool.clone(), ctx.deadline()),
                workspace: access.claims.workspace_id.clone(),
                project: project.into(),
                issue,
                parent: req.parent.clone(),
            };
            let rows = scope.read(Some(comment.to_owned()), None, 1, 0).await?;
            let Some(row) = rows.first() else {
                if !req.allow_missing {
                    return Err(ConnectError::not_found("issue comment not found"));
                }
                let allowed = PrincipalResolver::new(self.pool.clone())
                    .check_workspace_permission(
                        &scope.workspace,
                        &access.user,
                        self.saas,
                        "bb.issueComments.create",
                    )
                    .await
                    .map_err(|_| ConnectError::internal("failed to check permission"))?;
                if !allowed {
                    return Err(ConnectError::permission_denied(
                        "user does not have permission \"bb.issueComments.create\"",
                    ));
                }
                return self
                    .insert_issue_comment(&ctx, &access, &req.parent, &request)
                    .await;
            };
            let mut state = None;
            let mut text = None;
            for path in paths {
                match path.as_str() {
                    "comment" => {
                        if c.comment.is_empty() {
                            return Err(ConnectError::invalid_argument("issue comment is empty"));
                        }
                        text = Some(c.comment.clone());
                    }
                    "thread_state" => {
                        if row.get::<_, Option<&str>>(3).is_none() {
                            return Err(ConnectError::invalid_argument(
                                "only thread roots can be resolved or reopened",
                            ));
                        }
                        let value = request["issueComment"]["threadState"]
                            .as_str()
                            .unwrap_or_default();
                        if !matches!(value, "OPEN" | "RESOLVED") {
                            return Err(ConnectError::invalid_argument(
                                "thread_state must be OPEN or RESOLVED",
                            ));
                        }
                        state = Some(value.to_owned());
                    }
                    _ => {
                        return Err(ConnectError::invalid_argument(format!(
                            "unsupport update_mask: \"{path}\""
                        )));
                    }
                }
            }
            let payload: Value = serde_json::from_str(row.get(4))
                .map_err(|_| ConnectError::internal("invalid issue comment"))?;
            scope
                .patch(
                    self,
                    comment,
                    text,
                    state,
                    payload.get("reviewMetadata").is_some(),
                )
                .await
        }
        .await;
        let project = req.parent.split('/').nth(1).unwrap_or_default();
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("projects/{project}"),
            resource: req.parent,
            request,
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}

impl Scope {
    async fn patch(
        &self,
        service: &AuthService,
        id: &str,
        text: Option<String>,
        state: Option<String>,
        review: bool,
    ) -> Result<IssueComment, ConnectError> {
        // A state-only edit leaves the content edit timestamp intact.
        let rows=self.db.query(
 "UPDATE issue_comment c SET
 updated_at=CASE WHEN $5::text IS NULL THEN c.updated_at ELSE now() END,
 payload=CASE WHEN $5::text IS NULL THEN c.payload ELSE c.payload || jsonb_build_object('comment',$5) END,
 thread_state=COALESCE($6::text,c.thread_state)
 FROM issue i JOIN project p ON p.resource_id=i.project
 WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3
 AND (c.project,c.issue_id)=(i.project,i.id) AND c.resource_id=$4
 AND ($6::text IS NULL OR c.thread_state IS NOT NULL)
 AND ($5::text IS NULL OR ((c.payload ? 'comment' OR c.payload='{}' OR c.thread_state IS NOT NULL OR c.parent_id IS NOT NULL)
 AND NOT c.payload ? 'reviewMetadata'))
 RETURNING c.resource_id,c.creator,c.parent_id,c.thread_state,c.payload::text,
 to_char(c.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
 to_char(c.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),i.plan_id".into(),
 vec![Box::new(self.workspace.clone()),Box::new(self.project.clone()),Box::new(self.issue),Box::new(id.to_owned()),Box::new(text),Box::new(state.clone())]).await.map_err(|_|ConnectError::internal("failed to update issue comment"))?;
        if let Some(row) = rows.first() {
            if state.as_deref() == Some("RESOLVED")
                && let Some(plan) = row.get::<_, Option<i64>>(7)
                && let Some(queue) = &service.rollout_checks
                && queue.send((self.project.clone(), plan)).await.is_err()
            {
                eprintln!("rollout check queue closed");
            }
            return self.convert(row);
        }
        let prefix = format!("comment {id} in project {}", self.project);
        if state.is_some() {
            return Err(ConnectError::not_found(format!(
                "{prefix} is missing or not a thread root; nothing was updated"
            )));
        }
        if review {
            return Err(ConnectError::invalid_argument(format!(
                "{prefix} is a review result; its text belongs to the reviewer and only its thread state can change"
            )));
        }
        Err(ConnectError::not_found(format!(
            "{prefix} is missing or a pure event; nothing was updated"
        )))
    }
}
