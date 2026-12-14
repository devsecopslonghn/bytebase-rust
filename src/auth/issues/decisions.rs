//! Decide against the observed approval, then fence the write under issue and plan locks.
use super::{APPROVE, AuthService, Issue, REJECT, REQUEST, SELECT, issue, issue_id, resource_ids};
use crate::auth::{
    headers,
    principal::{Principal, PrincipalKind, PrincipalResolver},
    project_create::{AuditDetail, ProjectAudit},
    wire::bytebase::v1::{ApproveIssueRequest, RejectIssueRequest, RequestIssueRequest},
};
use crate::store::{metadata_json, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Approve,
    Reject,
    Request,
}

impl Action {
    fn verb(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Request => "request issue",
        }
    }
    fn stale(self) -> ConnectError {
        ConnectError::failed_precondition(format!(
            "cannot {} because approval finding is stale",
            self.verb()
        ))
    }
    fn method(self) -> &'static str {
        match self {
            Self::Approve => APPROVE,
            Self::Reject => REJECT,
            Self::Request => REQUEST,
        }
    }
    fn status(self) -> &'static str {
        match self {
            Self::Approve => "APPROVED",
            Self::Reject => "REJECTED",
            Self::Request => "PENDING",
        }
    }
}

struct Decision<'a> {
    action: Action,
    actor: &'a Principal,
    ws: &'a str,
    db: &'a RequestDb,
    name: &'a str,
    comment: &'a str,
    denied: bool,
}

fn version(value: &Value) -> i64 {
    value["approvalInputVersion"]
        .as_i64()
        .or_else(|| value["approvalInputVersion"].as_str()?.parse().ok())
        .unwrap_or_default()
}

fn payload(raw: &str) -> Result<Value, ConnectError> {
    metadata_json::decode("bytebase.store.Issue", raw)
        .and_then(serde_json::to_value)
        .map_err(|_| ConnectError::internal("failed to get issue"))
}

impl AuthService {
    pub(crate) async fn approve_issue(
        &self,
        ctx: RequestContext,
        req: ApproveIssueRequest,
    ) -> ServiceResult<Issue> {
        self.decide(ctx, Action::Approve, &req.name, &req.comment, json!(req))
            .await
    }
    pub(crate) async fn reject_issue(
        &self,
        ctx: RequestContext,
        req: RejectIssueRequest,
    ) -> ServiceResult<Issue> {
        self.decide(ctx, Action::Reject, &req.name, &req.comment, json!(req))
            .await
    }
    pub(crate) async fn request_issue(
        &self,
        ctx: RequestContext,
        req: RequestIssueRequest,
    ) -> ServiceResult<Issue> {
        self.decide(ctx, Action::Request, &req.name, &req.comment, json!(req))
            .await
    }
    async fn decide(
        &self,
        ctx: RequestContext,
        action: Action,
        name: &str,
        comment: &str,
        request: Value,
    ) -> ServiceResult<Issue> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (actor, claims) = self.authenticate_access(&token).await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let project = name.split('/').nth(1).unwrap_or_default();
        let ws = &claims.workspace_id;
        let mut setting = Value::Null;
        if name.starts_with("projects/") {
            if project.is_empty() {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid projects resource {name:?}"
                )));
            }
            let rows = db
                .query_static(
                    "SELECT setting::text FROM project WHERE workspace=$1 AND resource_id=$2",
                    vec![Box::new(ws.clone()), Box::new(project.to_owned())],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to get project"))?;
            let row = rows
                .first()
                .ok_or_else(|| ConnectError::not_found(format!("project {project:?} not found")))?;
            setting = serde_json::from_str(row.get(0))
                .map_err(|_| ConnectError::internal("failed to get project"))?;
        }
        let mut input = Decision {
            action,
            actor: &actor,
            ws,
            db: &db,
            name,
            comment,
            denied: false,
        };
        let result = input.apply(self, &setting).await;
        let data = input.denied.then_some(AuditDetail::HiddenDenial);
        ProjectAudit {
            started,
            method: action.method(),
            parent: format!("projects/{project}"),
            resource: name.to_owned(),
            request,
        }
        .write_with_data(self, &ctx, &actor, claims, &result, data)
        .await;
        result.map(Response::new)
    }
}

impl Decision<'_> {
    async fn can_review(
        &self,
        service: &AuthService,
        project: &str,
        role: &str,
    ) -> Result<bool, ConnectError> {
        let resolver = PrincipalResolver::new(service.pool.clone());
        let prefix = match self.actor.kind {
            PrincipalKind::EndUser => "users",
            PrincipalKind::ServiceAccount => "serviceAccounts",
            PrincipalKind::WorkloadIdentity => "workloadIdentities",
        };
        let member = format!("{prefix}/{}", self.actor.email);
        let failure = || ConnectError::internal("failed to check the approver role");
        let rows=self.db.query_static("SELECT payload::text FROM policy WHERE workspace=$1 AND resource_type='PROJECT' AND resource=$2 AND type='IAM'",
          vec![Box::new(self.ws.to_owned()),Box::new(format!("projects/{project}"))]).await.map_err(|_|failure())?;
        let iam = rows
            .first()
            .map(|row| serde_json::from_str(row.get(0)))
            .transpose()
            .map_err(|_| failure())?
            .unwrap_or(Value::Null);
        let workspace = resolver.iam_policy(self.ws).await.map_err(|_| failure())?;
        Ok(resolver
            .approval_roles(self.ws, &member, &iam)
            .await
            .contains(role)
            || resolver
                .approval_roles(self.ws, &member, &workspace)
                .await
                .contains(role))
    }

    async fn apply(
        &mut self,
        service: &AuthService,
        setting: &Value,
    ) -> Result<Issue, ConnectError> {
        let [project, raw] = resource_ids(self.name, ["projects", "issues"])?;
        let id = issue_id(raw)?;
        let query = format!("{SELECT} WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3");
        let ws = self.ws.to_owned();
        let p = project.to_owned();
        let rows = self
            .db
            .query(
                query.clone(),
                vec![Box::new(ws.clone()), Box::new(p.clone()), Box::new(id)],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get issue"))?;
        let missing = format!("issue {id} not found in project {project}");
        let row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(missing.clone()))?;
        let original = payload(row.get(9))?;
        if original["draft"] == true {
            return Err(ConnectError::failed_precondition(
                "draft issue must be submitted before approval actions are allowed",
            ));
        }
        let current = &original["approval"];
        if current.is_null() {
            return Err(ConnectError::internal("issue payload approval is nil"));
        }
        if current["approvalFindingDone"] != true {
            return Err(ConnectError::failed_precondition(
                "approval template finding is not done",
            ));
        }
        if current["approvalTemplate"].is_null() {
            return Err(ConnectError::internal("approval template is required"));
        }
        let kind: String = row.get(4);
        let plan: Option<i64> = row.get(10);
        let action = self.action;
        let mut editor = None;
        if let Some(plan_id) = plan.filter(|_| kind == "DATABASE_CHANGE") {
            let plans=self.db.query_static("SELECT COALESCE((config->>'approvalInputVersion')::bigint,0), COALESCE(last_plan_editor,creator) FROM plan WHERE project=$1 AND id=$2",vec![Box::new(p.clone()),Box::new(plan_id)]).await.map_err(|_|ConnectError::internal("failed to get plan"))?;
            let pl = plans
                .first()
                .ok_or_else(|| ConnectError::not_found("plan not found"))?;
            if pl.get::<_, i64>(0) != version(current) {
                return Err(action.stale());
            }
            editor = Some(pl.get::<_, String>(1));
        }
        let email = &self.actor.email;
        let creator: &str = row.get(6);
        let roles = current["approvalTemplate"]["flow"]["roles"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let mut votes = current["approvers"].as_array().cloned().unwrap_or_default();
        let rejected = roles.iter().zip(&votes).any(|(role, v)| {
            v["status"] == "REJECTED" && role.as_str().is_some_and(|r| !r.is_empty())
        });
        let verb = action.verb();
        if action == Action::Request {
            if !rejected {
                return Err(ConnectError::invalid_argument(
                    "cannot request issues because the issue is not rejected",
                ));
            }
            if creator != email {
                return Err(ConnectError::permission_denied(
                    "cannot request issues because you are not the issue creator",
                ));
            }
            votes.retain(|vote| vote["status"] != "REJECTED");
        } else {
            if rejected {
                return Err(ConnectError::invalid_argument(format!(
                    "cannot {verb} because the issue has been rejected"
                )));
            }
            let role = roles
                .get(votes.len())
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ConnectError::invalid_argument("the issue has been approved"))?;
            if !self.can_review(service, project, role).await? {
                self.denied = true;
                return Err(ConnectError::permission_denied(format!(
                    "cannot {verb} because the user does not have the required permission"
                )));
            }
            if creator == email
                && setting["allowSelfApproval"] != true
                && setting["allow_self_approval"] != true
            {
                return Err(ConnectError::permission_denied(format!(
                    "cannot {verb} because self-approval is not allowed for this project"
                )));
            }
            if action == Action::Approve
                && editor.as_ref() == Some(email)
                && setting["allowLastPlanEditorApproval"] != true
                && setting["allow_last_plan_editor_approval"] != true
            {
                return Err(ConnectError::failed_precondition(
                    "cannot approve because the user is the last Plan editor",
                ));
            }
            votes.push(json!({"status":action.status(),"principal":format!("users/{email}")}));
        }
        let approved = action == Action::Approve && votes.len() == roles.len();

        let mut next = current.clone();
        if votes.is_empty() {
            next.as_object_mut().unwrap().remove("approvers");
        } else {
            next["approvers"] = json!(votes);
        }
        const PLAN_VERSION: &str = "SELECT COALESCE((config->>'approvalInputVersion')::bigint,0)
            FROM plan WHERE project=$1 AND id=$2 FOR UPDATE";
        const WRITE: &str = "UPDATE issue SET updated_at=clock_timestamp(),
            payload=payload||jsonb_build_object('approval',$3::text::jsonb)
            WHERE project=$1 AND id=$2";
        let (result, grant) = self
            .db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    let Some(locked) = tx
                        .query_opt(&format!("{query} FOR UPDATE OF i"), &[&ws, &p, &id])
                        .await?
                    else {
                        return Ok(Err(ConnectError::not_found(missing)));
                    };
                    let latest = match payload(locked.get(9)) {
                        Ok(v) => v,
                        Err(e) => return Ok(Err(e)),
                    };
                    if locked.get::<_, &str>(4) != kind
                        || locked.get::<_, Option<i64>>(10) != plan
                        || latest["draft"] == true
                        || latest["roleGrant"] != original["roleGrant"]
                        || latest["accessGrantId"] != original["accessGrantId"]
                        || latest["approval"] != original["approval"]
                    {
                        return Ok(Err(action.stale()));
                    }
                    if let Some(plan_id) = plan.filter(|_| kind == "DATABASE_CHANGE") {
                        let observed = tx.query_opt(PLAN_VERSION, &[&p, &plan_id]).await?;
                        if observed.is_none_or(|r| r.get::<_, i64>(0) != version(&next)) {
                            return Ok(Err(action.stale()));
                        }
                    }
                    tx.execute(WRITE, &[&p, &id, &next.to_string()]).await?;
                    let output = issue(&tx.query_one(&query, &[&ws, &p, &id]).await?);
                    if output.is_ok() {
                        tx.commit().await?
                    }
                    let grant = if approved {
                        super::grants::Completion::new(&kind, locked.get(5), latest)
                    } else {
                        None
                    };
                    Ok(output.map(|issue| (issue, grant)))
                })
            })
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to update issue approval: {e}"))
            })??;
        let mut event = json!({"approval":{"status":action.status()}});
        if !self.comment.is_empty() {
            event["comment"] = json!(self.comment)
        }
        const EVENT: &str = "INSERT INTO issue_comment(creator,project,issue_id,payload)
            VALUES ($1,$2,$3::bigint,$4::text::jsonb)";
        if self
            .db
            .query_static(
                EVENT,
                vec![
                    Box::new(email.clone()),
                    Box::new(project.to_owned()),
                    Box::new(id),
                    Box::new(event.to_string()),
                ],
            )
            .await
            .is_err()
        {
            eprintln!("failed to append issue decision")
        }
        if let Some(grant) = grant {
            return Ok(grant
                .complete(self.db, self.ws, project, id, email)
                .await
                .unwrap_or_else(|| {
                    eprintln!("failed to complete approved grant issue");
                    result
                }));
        }
        if approved
            && let (Some(queue), Some(id)) = (&service.rollout_checks, plan)
            && queue.send((project.to_owned(), id)).await.is_err()
        {
            eprintln!("failed to enqueue approved plan");
        }
        Ok(result)
    }
}
