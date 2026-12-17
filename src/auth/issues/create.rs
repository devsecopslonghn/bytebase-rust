use super::{AuthService, CREATE, Issue, SELECT, issue, resource_ids, update::labels};
use crate::auth::{
    project_create::ProjectAudit, projects::ResolvedProjects,
    wire::bytebase::v1::CreateIssueRequest,
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

pub(super) fn classify(plan: &Value) -> Result<(), ConnectError> {
    let invalid = || ConnectError::invalid_argument("draft issues require a database Plan");
    let specs = plan["specs"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)?;
    let mut previous = None;
    for spec in specs {
        let create = if spec["createDatabaseConfig"].is_object() {
            true
        } else if spec["changeDatabaseConfig"].is_object() {
            if spec["changeDatabaseConfig"]["release"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            {
                return Err(ConnectError::invalid_argument(
                    "draft issues are not supported for GitOps Plans",
                ));
            }
            false
        } else {
            return Err(invalid());
        };
        if previous
            .replace(create)
            .is_some_and(|value| value != create)
        {
            return Err(ConnectError::invalid_argument(
                "draft issues are not supported for mixed Plans",
            ));
        }
    }
    Ok(())
}

const LOCK_PLAN:&str="SELECT pl.name,pl.description,pl.deleted,pl.config::text FROM plan pl
 JOIN project p ON p.resource_id=pl.project WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3 FOR UPDATE OF pl";
const INSERT:&str="INSERT INTO issue(id,creator,project,plan_id,name,status,type,description,payload,ts_vector)
 VALUES($1,$2,$3,$4,$5,'OPEN','DATABASE_CHANGE',$6,$7::text::jsonb,to_tsvector('simple',$5||' '||$6))";
impl AuthService {
    pub(crate) async fn create_issue(
        &self,
        ctx: RequestContext,
        req: CreateIssueRequest,
    ) -> ServiceResult<Issue> {
        crate::auth::validation::issue_write(
            "bytebase.v1.CreateIssueRequest",
            req.issue.as_option(),
        )?;
        let started = Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                CREATE,
                "bb.issues.create",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let input = req
            .issue
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("issue is required"))?;
        let result = self
            .create_plan_issue(&ctx, &access, &req.parent, input)
            .await;
        ProjectAudit {
            started,
            method: CREATE,
            parent: req.parent.clone(),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }

    async fn create_role_issue(
        &self,
        ctx: &RequestContext,
        access: &ResolvedProjects,
        project: &str,
        input: &Issue,
        tags: Vec<String>,
    ) -> Result<Issue, ConnectError> {
        use crate::auth::{
            iam_condition,
            principal::PrincipalResolver,
            projects::iam::validate_expiration,
            session_policy::{SessionPolicy, duration, now_seconds},
        };
        let title = input.title.trim().to_owned();
        if title.is_empty() {
            return Err(ConnectError::invalid_argument("issue title is required"));
        }
        let workspace = &access.claims.workspace_id;
        let policy = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline());
        if !policy
            .effective(workspace, now_seconds())
            .await
            .feature_enabled("FEATURE_REQUEST_ROLE_WORKFLOW")
        {
            return Err(ConnectError::permission_denied(
                "role request requires approval workflow feature (available in Enterprise plan)",
            ));
        }
        let grant = input
            .role_grant
            .as_option()
            .filter(|g| !g.role.is_empty())
            .ok_or_else(|| ConnectError::invalid_argument("expect role grant role"))?;
        if grant.user.is_empty() {
            return Err(ConnectError::invalid_argument("expect role grant user"));
        }
        let expr = grant
            .condition
            .as_option()
            .map_or("", |c| c.expression.as_str());
        if !expr.is_empty() {
            iam_condition::validate(expr).map_err(|e| {
                ConnectError::invalid_argument(format!(
                    "found issues in role grant condition expression, issues: {e}"
                ))
            })?;
        }
        if grant.role != "roles/projectOwner" {
            let error = || ConnectError::internal("failed to get workspace profile setting");
            let profile = policy
                .optional_setting(
                    workspace,
                    "WORKSPACE_PROFILE",
                    "bytebase.store.WorkspaceProfileSetting",
                )
                .await
                .map_err(|_| error())?
                .ok_or_else(error)?;
            if profile.has_field_by_name("maximum_role_expiration") {
                validate_expiration(expr, duration(&profile, "maximum_role_expiration").1)
                    .map_err(|e| {
                        ConnectError::invalid_argument(format!(
                            "failed to validate role expiration: {e}"
                        ))
                    })?;
            }
        }
        let [email] = resource_ids(&grant.user, ["users"]).map_err(|e| {
            ConnectError::internal(format!(
                "failed to get user email from {:?}: {}",
                grant.user,
                e.message.unwrap_or_default()
            ))
        })?;
        let user = PrincipalResolver::new(self.pool.clone())
            .user_for_refresh(email, ctx.deadline())
            .await
            .map_err(|_| ConnectError::internal(format!("failed to get user by email {email:?}")))?
            .ok_or_else(|| ConnectError::not_found(format!("user {:?} not found", grant.user)))?;
        let mut data = json!({"roleGrant":grant,"approval":{}});
        data["roleGrant"]["user"] = json!(format!("users/{}", user.email));
        if !tags.is_empty() {
            data["labels"] = json!(tags);
        }

        // The store commits allocation before notification and approval finding.
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = workspace.clone();
        let key = project.to_owned();
        let creator = access.user.email.clone();
        let description = input.description.clone();
        let payload = data.to_string();
        let row = db.run(move |client| Box::pin(async move {
            let tx = client.transaction().await?;
            tx.query_one(LOCK_PROJECT,&[&ws,&key]).await?;
            let id:i64 = tx.query_one(NEXT_ID,&[&key]).await?.get(0);
            tx.execute("INSERT INTO issue(id,creator,project,name,status,type,description,payload,ts_vector)
                 VALUES($1,$2,$3,$4,'OPEN','ROLE_GRANT',$5,$6::text::jsonb,
                     to_tsvector('simple',regexp_replace($4||' '||$5,'[^[:alnum:]]+',' ','g')))",
                 &[&id,&creator,&key,&title,&description,&payload]).await?;
            let row = tx.query_one(&format!("{SELECT} WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3"),&[&ws,&key,&id]).await?;
            tx.commit().await?;
            Ok(row)
        })).await.map_err(|err|ConnectError::internal(format!("failed to create issue: {err}")))?;
        let created = issue(&row)?;
        self.notify_issue_created(&db, access, project, &created)
            .await;
        self.find_submitted_approval(
            &db,
            workspace,
            &access.user.email,
            &created.name,
            Some(&data),
        )
        .await
    }

    pub(super) async fn create_plan_issue(
        &self,
        ctx: &RequestContext,
        access: &ResolvedProjects,
        parent: &str,
        input: &Issue,
    ) -> Result<Issue, ConnectError> {
        let [project] = resource_ids(parent, ["projects"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let ws = access.claims.workspace_id.clone();
        let p = project.to_owned();
        let draft = input.draft;
        let tags = labels(&input.labels);
        if !draft {
            let rows = db
                .query_static(
                    "SELECT COALESCE((setting->>'forceIssueLabels')::boolean,false)
                 FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted",
                    vec![Box::new(ws.clone()), Box::new(p.clone())],
                )
                .await
                .map_err(|_| ConnectError::internal("failed to get project"))?;
            let row = rows
                .first()
                .ok_or_else(|| ConnectError::not_found(format!("project not found for id: {p}")))?;
            if row.get::<_, bool>(0) && tags.is_empty() {
                return Err(ConnectError::invalid_argument("require issue labels"));
            }
        }
        let value = json!(input);
        match value["type"].as_str().unwrap_or("TYPE_UNSPECIFIED") {
            "DATABASE_CHANGE" => {}
            _ if draft => {
                return Err(ConnectError::invalid_argument(
                    "draft issues must be database change issues",
                ));
            }
            "ROLE_GRANT" => {
                return self
                    .create_role_issue(ctx, access, project, input, tags)
                    .await;
            }
            kind => {
                return Err(ConnectError::invalid_argument(format!(
                    "unknown issue type {kind:?}"
                )));
            }
        }
        if input.plan.is_empty() {
            return Err(ConnectError::invalid_argument("plan is required"));
        }
        let [_, raw] = resource_ids(&input.plan, ["projects", "plans"])?;
        let plan = raw
            .parse::<i64>()
            .map_err(|_| ConnectError::invalid_argument(format!("invalid plan ID {raw:?}")))?;
        let creator = access.user.email.clone();
        let mut payload = json!({"approval":{}});
        if draft {
            payload["draft"] = json!(true);
        } else if self.approvals.is_none() {
            return Err(ConnectError::unavailable("approval worker is unavailable"));
        }
        if !tags.is_empty() {
            payload["labels"] = json!(tags)
        }
        let internal = |err: crate::store::request::Error| {
            if draft {
                ConnectError::internal("failed to create draft issue")
            } else {
                ConnectError::internal(format!("failed to create issue: {err}"))
            }
        };
        let rows = db
            .query_static(
                FIND_PLAN,
                vec![Box::new(ws.clone()), Box::new(p.clone()), Box::new(plan)],
            )
            .await
            .map_err(internal)?;
        let Some(source) = rows.first() else {
            return Err(ConnectError::not_found(format!(
                "plan {plan} not found in project {p}"
            )));
        };
        // Direct submissions snapshot defaults before the allocation lock.
        // Drafts synchronize title and description from the locked plan.
        let title = input.title.trim();
        let title = if title.is_empty() {
            source.get::<_, &str>(0)
        } else {
            title
        }
        .to_owned();
        let description = if input.description.is_empty() {
            source.get::<_, String>(1)
        } else {
            input.description.clone()
        };
        let (result, created_id) = db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    // Match Go's advisory namespace and lock order, including across mixed deployments.
                    tx.query_one(PLAN_KEY, &[&format!("{p}/{plan}")]).await?;
                    let query = format!("{SELECT} {BY_PLAN}");
                    if let Some(row) = tx.query_opt(&query, &[&ws, &p, &plan]).await? {
                        let old = match issue(&row) {
                            Ok(v) => v,
                            Err(e) => return Ok(Err(e)),
                        };
                        if !draft {
                            return Ok(Err(if old.draft {
                                ConnectError::failed_precondition(format!("plan {plan} already has a draft issue; update or submit the existing draft instead of creating another issue"))
                            } else {
                                ConnectError::already_exists(format!("plan {plan} already has a non-draft issue"))
                            }));
                        }
                        if old.draft && row.get::<_, &str>(6) == creator {
                            return Ok(Ok((old, None)));
                        }
                        return Ok(Err(ConnectError::already_exists(
                            "Plan already has a review issue",
                        )));
                    }
                    let Some(row) = tx.query_opt(LOCK_PLAN, &[&ws, &p, &plan]).await? else {
                        return Ok(Err(ConnectError::not_found("Plan not found")));
                    };
                    if draft {
                        if row.get::<_, bool>(2) {
                            return Ok(Err(ConnectError::failed_precondition(
                                "cannot create a draft issue for a closed Plan",
                            )));
                        }
                        let Ok(config) = serde_json::from_str::<Value>(row.get(3)) else {
                            return Ok(Err(ConnectError::internal("invalid plan config")));
                        };
                        if config["hasRollout"] == true {
                            return Ok(Err(ConnectError::failed_precondition(
                                "cannot create a draft issue because the Plan already has a rollout",
                            )));
                        }
                        if let Err(e) = classify(&config) {
                            return Ok(Err(e));
                        }
                    }
                    if tx.query_opt(LOCK_PROJECT, &[&ws, &p]).await?.is_none() {
                        return Ok(Err(ConnectError::not_found(format!(
                            "project {p} not found"
                        ))));
                    }
                    let id: i64 = tx.query_one(NEXT_ID, &[&p]).await?.get(0);
                    let title: &str = if draft { row.get(0) } else { &title };
                    let description: &str = if draft { row.get(1) } else { &description };
                    tx.execute(
                        INSERT,
                        &[
                            &id,
                            &creator,
                            &p,
                            &plan,
                            &title,
                            &description,
                            &payload.to_string(),
                        ],
                    )
                    .await?;
                    let result = issue(&tx.query_one(&query, &[&ws, &p, &plan]).await?);
                    if result.is_ok() {
                        tx.commit().await?
                    }
                    Ok(result.map(|item| (item, Some(id))))
                })
            })
            .await
            .map_err(internal)??;
        let Some(id) = created_id else {
            return Ok(result);
        };
        // Install the review slot before approval can initiate a rollout.
        // Failure to start a review cannot undo a committed issue.
        if let Err(error) = self
            .queue_review(
                &db,
                ctx,
                &access.claims.workspace_id,
                &format!("{}/reviewRun", result.name),
            )
            .await
            && error.code == connectrpc::ErrorCode::Internal
        {
            eprintln!("failed to start review for {}", result.name);
        }
        if !draft {
            if db
                .query_static(
                    super::update::ACTIVITY,
                    vec![
                        Box::new(access.user.email.clone()),
                        Box::new(project.to_owned()),
                        Box::new(id),
                        Box::new(json!([{"reviewSubmission":{}}]).to_string()),
                    ],
                )
                .await
                .is_err()
            {
                eprintln!("failed to append review submission for {}", result.name);
            }
            self.notify_issue_created(&db, access, project, &result)
                .await;
            if self
                .recheck_approval(&db, &access.claims.workspace_id, project, plan)
                .await
                .is_err()
            {
                eprintln!("failed to schedule approval for {}", result.name);
            }
        }
        Ok(result)
    }
}

const FIND_PLAN: &str = "SELECT pl.name,pl.description FROM plan pl JOIN project p ON p.resource_id=pl.project WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3";

pub(in crate::auth) const LOCK_PROJECT: &str =
    "SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted FOR NO KEY UPDATE";

pub(in crate::auth) const NEXT_ID: &str =
    "SELECT GREATEST(COALESCE(MAX(id),0)+1,101) FROM issue WHERE project=$1";

pub(super) const PLAN_KEY: &str = "SELECT pg_advisory_xact_lock(1005,hashtext($1))";

const BY_PLAN: &str = "WHERE p.workspace=$1 AND i.project=$2 AND i.plan_id=$3 FOR UPDATE OF i";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_drafts_and_release_changes_are_invalid() {
        let create = json!({"createDatabaseConfig":{}});
        let change = json!({"changeDatabaseConfig":{}});
        assert!(classify(&json!({"specs":[create,change]})).is_err());
        assert!(
            classify(
                &json!({"specs":[{"changeDatabaseConfig":{"release":"projects/p/releases/v1"}}]})
            )
            .is_err()
        );
        assert!(classify(&json!({"specs":[create,create]})).is_ok());
    }
}
