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
        let result = self.draft_issue(&ctx, &access, &req.parent, input).await;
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

    pub(super) async fn draft_issue(
        &self,
        ctx: &RequestContext,
        access: &ResolvedProjects,
        parent: &str,
        input: &Issue,
    ) -> Result<Issue, ConnectError> {
        let [project] = resource_ids(parent, ["projects"])?;
        if !input.draft {
            return Err(ConnectError::unimplemented(
                "submission and approval checks are pending",
            ));
        }
        if json!(input)["type"] != "DATABASE_CHANGE" {
            return Err(ConnectError::invalid_argument(
                "draft issues must be database change issues",
            ));
        }
        if input.plan.is_empty() {
            return Err(ConnectError::invalid_argument("plan is required"));
        }
        let [_, raw] = resource_ids(&input.plan, ["projects", "plans"])?;
        let plan = raw
            .parse::<i64>()
            .map_err(|_| ConnectError::invalid_argument(format!("invalid plan ID {raw:?}")))?;
        let ws = access.claims.workspace_id.clone();
        let creator = access.user.email.clone();
        let p = project.to_owned();
        let mut payload = json!({"approval":{},"draft":true});
        let tags = labels(&input.labels);
        if !tags.is_empty() {
            payload["labels"] = json!(tags)
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let internal = |_| ConnectError::internal("failed to create draft issue");
        if db
            .query(
                FIND_PLAN.into(),
                vec![Box::new(ws.clone()), Box::new(p.clone()), Box::new(plan)],
            )
            .await
            .map_err(internal)?
            .is_empty()
        {
            return Err(ConnectError::not_found(format!(
                "plan {plan} not found in project {p}"
            )));
        }
        let (result, created) = db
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
                        if old.draft && row.get::<_, &str>(6) == creator {
                            return Ok(Ok((old, false)));
                        }
                        return Ok(Err(ConnectError::already_exists(
                            "Plan already has a review issue",
                        )));
                    }
                    let Some(row) = tx.query_opt(LOCK_PLAN, &[&ws, &p, &plan]).await? else {
                        return Ok(Err(ConnectError::not_found("Plan not found")));
                    };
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
                    if tx.query_opt(LOCK_PROJECT, &[&ws, &p]).await?.is_none() {
                        return Ok(Err(ConnectError::not_found(format!(
                            "project {p} not found"
                        ))));
                    }
                    let id: i64 = tx.query_one(NEXT_ID, &[&p]).await?.get(0);
                    let title: &str = row.get(0);
                    let description: &str = row.get(1);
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
                    Ok(result.map(|item| (item, true)))
                })
            })
            .await
            .map_err(internal)??;
        // A failed queue write cannot undo the committed draft. Retries return
        // the existing draft without superseding its review.
        if created
            && let Err(error) = self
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
        Ok(result)
    }
}

const FIND_PLAN: &str = "SELECT 1 FROM plan pl JOIN project p ON p.resource_id=pl.project WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3";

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
