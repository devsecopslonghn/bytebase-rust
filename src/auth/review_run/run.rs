use super::{
    AuthService, ConnectError, RUN, RequestContext, RequestDb, Response, ReviewRun, ServiceResult,
    issue_id, json, resource_ids,
};
use crate::auth::{
    plans::{directive, queue},
    project_create::ProjectAudit,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::RunReviewRequest,
};
use serde_json::Value;
use std::time::Instant;

const ISSUE: &str = "SELECT i.status,i.plan_id,pl.config::text FROM issue i
 JOIN project p ON p.resource_id=i.project
 LEFT JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
 WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3";

const REPLACE: &str = r#"INSERT INTO review_run(project,issue_id,status,payload)
 SELECT i.project,i.id,'AVAILABLE',jsonb_strip_nulls(jsonb_build_object('approvalInputVersion',pl.config->'approvalInputVersion'))
 FROM issue i JOIN project p ON p.resource_id=i.project
 JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
 WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3 AND NOT p.deleted
 ON CONFLICT(project,issue_id) DO UPDATE SET status=excluded.status,
 attempt=review_run.attempt+1,created_at=now(),updated_at=now(),replica_id=NULL,payload=excluded.payload
 RETURNING to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#;

impl AuthService {
    pub(in crate::auth) async fn run_review(
        &self,
        ctx: RequestContext,
        req: RunReviewRequest,
    ) -> ServiceResult<ReviewRun> {
        let started = Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                RUN,
                "bb.reviewRuns.run",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let result = self
            .queue_review(&db, &ctx, &access.claims.workspace_id, &req.name)
            .await;
        let project = req.name.split('/').nth(1).unwrap_or_default();
        ProjectAudit {
            started,
            method: RUN,
            parent: format!("projects/{project}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }

    pub(in crate::auth) async fn queue_review(
        &self,
        db: &RequestDb,
        ctx: &RequestContext,
        ws: &str,
        name: &str,
    ) -> Result<ReviewRun, ConnectError> {
        let parent = name.strip_suffix("/reviewRun").ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid review run name {name:?}"))
        })?;
        let [project, raw] = resource_ids(parent, ["projects", "issues"])?;
        let issue = issue_id(raw)?;
        let params = || -> crate::store::request::Parameters {
            vec![
                Box::new(ws.to_owned()),
                Box::new(project.to_owned()),
                Box::new(issue),
            ]
        };
        let rows = db
            .query(ISSUE.into(), params())
            .await
            .map_err(|_| ConnectError::internal("failed to get issue"))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::not_found(format!("issue {issue} not found in project {project}"))
        })?;
        let status: &str = row.get(0);
        if status != "OPEN" {
            return Err(ConnectError::failed_precondition(format!(
                "review runs only on an open issue; issue is {status}"
            )));
        }
        let plan = row.get::<_, Option<i64>>(1).ok_or_else(|| {
            ConnectError::failed_precondition(format!("issue {issue} has no SQL to review"))
        })?;
        let config = row.get::<_, Option<&str>>(2).ok_or_else(|| {
            ConnectError::not_found(format!("plan {plan} not found in project {project}"))
        })?;
        let config: Value = serde_json::from_str(config)
            .map_err(|_| ConnectError::internal("failed to get plan"))?;
        if config["hasRollout"] == true {
            return Err(ConnectError::failed_precondition(
                "the plan already has a rollout; its SQL is frozen",
            ));
        }
        let specs = &config["specs"];
        let mut matched = None;
        for spec in specs.as_array().into_iter().flatten() {
            if let Some([target]) = spec["changeDatabaseConfig"]["targets"]
                .as_array()
                .map(Vec::as_slice)
                && let Some(name) = target.as_str()
                && let Ok([_, key]) = resource_ids(name, ["projects", "databaseGroups"])
            {
                let group = crate::auth::database_groups::load_group(db, ws, project, key, true)
                    .await
                    .map_err(|e| {
                        let reason = if e.code == connectrpc::ErrorCode::NotFound {
                            format!("database group {name:?} not found")
                        } else {
                            format!(
                                "failed to get database group {name:?}: {}",
                                e.message.as_deref().unwrap_or_default()
                            )
                        };
                        ConnectError::internal(format!(
                            "failed to get database group for plan: {reason}"
                        ))
                    })?;
                matched = Some((name, !group.matched_databases.is_empty()));
                break;
            }
        }
        let targets = queue::targets(specs, matched);
        for spec in specs.as_array().into_iter().flatten() {
            let change = &spec["changeDatabaseConfig"];
            if change["release"].as_str().is_some_and(|r| !r.is_empty()) {
                continue;
            }
            if let Some(sha) = change["sheetSha256"].as_str() {
                directive::load(db, sha).await.map_err(|e| {
                    ConnectError::internal(format!("failed to derive review targets: {e}"))
                })?;
            }
        }
        if !targets {
            return Err(ConnectError::failed_precondition(
                "the plan has no reviewable SQL",
            ));
        }
        if !self.review_v2 {
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(ws, now_seconds())
                .await;
            if !plan.feature_enabled("FEATURE_AI_SQL_REVIEW") {
                return Err(ConnectError::permission_denied(
                    "feature FEATURE_AI_SQL_REVIEW is a ENTERPRISE feature, please upgrade to access it",
                ));
            }
            let ai=db.query("SELECT value @> '{\"enabled\":true}',value @> '{\"sqlReviewEnabled\":true}' FROM setting WHERE workspace=$1 AND name='AI'".into(),vec![Box::new(ws.to_owned())]).await.map_err(|_|ConnectError::internal("failed to get AI setting"))?;
            if !ai.first().is_some_and(|r| r.get::<_, bool>(0)) {
                return Err(ConnectError::failed_precondition(
                    "AI is not enabled in the workspace setting",
                ));
            }
            if !ai[0].get::<_, bool>(1) {
                return Err(ConnectError::failed_precondition(
                    "AI SQL review is not enabled in the workspace AI setting",
                ));
            }
        }
        let rows = db
            .query(REPLACE.into(), params())
            .await
            .map_err(|_| ConnectError::internal("failed to create review run"))?;
        let created = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("project {project} not found")))?;
        self.review_runs.notify_one();
        serde_json::from_value(json!({"name":format!("projects/{project}/issues/{issue}/reviewRun"),"state":"RUNNING","createTime":created.get::<_,&str>(0)})).map_err(|_|ConnectError::internal("failed to convert review run"))
    }
}
