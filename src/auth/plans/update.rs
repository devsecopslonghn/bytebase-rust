use super::{
    AuthService, Plan, ProjectAudit, RequestDb, SELECT, UPDATE, convert, resource_ids, summaries,
};
use crate::auth::{
    headers,
    wire::bytebase::v1::{State, UpdatePlanRequest},
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

const PREVIEW:&str="SELECT COALESCE((p.setting->>'enforceIssueTitle')::boolean,false),pl.creator,
 EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec WHERE NULLIF(spec->'changeDatabaseConfig'->>'release','') IS NOT NULL),
 EXISTS (SELECT 1 FROM jsonb_array_elements(pl.config->'specs') spec WHERE spec->'createDatabaseConfig' IS NOT NULL),
 COALESCE((pl.config->>'hasRollout')::boolean,false)
 FROM project p LEFT JOIN plan pl ON pl.project=p.resource_id AND pl.id=$3 WHERE p.workspace=$1 AND p.resource_id=$2";
const LOCK_ISSUE: &str = "SELECT COALESCE((payload->>'draft')::boolean,false),id,type
 FROM issue WHERE project=$1 AND plan_id=$2 FOR UPDATE";
const PATCH: &str =
    "UPDATE plan pl SET name=COALESCE($4,pl.name),description=COALESCE($5,pl.description),
 deleted=COALESCE($6,pl.deleted),updated_at=clock_timestamp(),
 last_plan_editor=COALESCE($8::text,pl.last_plan_editor),
 config=CASE WHEN $7::text IS NULL THEN pl.config ELSE pl.config ||
 jsonb_build_object('specs',$7::text::jsonb,'approvalInputVersion',
 (COALESCE((pl.config->>'approvalInputVersion')::bigint,0)+1)::text) END FROM project p
 WHERE p.workspace=$1 AND p.resource_id=pl.project AND pl.project=$2 AND pl.id=$3 RETURNING COALESCE((pl.config->>'approvalInputVersion')::bigint,0)";
const SYNC:&str="UPDATE issue SET name=COALESCE($3,name),description=COALESCE($4,description),
 status=CASE WHEN $5::boolean THEN 'CANCELED' WHEN NOT $5::boolean THEN 'OPEN' ELSE status END,
 updated_at=clock_timestamp(),ts_vector=to_tsvector('simple',COALESCE($3,name)||' '||COALESCE($4,description))
 WHERE project=$1 AND plan_id=$2 AND (payload->>'draft')::boolean RETURNING id";

#[derive(Default)]
struct Patch {
    title: Option<String>,
    description: Option<String>,
    deleted: Option<bool>,
    specs: Option<Value>,
    checks: bool,
    editor: Option<String>,
}

impl Patch {
    async fn parse(
        input: &Plan,
        paths: &[String],
        project: &str,
        old: &tokio_postgres::Row,
        db: &RequestDb,
        workspace: &str,
        email: &str,
    ) -> Result<Self, ConnectError> {
        let mut patch = Self::default();
        for path in paths {
            match path.as_str() {
                "title" => {
                    let title = input.title.trim();
                    if title.is_empty() && old.get::<_, bool>(0) {
                        return Err(ConnectError::invalid_argument(format!(
                            "project \"projects/{project}\" requires a manual plan title (enforce_issue_title is enabled)"
                        )));
                    }
                    patch.title = Some(title.to_owned());
                }
                "description" => patch.description = Some(input.description.clone()),
                "state" => patch.deleted = Some(input.state == State::DELETED),
                "specs" if old.get::<_, bool>(4) => {
                    return Err(ConnectError::invalid_argument(
                        "cannot update specs for plan that has a rollout",
                    ));
                }
                "specs" => {
                    let (mut config, checks) =
                        super::specs::validated_config(db, workspace, project, input).await?;
                    patch.checks = checks;
                    patch.specs = Some(config["specs"].take());
                    patch.editor = Some(email.to_lowercase());
                }
                _ => {
                    return Err(ConnectError::invalid_argument(format!(
                        "invalid update_mask path {path:?}"
                    )));
                }
            }
        }
        Ok(patch)
    }

    async fn apply(
        self,
        service: &AuthService,
        ctx: &RequestContext,
        db: &RequestDb,
        workspace: String,
        project: String,
        id: i64,
    ) -> Result<Plan, ConnectError> {
        let checks = self.checks;
        let scope = workspace.clone();
        let actor = self.editor.clone();
        let event_project = project.clone();
        let (mut plan, event, version, review, reset) = db
            .run(move |client| Box::pin(self.write_locked(client, workspace, project, id)))
            .await
            .map_err(|_| ConnectError::internal("failed to update plan"))??;
        if actor.is_some() {
            super::directive::validate(db, &json!(plan.specs)).await?
        }
        if checks {
            super::queue::enqueue(db, &scope, &event_project, id, version).await?;
            // Reserve a new review attempt before notifying the check worker.
            if let Some(issue) = review
                && let Err(err) = service
                    .queue_review(
                        db,
                        ctx,
                        &scope,
                        &format!("projects/{event_project}/issues/{issue}/reviewRun"),
                    )
                    .await
                && err.code == connectrpc::ErrorCode::Internal
            {
                eprintln!("failed to start review after plan update");
            }
            service.plan_checks.notify_one();
            plan = super::queue::load_status(db, &event_project, id, plan).await?;
        }
        if reset
            && !checks
            && service
                .recheck_approval(db, &scope, &event_project, id)
                .await
                .is_err()
        {
            eprintln!("failed to recheck approval after plan edit");
        }
        if let (Some((issue, payload)), Some(actor)) = (event, actor) {
            // Activity is best effort and follows the committed plan change.
            let sql = "INSERT INTO issue_comment(creator,project,issue_id,payload)
                VALUES ($1,$2,$3::bigint,$4::text::jsonb) RETURNING issue_id";
            let params: crate::store::request::Parameters = vec![
                Box::new(actor),
                Box::new(event_project),
                Box::new(issue),
                Box::new(payload.to_string()),
            ];
            if db.query(sql.into(), params).await.is_err() {
                eprintln!("failed to append plan spec activity");
            }
        }
        Ok(plan)
    }

    // Match the review workflow's lock order. No draft or plan field may
    // change until the current rollout flag has been checked under lock.
    async fn write_locked(
        self,
        client: &mut deadpool_postgres::Object,
        workspace: String,
        project: String,
        id: i64,
    ) -> Result<
        Result<(Plan, Option<(i64, Value)>, i64, Option<i64>, bool), ConnectError>,
        crate::store::request::Error,
    > {
        let tx = client.transaction().await?;
        tx.query_one(
            "SELECT pg_advisory_xact_lock(1005,hashtext($1))",
            &[&format!("{project}/{id}")],
        )
        .await?;
        let issue = tx.query_opt(LOCK_ISSUE, &[&project, &id]).await?;
        let draft = issue.as_ref().is_some_and(|r| r.get(0));
        let mut event = None;
        if let Some(next) = &self.specs {
            let lock_plan="SELECT COALESCE((config->>'hasRollout')::boolean,false),COALESCE(config->'specs','[]'::jsonb)::text
                        FROM plan WHERE project=$1 AND id=$2 FOR UPDATE";
            let row = tx.query_one(lock_plan, &[&project, &id]).await?;
            if row.get::<_, bool>(0) {
                return Ok(Err(ConnectError::failed_precondition(
                    "cannot update specs for plan that has a rollout",
                )));
            }
            if let Some(link) = issue.as_ref() {
                if !draft && link.get::<_, &str>(2) != "DATABASE_CHANGE" {
                    return Ok(Err(ConnectError::unimplemented(
                        "submitted non-database plan changes are pending",
                    )));
                }
                let Ok(previous) = serde_json::from_str::<Value>(row.get(1)) else {
                    return Ok(Err(ConnectError::internal("failed to read plan specs")));
                };
                if let Some(payload) = spec_event(&previous, next) {
                    event = Some((link.get::<_, i64>(1), payload));
                }
            }
        }
        let encoded = self.specs.map(|v| v.to_string());
        let version: i64 = tx
            .query_one(
                PATCH,
                &[
                    &workspace,
                    &project,
                    &id,
                    &self.title,
                    &self.description,
                    &self.deleted,
                    &encoded,
                    &self.editor,
                ],
            )
            .await?
            .get(0);
        // Invalidate prior decisions inside the plan transaction. A failed
        // reset must never expose new SQL with the previous approval.
        if !draft
            && encoded.is_some()
            && let Some(link) = issue.as_ref()
        {
            let approval = json!({"approvalInputVersion":version.to_string()});
            tx.query_one(
                "UPDATE issue SET updated_at=clock_timestamp(),
                payload=payload||jsonb_build_object('approval',$3::text::jsonb)
                WHERE project=$1 AND id=$2 RETURNING id",
                &[&project, &link.get::<_, i64>(1), &approval.to_string()],
            )
            .await?;
        }
        if draft
            && tx
                .query_opt(
                    SYNC,
                    &[&project, &id, &self.title, &self.description, &self.deleted],
                )
                .await?
                .is_none()
        {
            return Ok(Err(ConnectError::aborted(
                "linked draft issue was submitted while the Plan was being updated",
            )));
        }
        let row = tx
            .query_one(
                &format!("{SELECT} WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3"),
                &[&workspace, &project, &id],
            )
            .await?;
        let plan = convert(&row);
        if plan.is_ok() {
            tx.commit().await?
        }
        let review = issue
            .filter(|link| link.get::<_, &str>(2) == "DATABASE_CHANGE")
            .map(|link| link.get(1));
        Ok(plan.map(|plan| {
            (
                plan,
                event,
                version,
                review,
                !draft && encoded.is_some() && review.is_some(),
            )
        }))
    }
}

impl AuthService {
    pub(crate) async fn update_plan(
        &self,
        ctx: RequestContext,
        req: UpdatePlanRequest,
    ) -> ServiceResult<Plan> {
        crate::auth::validation::plan_write("bytebase.v1.UpdatePlanRequest", req.plan.as_option())?;
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let input = req
            .plan
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("plan is required"))?;
        // Resolve project scope before recording a project-specific audit event.
        // A malformed numeric ID still reaches the handler after mask validation.
        let [project, raw] = resource_ids(&input.name, ["projects", "plans"])?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let params: crate::store::request::Parameters = vec![
            Box::new(ws.clone()),
            Box::new(project.to_owned()),
            Box::new(raw.parse::<i64>().ok()),
        ];
        let rows = db
            .query(PREVIEW.into(), params)
            .await
            .map_err(|_| ConnectError::internal("failed to get plan"))?;
        let old = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("project {project:?} not found")))?;
        let result = self.edit_plan(&ctx, &req, input, &user, &claims, old).await;
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("projects/{project}"),
            resource: input.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &user, claims, &result)
        .await;
        result.map(Response::new)
    }

    async fn edit_plan(
        &self,
        ctx: &RequestContext,
        req: &UpdatePlanRequest,
        input: &Plan,
        user: &crate::auth::principal::Principal,
        claims: &crate::auth::tokens::VerifiedClaims,
        old: &tokio_postgres::Row,
    ) -> Result<Plan, ConnectError> {
        let paths = &req
            .update_mask
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?
            .paths;
        if paths.is_empty() {
            return Err(ConnectError::invalid_argument(
                "update_mask must not be empty",
            ));
        }
        let [project, raw] = resource_ids(&input.name, ["projects", "plans"])?;
        let id = raw
            .parse::<i64>()
            .map_err(|_| ConnectError::internal(format!("invalid plan ID {raw:?}")))?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let Some(creator) = old.get::<_, Option<&str>>(1) else {
            if req.allow_missing {
                let names = std::slice::from_ref(&input.name);
                self.authorize_project_principal(
                    ctx,
                    UPDATE,
                    "bb.plans.create",
                    names,
                    user,
                    claims,
                )
                .await
                .map_err(|e| {
                    if e.code == connectrpc::ErrorCode::PermissionDenied {
                        ConnectError::permission_denied(
                            r#"user does not have permission "bb.plans.create""#,
                        )
                    } else {
                        e
                    }
                })?;
                return super::create::insert_plan(
                    &self.plan_checks,
                    &db,
                    ws,
                    project,
                    &user.email,
                    input,
                )
                .await;
            }
            return Err(ConnectError::not_found(format!(
                "plan {:?} not found",
                input.name
            )));
        };
        if paths.iter().any(|p| p == "specs") {
            if old.get::<_, bool>(2) {
                return Err(ConnectError::invalid_argument(
                    "disallowed to update the plan specs because the plan is created from a release",
                ));
            }
            if old.get::<_, bool>(3) {
                return Err(ConnectError::invalid_argument(
                    "disallowed to update the plan specs for CREATE_DATABASE plans",
                ));
            }
        }
        if creator != user.email {
            let names = std::slice::from_ref(&input.name);
            self.authorize_project_principal(ctx, UPDATE, "bb.plans.update", names, user, claims)
                .await
                .map_err(|e| {
                    if e.code == connectrpc::ErrorCode::PermissionDenied {
                        ConnectError::permission_denied("permission denied to update plan")
                    } else {
                        e
                    }
                })?;
        }
        let mut plan = Patch::parse(input, paths, project, old, &db, ws, &user.email)
            .await?
            .apply(self, ctx, &db, ws.clone(), project.to_owned(), id)
            .await?;
        summaries(&db, ws, project, std::iter::once((id, &mut plan))).await?;
        Ok(plan)
    }
}

// Go compares a set keyed by spec ID, while preserving the original order
// when serializing the before and after snapshots for the activity feed.
fn spec_event(before: &Value, after: &Value) -> Option<Value> {
    let previous = before.as_array()?;
    let next = after.as_array()?;
    let by_id: std::collections::BTreeMap<_, _> =
        previous.iter().map(|s| (s["id"].as_str(), s)).collect();
    if previous.len() == next.len()
        && next
            .iter()
            .all(|spec| by_id.get(&spec["id"].as_str()) == Some(&spec))
    {
        return None;
    }
    let mut event = json!({"toSpecs":after});
    if !previous.is_empty() {
        event["fromSpecs"] = before.clone();
    }
    Some(json!({"planUpdate":event}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reordered_specs_do_not_create_activity() {
        let a = json!({"id":"a","changeDatabaseConfig":{}});
        let b = json!({"id":"b","changeDatabaseConfig":{}});
        let old = json!([a, b]);
        assert!(spec_event(&old, &json!([b, a])).is_none());
        assert_eq!(
            spec_event(&old, &json!([a])).unwrap()["planUpdate"]["fromSpecs"],
            old
        );
    }
}
