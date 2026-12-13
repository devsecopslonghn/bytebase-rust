use super::{
    AuthService, CREATE, Plan, ProjectAudit, RequestDb, SELECT, convert, resource_ids,
    specs::validated_config,
};
use crate::auth::wire::bytebase::v1::CreatePlanRequest;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

const LOCK: &str =
    "SELECT deleted FROM project WHERE workspace=$1 AND resource_id=$2 FOR NO KEY UPDATE";
const INSERT: &str =
    "INSERT INTO plan (id,project,name,description,creator,last_plan_editor,config)
 SELECT GREATEST(COALESCE(MAX(id),0)+1,101),$1,$2,$3,$4,$5,$6::text::jsonb
 FROM plan WHERE project=$1 RETURNING id";

impl AuthService {
    pub(crate) async fn create_plan(
        &self,
        ctx: RequestContext,
        req: CreatePlanRequest,
    ) -> ServiceResult<Plan> {
        crate::auth::validation::plan_write("bytebase.v1.CreatePlanRequest", req.plan.as_option())?;
        let started = Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                CREATE,
                "bb.plans.create",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let input = req
            .plan
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("plan is required"))?;
        let result = async {
            let [project] = resource_ids(&req.parent, ["projects"])?;
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            insert_plan(
                &self.plan_checks,
                &db,
                &access.claims.workspace_id,
                project,
                &access.user.email,
                input,
            )
            .await
        }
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
}

pub(super) async fn insert_plan(
    wake: &tokio::sync::Notify,
    db: &RequestDb,
    ws: &str,
    project: &str,
    email: &str,
    input: &Plan,
) -> Result<Plan, ConnectError> {
    let title = input.title.trim().to_owned();
    let rows=db.query("SELECT COALESCE((setting->>'enforceIssueTitle')::boolean,false) FROM project WHERE workspace=$1 AND resource_id=$2".into(),
        vec![Box::new(ws.to_owned()),Box::new(project.to_owned())]).await.map_err(|_|ConnectError::internal("failed to get project"))?;
    let setting = rows
        .first()
        .ok_or_else(|| ConnectError::not_found(format!("project not found for id: {project}")))?;
    if title.is_empty() && setting.get::<_, bool>(0) {
        return Err(ConnectError::invalid_argument(format!(
            "project \"projects/{project}\" requires a manual plan title (enforce_issue_title is enabled)"
        )));
    }
    let (config, checks) = validated_config(db, ws, project, input).await?;
    let config = config.to_string();
    let scope = project;
    let (workspace, project, creator, description) = (
        ws.to_owned(),
        project.to_owned(),
        email.to_owned(),
        input.description.clone(),
    );
    let (plan, id) = db
        .run(move |client| {
            Box::pin(async move {
                let tx = client.transaction().await?;
                let lock = tx.query_one(LOCK, &[&workspace, &project]).await?;
                if lock.get::<_, bool>(0) {
                    return Ok(Err(ConnectError::internal(format!(
                        "failed to create plan: project {project} is deleted"
                    ))));
                }
                let editor = creator.to_lowercase();
                // Allocate in a separate statement after acquiring the project lock so
                // the snapshot includes any preceding creator's committed ID.
                let id: i64 = tx
                    .query_one(
                        INSERT,
                        &[&project, &title, &description, &creator, &editor, &config],
                    )
                    .await?
                    .get(0);
                let row = tx
                    .query_one(
                        &format!("{SELECT} WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3"),
                        &[&workspace, &project, &id],
                    )
                    .await?;
                let plan = convert(&row);
                if plan.is_ok() {
                    tx.commit().await?;
                }
                Ok(plan.map(|p| (p, id)))
            })
        })
        .await
        .map_err(|_| ConnectError::internal("failed to create plan"))??;
    super::directive::validate(db, &serde_json::json!(plan.specs)).await?;
    if checks {
        super::queue::schedule(wake, db, ws, scope, id, 0, plan).await
    } else {
        Ok(plan)
    }
}
