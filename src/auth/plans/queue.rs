use super::{AuthService, ProjectAudit, RequestDb, resource_ids};
use crate::auth::wire::bytebase::v1::{Plan, RunPlanChecksRequest, RunPlanChecksResponse};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

pub(crate) const RUN: &str = "/bytebase.v1.PlanService/RunPlanChecks";

// One row represents all checks for the current approval inputs. An active
// run of that version is idempotent. Reuse its ID when requeuing.
const UPSERT: &str = "INSERT INTO plan_check_run(project,plan_id,id,status,result)
 SELECT $1,$2,GREATEST(101,COALESCE(MAX(id),0)+1),'AVAILABLE',$3::text::jsonb
 FROM plan_check_run WHERE project=$1
 ON CONFLICT (project,plan_id) DO UPDATE SET status='AVAILABLE',
 result=EXCLUDED.result,updated_at=now()
 WHERE plan_check_run.status NOT IN ('AVAILABLE','RUNNING')
 OR COALESCE((plan_check_run.result->>'approvalInputVersion')::bigint,0)!=$4";

// Resolve a group's current membership once per request. A positive
// ciSamplingSize can truncate a nonempty set but cannot make it empty.
// Full sampling is needed when the worker builds individual reports.
pub(super) async fn group_matches(
    db: &RequestDb,
    ws: &str,
    project: &str,
    name: &str,
) -> Result<bool, ConnectError> {
    let [owner, key] = resource_ids(name, ["projects", "databaseGroups"])?;
    if owner != project {
        return Err(ConnectError::internal(format!(
            "failed to get database group {name:?}: not_found: project {owner:?} not found"
        )));
    }
    let group = crate::auth::database_groups::load_group(db, ws, project, key, true)
        .await
        .map_err(|e| {
            let code = if e.code == connectrpc::ErrorCode::NotFound {
                "not_found"
            } else {
                "internal"
            };
            ConnectError::internal(format!(
                "failed to get database group {name:?}: {code}: {}",
                e.message.as_deref().unwrap_or_default()
            ))
        })?;
    Ok(!group.matched_databases.is_empty())
}

pub(in crate::auth) fn targets(specs: &Value, group: Option<(&str, bool)>) -> bool {
    specs.as_array().into_iter().flatten().any(|spec| {
        let change = &spec["changeDatabaseConfig"];
        if change["release"].as_str().is_some_and(|v| !v.is_empty()) {
            return false;
        }
        match change["targets"].as_array().map(Vec::as_slice) {
            None | Some([]) => false,
            Some([one]) if group.is_some_and(|(name, _)| one == name) => {
                group.is_some_and(|(_, matched)| matched)
            }
            Some(_) => true,
        }
    })
}

async fn existing_targets(
    db: &RequestDb,
    ws: &str,
    project: &str,
    specs: &Value,
) -> Result<bool, ConnectError> {
    let mut group = None;
    for spec in specs.as_array().into_iter().flatten() {
        if let Some([target]) = spec["changeDatabaseConfig"]["targets"]
            .as_array()
            .map(Vec::as_slice)
            && let Some(name) = target.as_str()
            && resource_ids(name, ["projects", "databaseGroups"]).is_ok()
        {
            group = Some((name, group_matches(db, ws, project, name).await?));
            break;
        }
    }
    Ok(targets(specs, group))
}

pub(super) async fn enqueue(
    db: &RequestDb,
    ws: &str,
    project: &str,
    id: i64,
    version: i64,
) -> Result<(), ConnectError> {
    let project = project.to_owned();
    let ws = ws.to_owned();
    let result = if version == 0 {
        json!({})
    } else {
        json!({"approvalInputVersion":version.to_string()})
    };
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            tx.query_one(
                "SELECT pg_advisory_xact_lock(1005,hashtext($1))",
                &[&format!("{project}/{id}")],
            )
            .await?;
            tx.query_opt(
                "SELECT id FROM plan_check_run WHERE project=$1 AND plan_id=$2 FOR UPDATE",
                &[&project, &id],
            )
            .await?;
            let row = tx
                .query_opt(
                    "SELECT COALESCE((config->>'approvalInputVersion')::bigint,0)
             FROM plan WHERE project=$1 AND id=$2 FOR UPDATE",
                    &[&project, &id],
                )
                .await?;
            let Some(row) = row else { return Ok(()) };
            let active = tx
                .query_one(
                    "SELECT deleted FROM project WHERE workspace=$1 AND resource_id=$2 FOR UPDATE",
                    &[&ws, &project],
                )
                .await?;
            if active.get::<_, bool>(0) {
                return Err(crate::store::request::Error::Other(format!(
                    "project {project} is deleted"
                )));
            }
            // Compare the version read by the caller with the row now under
            // lock. A newer edit owns its own queue entry.
            if row.get::<_, i64>(0) == version {
                tx.execute(UPSERT, &[&project, &id, &result.to_string(), &version])
                    .await?;
            }
            tx.commit().await?;
            Ok(())
        })
    })
    .await
    .map_err(|e| ConnectError::internal(format!("failed to create plan check run: {e}")))
}

pub(super) async fn schedule(
    wake: &tokio::sync::Notify,
    db: &RequestDb,
    ws: &str,
    project: &str,
    id: i64,
    version: i64,
    plan: Plan,
) -> Result<Plan, ConnectError> {
    enqueue(db, ws, project, id, version).await?;
    wake.notify_one();
    load_status(db, project, id, plan).await
}

pub(super) async fn load_status(
    db: &RequestDb,
    project: &str,
    id: i64,
    mut plan: Plan,
) -> Result<Plan, ConnectError> {
    // Load actual check state. A duplicate request or a concurrent edit
    // can leave a different run in place.
    let query = "SELECT status,result::text FROM plan_check_run WHERE project=$1 AND plan_id=$2";
    let rows = db
        .query(
            query.into(),
            vec![Box::new(project.to_owned()), Box::new(id)],
        )
        .await
        .map_err(|_| ConnectError::internal("failed to get plan check run"))?;
    plan.plan_check_run_status_count.clear();
    if let Some(row) = rows.first() {
        let counts = super::check_counts(row.get(0), row.get(1))?;
        plan.plan_check_run_status_count.extend(counts);
    }
    Ok(plan)
}

impl AuthService {
    // Re-evaluate after commit. Do not retain an issue or plan lock
    // while notifying workers or resolving current group membership.
    pub(in crate::auth) async fn recheck_approval(
        &self,
        db: &RequestDb,
        ws: &str,
        project: &str,
        plan: i64,
    ) -> Result<(), ConnectError> {
        let rows=db.query("SELECT pl.config::text,COALESCE((pl.config->>'approvalInputVersion')::bigint,0),
            c.xmin::text::bigint,c.status,COALESCE((c.result->>'approvalInputVersion')::bigint,0),
            COALESCE((SELECT value->>'license' FROM setting WHERE workspace=p.workspace AND name='SYSTEM'),'')
            FROM plan pl JOIN project p ON p.resource_id=pl.project
            LEFT JOIN plan_check_run c ON c.project=pl.project AND c.plan_id=pl.id
            WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3 AND NOT pl.deleted AND NOT p.deleted".into(),
            vec![Box::new(ws.to_owned()),Box::new(project.to_owned()),Box::new(plan)]).await.map_err(|_|ConnectError::internal("failed to read plan check"))?;
        let Some(row) = rows.first() else {
            return Ok(());
        };
        let config: Value = serde_json::from_str(row.get(0))
            .map_err(|_| ConnectError::internal("invalid plan config"))?;
        let version: i64 = row.get(1);
        let generation: Option<i64> = row.get(2);
        let subscription =
            self.license
                .effective(row.get(5), ws, crate::auth::session_policy::now_seconds());
        if subscription.feature_enabled("FEATURE_APPROVAL_WORKFLOW")
            && existing_targets(db, ws, project, &config["specs"]).await?
        {
            if generation.is_none() || version != row.get::<_, i64>(4) {
                enqueue(db, ws, project, plan, version).await?;
                self.plan_checks.notify_one();
                return Ok(());
            }
            if matches!(row.get::<_, &str>(3), "AVAILABLE" | "RUNNING") {
                return Ok(());
            }
        }
        let job = super::Completion {
            project: project.to_owned(),
            plan,
            version,
            generation,
        };
        if let Some(sender) = &self.approvals {
            sender
                .send(job)
                .await
                .map_err(|_| ConnectError::unavailable("approval worker stopped"))?;
        }
        Ok(())
    }

    pub(crate) async fn run_plan_checks(
        &self,
        ctx: RequestContext,
        req: RunPlanChecksRequest,
    ) -> ServiceResult<RunPlanChecksResponse> {
        let started = Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                RUN,
                "bb.planCheckRuns.run",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let project = req.name.split('/').nth(1).unwrap_or_default();
        let result=async{
            let [project,raw]=resource_ids(&req.name,["projects","plans"])?;
            let id=raw.parse::<i64>().map_err(|_|ConnectError::invalid_argument(format!("invalid plan ID {raw:?}")))?;
            let db=RequestDb::new(self.pool.clone(),ctx.deadline());
            let ws=&access.claims.workspace_id;
            let sql="SELECT pl.name,pl.config::text,COALESCE((pl.config->>'approvalInputVersion')::bigint,0)
                     FROM plan pl JOIN project p ON pl.project=p.resource_id
                     WHERE p.workspace=$1 AND pl.project=$2 AND pl.id=$3";
            let rows=db.query(sql.into(),vec![Box::new(ws.clone()),Box::new(project.to_owned()),Box::new(id)]).await.map_err(|_|ConnectError::internal("failed to get plan"))?;
            let row=rows.first().ok_or_else(||ConnectError::not_found("plan not found"))?;
            let name:&str=row.get(0);
            let config:Value=serde_json::from_str(row.get(1)).map_err(|_|ConnectError::internal("failed to get plan"))?;
            let specs=&config["specs"];
            if specs.as_array().into_iter().flatten().any(|s|s["changeDatabaseConfig"]["release"].as_str().is_some_and(|r|!r.is_empty())){
                return Err(ConnectError::invalid_argument(format!("cannot run plan checks because plan {name:?} has release")))
            }
            if config["hasRollout"]==true{
                return Err(ConnectError::failed_precondition(format!("cannot run plan checks because plan {name:?} already has a rollout")))
            }
            let needed=existing_targets(&db,ws,project,specs).await?;
            super::directive::validate(&db,specs).await?;
            if needed {
                enqueue(&db,ws,project,id,row.get(2)).await?;
                self.plan_checks.notify_one();
            }
            Ok(RunPlanChecksResponse::default())
        }.await;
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
}
