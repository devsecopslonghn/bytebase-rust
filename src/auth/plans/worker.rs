//! Plan-check transitions that require no live SQL analyzer.
use super::{AuthService, RequestDb, resource_ids};
use crate::auth::{database_groups, session_policy::now_seconds};
use serde_json::{Value, json};
use std::time::Duration;

const PENDING: &str = "SELECT r.project,r.id,p.workspace,pl.config::text,
 COALESCE((r.result->>'approvalInputVersion')::bigint,0),
 COALESCE((pl.config->>'approvalInputVersion')::bigint,0),
 COALESCE((p.setting->>'ciSamplingSize')::int,0)
 FROM plan_check_run r JOIN project p ON p.resource_id=r.project
 JOIN plan pl ON pl.project=r.project AND pl.id=r.plan_id
 WHERE NOT p.deleted AND r.status='AVAILABLE'
 AND (r.project,r.id)>($1,$2) ORDER BY r.project,r.id LIMIT 64";

// A preview must not consume work that requires the full SQL executor.
// Recheck the previewed inputs when claiming. Both transitions commit
// together so a shutdown cannot strand a partially handled run.
const CLAIM: &str = "UPDATE plan_check_run r SET status='RUNNING',updated_at=now()
 WHERE r.project=$1 AND r.id=$2 AND (r.project,r.id) IN (
 SELECT c.project,c.id FROM plan_check_run c
 JOIN plan pl ON pl.project=c.project AND pl.id=c.plan_id
 JOIN project p ON p.resource_id=c.project
 WHERE c.project=$1 AND c.id=$2 AND NOT p.deleted AND c.status='AVAILABLE'
 AND COALESCE((c.result->>'approvalInputVersion')::bigint,0)=$3
 AND pl.config=$4::text::jsonb FOR UPDATE OF c SKIP LOCKED)";
const FINISH: &str = "UPDATE plan_check_run SET status=$4,result=$5::text::jsonb,updated_at=now()
 WHERE project=$1 AND id=$2 AND status='RUNNING'
 AND COALESCE((result->>'approvalInputVersion')::bigint,0)=$3
 RETURNING plan_id,xmin::text::bigint,EXISTS(SELECT 1 FROM issue i
 WHERE i.project=plan_check_run.project AND i.plan_id=plan_check_run.plan_id
 AND i.type='DATABASE_CHANGE' AND NOT i.payload @> '{\"draft\":true}')";

struct Outcome(&'static str, Value);

mod approval;
pub(in crate::auth) use approval::Completion;
mod reports;
pub(in crate::auth) use reports::constant_projections;

#[derive(Clone, Copy)]
enum Review {
    Legacy,
    Development,
    Cloud,
}

async fn evaluate(
    review: Review,
    secret: &str,
    db: &RequestDb,
    row: &tokio_postgres::Row,
) -> Option<Outcome> {
    if row.get::<_, i64>(4) != row.get::<_, i64>(5) {
        return Some(Outcome("CANCELED", json!({"error":"stale plan check run"})));
    }
    let project: &str = row.get(0);
    let ws: &str = row.get(2);
    let config: Value = serde_json::from_str(row.get(3)).ok()?;
    let limit = usize::try_from(row.get::<_, i32>(6)).unwrap_or_default();
    let mut results = Vec::new();
    for spec in config["specs"].as_array().into_iter().flatten() {
        if spec.get("createDatabaseConfig").is_some() {
            continue;
        }
        let change = spec.get("changeDatabaseConfig")?;
        if change["release"].as_str().is_some_and(|v| !v.is_empty()) {
            continue;
        }
        let mut targets = change["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        if let [name] = targets.as_slice()
            && let Ok([owner, key]) = resource_ids(name, ["projects", "databaseGroups"])
        {
            if owner != project {
                return None;
            }
            let group = match database_groups::load_group(db, ws, project, key, true).await {
                Ok(v) => v,
                Err(e) if e.code == connectrpc::ErrorCode::NotFound => {
                    return Some(Outcome(
                        "FAILED",
                        json!({"error":format!("database group {name:?} not found")}),
                    ));
                }
                Err(_) => return None,
            };
            targets = group
                .matched_databases
                .iter()
                .map(|d| d.name.clone())
                .collect();
        }
        if limit > 0 {
            targets.truncate(limit)
        }
        let sha = change["sheetSha256"].as_str().unwrap_or_default();
        let sheet = match super::directive::load(db, sha).await {
            Ok(v) => v,
            Err(error) if error.starts_with("failed to parse ghost directive:") => {
                return Some(Outcome("FAILED", json!({"error":error})));
            }
            Err(_) => return None,
        };
        if targets.is_empty() {
            continue;
        }
        results.extend(
            reports::evaluate(review, db, (ws, project, secret), sha, sheet, &targets).await?,
        );
    }
    let mut report = json!({});
    if !results.is_empty() {
        report["results"] = Value::Array(results)
    }
    Some(Outcome("DONE", report))
}

impl AuthService {
    pub fn with_approval_checks(mut self, workers: &mut tokio::task::JoinSet<()>) -> Self {
        self.approvals = Some(approval::start(self.clone(), workers));
        self
    }

    pub async fn run_plan_check_worker(self, mode: crate::auth::session_policy::LicenseMode) {
        let review = match mode {
            crate::auth::session_policy::LicenseMode::Development => Review::Development,
            _ if self.saas => Review::Cloud,
            _ => Review::Legacy,
        };
        let mut local_workers = tokio::task::JoinSet::new();
        let approvals = self
            .approvals
            .clone()
            .unwrap_or_else(|| approval::start(self.clone(), &mut local_workers));
        let mut cursor = (String::new(), 0i64);
        // Keep the fallback poll on its own cadence even under steady writes.
        // A permit stored during a scan causes one more pass after it ends.
        let period = Duration::from_secs(5);
        let mut poll = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = self.plan_checks.notified() => {}
                _ = poll.tick() => {}
            }
            let db = RequestDb::new(
                self.pool.clone(),
                Some(std::time::Instant::now() + Duration::from_secs(20)),
            );
            if !self.can_scan_runs(&db).await {
                continue;
            }
            let Ok(rows) = db
                .query(
                    PENDING.into(),
                    vec![Box::new(cursor.0.clone()), Box::new(cursor.1)],
                )
                .await
            else {
                continue;
            };
            for row in &rows {
                let project: String = row.get(0);
                let id: i64 = row.get(1);
                cursor = (project.clone(), id);
                let version: i64 = row.get(4);
                // Drop the request future to interrupt blocked metadata reads.
                // CLAIM still checks status and generation after evaluation.
                let mut canceled = self.signals.register_check(&project, id, version);
                let outcome = tokio::select! {
                    biased;
                    Ok(())=&mut canceled=>continue,
                    outcome=evaluate(review,&self.secret,&db,row)=>outcome,
                };
                let Some(Outcome(status, mut result)) = outcome else {
                    continue;
                };
                if version != 0 {
                    result["approvalInputVersion"] = json!(version.to_string())
                }
                let original: String = row.get(3);
                let write = db
                    .run(move |client| {
                        Box::pin(async move {
                            let tx = client.transaction().await?;
                            if tx
                                .execute(CLAIM, &[&project, &id, &version, &original])
                                .await?
                                != 1
                            {
                                return Ok(None);
                            }
                            let Some(row) = tx
                                .query_opt(
                                    FINISH,
                                    &[&project, &id, &version, &status, &result.to_string()],
                                )
                                .await?
                            else {
                                return Ok(None);
                            };
                            tx.commit().await?;
                            Ok(
                                (status == "DONE" && row.get(2)).then(|| approval::Completion {
                                    project,
                                    plan: row.get(0),
                                    version,
                                    generation: Some(row.get(1)),
                                }),
                            )
                        })
                    })
                    .await;
                match write {
                    Ok(Some(event)) => {
                        if approvals.send(event).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => eprintln!("failed to finalize plan check"),
                }
            }
            if rows.len() < 64 {
                cursor = (String::new(), 0)
            }
        }
    }
}
