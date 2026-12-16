//! Post-commit approval finding for database changes.
use super::{AuthService, RequestDb, now_seconds};
use crate::store::{metadata_json, request::Error};
use serde_json::{Value, json};
mod rules;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Clone)]
pub(in crate::auth) struct Completion {
    pub project: String,
    pub plan: i64,
    pub version: i64,
    pub generation: Option<i64>,
}

// Serialize findings separately from the check scan. Never wait on the
// bounded queue with a database connection or plan lock held.
pub(super) fn start(
    service: AuthService,
    workers: &mut tokio::task::JoinSet<()>,
) -> mpsc::Sender<Completion> {
    let (send, mut receive) = mpsc::channel::<Completion>(64);
    let (rollouts, mut jobs) = mpsc::channel::<Completion>(64);
    let worker = service.clone();
    workers.spawn(async move {
        while let Some(job) = jobs.recv().await {
            if worker
                .rollout_after_check(job.project, job.plan, job.version, job.generation)
                .await
                .is_err()
            {
                eprintln!("failed to create automatic rollout");
            }
        }
    });
    workers.spawn(async move {
        while let Some(event) = receive.recv().await {
            match apply(&service, event.clone()).await {
                Ok(true) => {
                    if rollouts.send(event).await.is_err() {
                        return;
                    }
                }
                Ok(false) => {}
                Err(_) => eprintln!("failed to evaluate plan approval"),
            }
        }
    });
    send
}

async fn apply(service: &AuthService, event: Completion) -> Result<bool, Error> {
    let db = RequestDb::new(
        service.pool.clone(),
        Some(Instant::now() + Duration::from_secs(20)),
    );
    if !service.can_scan_runs(&db).await {
        return Ok(false);
    }
    let service = service.clone();
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            if evaluate(&service, &tx, event).await? {
                tx.commit().await?;
            }
            // An already-current approval needs no patch, but can still
            // unblock a rollout following successful rechecks.
            Ok(true)
        })
    })
    .await
}

const OBSERVE: &str = "SELECT i.id, (i.payload->'approval')::text AS approval,
    CASE WHEN jsonb_path_exists(pl.config,'$.specs[*].changeDatabaseConfig')
         THEN (i.payload->'labels')::text END AS labels
    FROM issue i JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
    WHERE i.project=$1 AND i.plan_id=$2 AND i.type='DATABASE_CHANGE'
    AND NOT COALESCE((i.payload->>'draft')::boolean,false)
    AND NOT (COALESCE((i.payload#>>'{approval,approvalFindingDone}')::boolean,false)
        AND COALESCE((i.payload#>>'{approval,approvalInputVersion}')::bigint,0)=$3)";

const LOCK_PLAN: &str = r#"SELECT p.workspace,pl.config::text FROM plan pl JOIN project p ON p.resource_id=pl.project
    WHERE pl.project=$1 AND pl.id=$2 AND NOT p.deleted AND NOT pl.deleted
    AND COALESCE((pl.config->>'approvalInputVersion')::bigint,0)=$3
    AND NOT (p.setting @> '{"requireIssueApproval":true}' AND pl.config @> '{"hasRollout":true}')
    FOR UPDATE OF pl"#;

async fn evaluate(
    service: &AuthService,
    tx: &tokio_postgres::Transaction<'_>,
    event: Completion,
) -> Result<bool, Error> {
    let Completion {
        project,
        plan,
        version,
        generation,
    } = event;
    let keys: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&project, &plan, &version];
    let Some(observed) = tx.query_opt(OBSERVE, keys).await? else {
        return Ok(false);
    };
    tx.query_one(
        "SELECT pg_advisory_xact_lock(1005,hashtext($1))",
        &[&format!("{project}/{plan}")],
    )
    .await?;
    // Match Go's lock order. The issue can change while we wait for
    // a concurrent edit. Preserve unrelated fields with a JSON merge.
    let Some(locked) = tx
        .query_opt(&format!("{OBSERVE} FOR UPDATE OF i"), keys)
        .await?
    else {
        return Ok(false);
    };
    let issue: i64 = locked.get(0);
    let labels = canonical(&locked)?;
    if issue != observed.get::<_, i64>(0)
        || locked.get::<_, Option<&str>>(1) != observed.get::<_, Option<&str>>(1)
        || labels != canonical(&observed)?
    {
        return Ok(false);
    }
    // A rerun can replace this generation without changing the version.
    let check = "SELECT xmin::text::bigint,
            CASE WHEN status='DONE' AND COALESCE((result->>'approvalInputVersion')::bigint,0)=$3
                 THEN (result->'results')::text END
            FROM plan_check_run WHERE project=$1 AND plan_id=$2 FOR UPDATE";
    let run = tx.query_opt(check, keys).await?;
    let current = run.as_ref().map(|r| r.get::<_, i64>(0));
    if current != generation {
        return Ok(false);
    }
    let Some(row) = tx.query_opt(LOCK_PLAN, keys).await? else {
        return Ok(false);
    };
    let workspace: &str = row.get(0);
    let mut patch = json!({"approval":{"approvalFindingDone":true},"riskLevel":"LOW"});
    if let Some(workflow) = service.approval_workflow(tx, workspace).await? {
        let config: Value =
            serde_json::from_str(row.get(1)).map_err(|_| Error::Other("invalid plan".into()))?;
        let reports: Vec<Value> = serde_json::from_str(
            run.as_ref()
                .and_then(|row| row.get::<_, Option<&str>>(1))
                .unwrap_or("[]"),
        )
        .map_err(|_| Error::Other("invalid plan check reports".into()))?;
        let template = rules::find(
            tx, workspace, &project, &config, &labels, &workflow, &reports,
        )
        .await?;
        if !template.is_null() {
            patch["approval"]["approvalTemplate"] = template;
        }
    }
    if version != 0 {
        patch["approval"]["approvalInputVersion"] = json!(version.to_string());
    }
    tx.execute(
        "UPDATE issue SET updated_at=clock_timestamp(),payload=payload || $3::text::jsonb
        WHERE project=$1 AND id=$2",
        &[&project, &issue, &patch.to_string()],
    )
    .await?;
    Ok(true)
}

fn canonical(row: &tokio_postgres::Row) -> Result<Vec<String>, Error> {
    let values: Option<Vec<String>> =
        serde_json::from_str(row.get::<_, Option<&str>>(2).unwrap_or("null"))
            .map_err(|_| Error::Other("invalid issue labels".into()))?;
    Ok(crate::auth::issues::canonical_labels(
        &values.unwrap_or_default(),
    ))
}

impl AuthService {
    /// An absent feature skips approval. Missing or invalid settings must
    /// never be interpreted as a workspace with no rules.
    pub(in crate::auth) async fn approval_workflow(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        workspace: &str,
    ) -> Result<Option<Value>, Error> {
        let settings = tx
            .query(
                "SELECT name,value::text FROM setting
        WHERE workspace=$1 AND name IN ('SYSTEM','WORKSPACE_APPROVAL') FOR SHARE",
                &[&workspace],
            )
            .await?;
        if !settings
            .iter()
            .any(|row| row.get::<_, &str>(0) == "WORKSPACE_APPROVAL")
        {
            return Err(Error::Other(
                "failed to get workspace approval setting: cannot find setting WORKSPACE_APPROVAL"
                    .into(),
            ));
        }
        let mut license = String::new();
        let mut workflow = Value::Null;
        for setting in settings {
            let system = setting.get::<_, &str>(0) == "SYSTEM";
            let kind = if system {
                "bytebase.store.SystemSetting"
            } else {
                "bytebase.store.WorkspaceApprovalSetting"
            };
            let value = metadata_json::decode(kind, setting.get(1))
                .map_err(|_| Error::Other("invalid approval settings".into()))?;
            if system {
                license = value
                    .get_field_by_name("license")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned();
            } else {
                workflow = serde_json::to_value(value)
                    .map_err(|_| Error::Other("invalid workflow".into()))?;
            }
        }
        let subscription = self.license.effective(&license, workspace, now_seconds());
        Ok(subscription
            .feature_enabled("FEATURE_APPROVAL_WORKFLOW")
            .then_some(workflow))
    }

    /// Retry synchronously. Only commit a finding for the same issue and
    /// creator the caller was authorized to act on, even after a lock wait.
    pub(in crate::auth) async fn retry_finding(
        &self,
        db: &RequestDb,
        event: Completion,
        workspace: String,
        id: i64,
        creator: String,
    ) -> Result<bool, Error> {
        let service = self.clone();
        db.run(move |client| {
            Box::pin(async move {
                let tx = client.transaction().await?;
                if !evaluate(&service, &tx, event.clone()).await? {
                    return Ok(false);
                }
                let valid = tx
                    .query_opt(
                        "SELECT 1 FROM issue i JOIN project p ON i.project=p.resource_id
                 WHERE p.workspace=$1 AND i.project=$2 AND i.id=$3 AND i.plan_id=$4
                   AND i.creator=$5 AND NOT p.deleted FOR SHARE OF p",
                        &[&workspace, &event.project, &id, &event.plan, &creator],
                    )
                    .await?
                    .is_some();
                if valid {
                    tx.commit().await?;
                }
                Ok(valid)
            })
        })
        .await
    }
}
