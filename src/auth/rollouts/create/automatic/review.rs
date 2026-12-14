//! Enqueue a review before the worker attempts to write its results.
use super::{ConnectError, RequestDb};
use crate::auth::review_run::completion;

pub(super) struct Review {
    pub project: String,
    pub plan: i64,
    pub issue: i64,
    pub generation: Option<i64>,
    pub expected: i64,
    pub instances: Vec<String>,
    pub replica: String,
}

// The worker can resolve direct targets. Retain the existing inline
// path for already expanded groups and directive sheets it skips.
const INLINE: &str = "SELECT EXISTS(
 SELECT FROM plan pl CROSS JOIN LATERAL jsonb_array_elements(pl.config->'specs') spec
 WHERE pl.project=$1 AND pl.id=$2 AND (
 EXISTS(SELECT FROM jsonb_array_elements_text(spec#>'{changeDatabaseConfig,targets}') t(name)
    WHERE name LIKE 'projects/%/databaseGroups/%')
 OR EXISTS(SELECT FROM sheet_blob b WHERE b.sha256=CASE
    WHEN spec#>>'{changeDatabaseConfig,sheetSha256}' ~ '^[0-9a-fA-F]{64}$'
    THEN decode(spec#>>'{changeDatabaseConfig,sheetSha256}','hex') END
    AND position('gh-ost' in lower(b.content))>0)))";
const CURRENT: &str = "SELECT
 NOT EXISTS(SELECT FROM setting WHERE workspace=p.workspace AND name='AI')
 AND NOT EXISTS(SELECT FROM unnest($6::text[]) target(id)
 LEFT JOIN instance i ON i.resource_id=target.id AND i.workspace=p.workspace
 WHERE coalesce(i.metadata->>'engine','') NOT IN ('CLICKHOUSE','REDIS'))
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 JOIN issue u ON u.project=pl.project AND u.plan_id=pl.id
 LEFT JOIN plan_check_run c ON c.project=pl.project AND c.plan_id=pl.id
 WHERE pl.project=$1 AND pl.id=$2 AND u.id=$3 AND c.xmin::text::bigint IS NOT DISTINCT FROM $4
 AND COALESCE((pl.config->>'approvalInputVersion')::bigint,0)=$5
 AND NOT p.deleted AND NOT pl.deleted AND u.status<>'CANCELED'
 AND NOT COALESCE((u.payload->>'draft')::bool,false)
 AND NOT COALESCE((pl.config->>'hasRollout')::bool,false)
 FOR SHARE OF pl";
const START: &str = "INSERT INTO review_run(project,issue_id,status,payload)
 SELECT $1,$2,'AVAILABLE',jsonb_strip_nulls(jsonb_build_object('approvalInputVersion',config->'approvalInputVersion'))
 FROM plan WHERE project=$1 AND id=$3
 ON CONFLICT(project,issue_id) DO UPDATE SET attempt=review_run.attempt+1,
 created_at=now(),updated_at=now(),replica_id=NULL,status='AVAILABLE',payload=excluded.payload
 WHERE COALESCE((review_run.payload->>'approvalInputVersion')::bigint,0)<>$4
 RETURNING attempt";
const CLAIM: &str = "UPDATE review_run SET status='RUNNING',replica_id=$3,updated_at=now()
 WHERE project=$1 AND issue_id=$2 AND status='AVAILABLE' AND attempt=$4";
impl Review {
    pub(super) async fn complete(self, db: &RequestDb) -> Result<bool, ConnectError> {
        db.run(move |client| {
            Box::pin(async move {
                let Self {
                    project,
                    plan,
                    issue,
                    generation,
                    expected,
                    instances,
                    replica,
                } = self;
                let tx = client.transaction().await?;
                tx.query_one(
                    "SELECT pg_advisory_xact_lock(1005,hashtext($1))",
                    &[&format!("{project}/{plan}")],
                )
                .await?;
                let inline: bool = tx.query_one(INLINE, &[&project, &plan]).await?.get(0);
                if inline {
                    completion::lock_results(&tx, &project, issue).await?;
                }
                let Some(start) = tx
                    .query_opt(START, &[&project, &issue, &plan, &expected])
                    .await?
                else {
                    return Ok(false);
                };
                tx.query(
                    "SELECT 1 FROM issue WHERE project=$1 AND id=$2 FOR SHARE",
                    &[&project, &issue],
                )
                .await?;
                tx.query(
                    "SELECT 1 FROM plan_check_run WHERE project=$1 AND plan_id=$2 FOR SHARE",
                    &[&project, &plan],
                )
                .await?;
                let Some(current) = tx
                    .query_opt(
                        CURRENT,
                        &[&project, &plan, &issue, &generation, &expected, &instances],
                    )
                    .await?
                else {
                    return Ok(false);
                };
                if !inline || !current.get::<_, bool>(0) {
                    // Persist AVAILABLE separately. A failed completion must
                    // not restore the previous generation's DONE result.
                    tx.commit().await?;
                    return Ok(false);
                }
                let attempt: i32 = start.get(0);
                let owner: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
                    &[&project, &issue, &replica, &attempt];
                if tx.execute(CLAIM, owner).await? != 1 {
                    // A deferred claim still leaves the replacement queued.
                    tx.commit().await?;
                    return Ok(false);
                }
                if !completion::finish(&tx, &project, issue, &replica, attempt, Vec::new()).await? {
                    return Ok(false);
                }
                tx.commit().await?;
                Ok(true)
            })
        })
        .await
        .map_err(|e| ConnectError::internal(format!("failed to record rollout review: {e}")))
    }
}
