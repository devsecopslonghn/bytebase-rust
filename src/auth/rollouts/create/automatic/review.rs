//! Finish reviews only when no engine evaluator or AI provider is needed.
use super::{ConnectError, RequestDb};
use serde_json::json;

pub(super) struct Review {
    pub project: String,
    pub plan: i64,
    pub issue: i64,
    pub generation: i64,
    pub expected: i64,
    pub instances: Vec<String>,
    pub replica: String,
}

const CURRENT: &str = "SELECT
 NOT EXISTS(SELECT FROM setting WHERE workspace=p.workspace AND name='AI')
 AND NOT EXISTS(SELECT FROM unnest($6::text[]) target(id)
 LEFT JOIN instance i ON i.resource_id=target.id AND i.workspace=p.workspace
 WHERE coalesce(i.metadata->>'engine','') NOT IN ('CLICKHOUSE','REDIS'))
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 JOIN issue u ON u.project=pl.project AND u.plan_id=pl.id
 JOIN plan_check_run c ON c.project=pl.project AND c.plan_id=pl.id
 WHERE pl.project=$1 AND pl.id=$2 AND u.id=$3 AND c.xmin::text::bigint=$4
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
const DONE: &str = "UPDATE review_run SET status='DONE',updated_at=now()
 WHERE project=$1 AND issue_id=$2 AND status='RUNNING' AND replica_id=$3 AND attempt=$4";
const SUPERSEDE: &str = "UPDATE issue_comment SET thread_state='RESOLVED',
 payload=jsonb_set(payload,'{reviewMetadata,superseded}','true'::jsonb)
 WHERE project=$1 AND issue_id=$2::bigint AND parent_id IS NULL
 AND payload->'reviewMetadata' IS NOT NULL AND payload->'reviewMetadata'->'superseded' IS NULL";
const RESOLVE: &str = "UPDATE issue_comment SET thread_state='RESOLVED'
 WHERE project=$1 AND issue_id=$2::bigint AND parent_id IS NULL
 AND payload->'reviewMetadata'->'superseded' IS NOT NULL AND thread_state='OPEN'";
const COMMENT: &str = "INSERT INTO issue_comment(project,issue_id,payload)
 VALUES ($1,$2::bigint,$3::text::jsonb)";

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
                tx.query(
                    "SELECT resource_id FROM issue_comment WHERE project=$1 AND issue_id=$2::bigint
                    AND parent_id IS NULL AND payload->'reviewMetadata' IS NOT NULL
                    ORDER BY resource_id FOR UPDATE",
                    &[&project, &issue],
                )
                .await?;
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
                if !current.get::<_, bool>(0) {
                    // Leave work requiring a live evaluator unclaimed.
                    tx.commit().await?;
                    return Ok(false);
                }
                let attempt: i32 = start.get(0);
                let owner: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
                    &[&project, &issue, &replica, &attempt];
                if tx.execute(CLAIM, owner).await? != 1 {
                    return Ok(false);
                }
                let n = tx.execute(SUPERSEDE, &[&project, &issue]).await?;
                tx.execute(RESOLVE, &[&project, &issue]).await?;
                if tx.execute(DONE, owner).await? != 1 {
                    return Ok(false);
                }
                let mut event = json!({});
                if attempt != 0 {
                    event["attempt"] = json!(attempt.to_string())
                }
                if n > 0 {
                    event["supersededCount"] = json!(n)
                }
                let payload = json!({"reviewRunCompletion":event}).to_string();
                tx.execute(COMMENT, &[&project, &issue, &payload]).await?;
                tx.commit().await?;
                Ok(true)
            })
        })
        .await
        .map_err(|e| ConnectError::internal(format!("failed to record rollout review: {e}")))
    }
}
