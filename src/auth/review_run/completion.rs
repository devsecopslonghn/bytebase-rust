use crate::store::request::Error;
use serde_json::json;
use tokio_postgres::Transaction;

const DONE: &str = "UPDATE review_run SET status='DONE',updated_at=now(),
 payload=jsonb_strip_nulls(jsonb_build_object('approvalInputVersion',payload->'approvalInputVersion'))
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

pub(in crate::auth) async fn lock_results(
    tx: &Transaction<'_>,
    project: &str,
    issue: i64,
) -> Result<(), Error> {
    tx.query(
        "SELECT resource_id FROM issue_comment WHERE project=$1 AND issue_id=$2::bigint
                    AND parent_id IS NULL AND payload->'reviewMetadata' IS NOT NULL
                    AND (payload->'reviewMetadata'->'superseded' IS NULL OR thread_state='OPEN')
                    ORDER BY resource_id FOR UPDATE",
        &[&project, &issue],
    )
    .await?;
    Ok(())
}

pub(in crate::auth) async fn finish_empty(
    tx: &Transaction<'_>,
    project: &str,
    issue: i64,
    replica: &str,
    attempt: i32,
) -> Result<bool, Error> {
    let owner: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
        &[&project, &issue, &replica, &attempt];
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
    Ok(true)
}
