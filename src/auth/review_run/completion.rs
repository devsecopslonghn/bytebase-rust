use crate::store::request::Error;
use serde_json::json;
use tokio_postgres::Transaction;

const DONE: &str = "UPDATE review_run SET status='DONE',updated_at=now(),
 payload=jsonb_strip_nulls(jsonb_build_object('approvalInputVersion',payload->'approvalInputVersion'))
 WHERE project=$1 AND issue_id=$2 AND status='RUNNING' AND replica_id=$3 AND attempt=$4";
const SUPERSEDE: &str = "UPDATE issue_comment SET thread_state='RESOLVED',
 payload=jsonb_set(payload,'{reviewMetadata,superseded}','true'::jsonb)
 WHERE project=$1 AND issue_id=$2::bigint AND parent_id IS NULL
 AND payload->'reviewMetadata' IS NOT NULL AND payload->'reviewMetadata'->'superseded' IS NULL
 AND COALESCE(payload#>>'{reviewMetadata,fingerprint}','') <> ALL($3::text[])";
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

// Keep the thread identity, original attempt, replies and edit timestamp.
// A higher priority invalidates a previous resolution.
const REFRESH: &str = "WITH incoming AS (SELECT item->'reviewMetadata' meta,
 item->'comment' message,item->'statementAnchor' anchor FROM jsonb_array_elements($3::text::jsonb) item)
 UPDATE issue_comment SET
 thread_state=CASE WHEN thread_state='RESOLVED' AND
    COALESCE(array_position(ARRAY['P0','P1','P2'],meta->>'priority'),4) <
    COALESCE(array_position(ARRAY['P0','P1','P2'],payload#>>'{reviewMetadata,priority}'),4)
    THEN 'OPEN' ELSE thread_state END,
 payload=payload || jsonb_build_object('comment',message,'statementAnchor',anchor,
    'reviewMetadata',((payload->'reviewMetadata')-'targets'-'priority'-'title') ||
       jsonb_strip_nulls(jsonb_build_object('priority',meta->'priority','targets',meta->'targets','title',meta->'title')))
 FROM incoming
 WHERE project=$1 AND issue_id=$2::bigint AND parent_id IS NULL
 AND payload#>'{reviewMetadata,superseded}' IS NULL
 AND payload#>>'{reviewMetadata,fingerprint}'=meta->>'fingerprint'
 AND (payload->'comment',payload->'statementAnchor',payload#>'{reviewMetadata,priority}',
      payload#>'{reviewMetadata,targets}',payload#>'{reviewMetadata,title}') IS DISTINCT FROM
     (message,anchor,meta->'priority',meta->'targets',meta->'title')";

const POST: &str = "INSERT INTO issue_comment(project,issue_id,payload,thread_state,created_at,updated_at)
 SELECT $1,$2::bigint,item,'OPEN',now()+ord*interval '1 microsecond',now()+ord*interval '1 microsecond'
 FROM jsonb_array_elements($3::text::jsonb) WITH ORDINALITY AS results(item,ord)
 WHERE NOT EXISTS (SELECT FROM issue_comment
    WHERE project=$1 AND issue_id=$2::bigint AND parent_id IS NULL
    AND payload#>'{reviewMetadata,superseded}' IS NULL
    AND payload#>>'{reviewMetadata,fingerprint}'=item#>>'{reviewMetadata,fingerprint}')";

pub(in crate::auth) async fn finish(
    tx: &Transaction<'_>,
    project: &str,
    issue: i64,
    replica: &str,
    attempt: i32,
    mut findings: Vec<serde_json::Value>,
) -> Result<bool, Error> {
    let owner: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
        &[&project, &issue, &replica, &attempt];
    let mut fingerprints = Vec::with_capacity(findings.len());
    for item in &mut findings {
        let meta = &mut item["reviewMetadata"];
        if attempt != 0 {
            meta["attempt"] = json!(attempt.to_string());
        }
        let Some(key) = meta["fingerprint"].as_str().filter(|key| !key.is_empty()) else {
            return Err(Error::Other("missing review fingerprint".into()));
        };
        if fingerprints.contains(&key) {
            return Err(Error::Other("duplicate review fingerprint".into()));
        }
        fingerprints.push(key);
    }
    let n = tx
        .execute(SUPERSEDE, &[&project, &issue, &fingerprints])
        .await?;
    tx.execute(RESOLVE, &[&project, &issue]).await?;
    let results = (!findings.is_empty()).then(|| json!(findings).to_string());
    if let Some(data) = &results {
        tx.execute(REFRESH, &[&project, &issue, data]).await?;
    }
    if tx.execute(DONE, owner).await? != 1 {
        return Ok(false);
    }
    let mut event = json!({});
    if let Some(data) = results {
        let posted = tx.execute(POST, &[&project, &issue, &data]).await?;
        let kept = findings.len() as u64 - posted;
        if posted > 0 {
            event["postedCount"] = json!(posted)
        }
        if kept > 0 {
            event["keptCount"] = json!(kept)
        }
    }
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
