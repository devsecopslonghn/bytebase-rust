//! Keep all metadata references in one transaction when a principal changes email.
use crate::store::request::Error;
use tokio_postgres::Transaction;

fn database(context: &str, error: tokio_postgres::Error) -> Error {
    Error::Other(format!("{context}: {}", Error::Database(error)))
}

pub(crate) async fn rewrite(tx: &Transaction<'_>, old: &str, new: &str) -> Result<(), Error> {
    let prior = format!("users/{old}");
    let next = format!("users/{new}");
    let reference = async |stmt: &str| -> Result<(), Error> {
        tx.execute(stmt, &[&new, &old])
            .await
            .map_err(|e| database("failed to update creator/deleter references", e))?;
        Ok(())
    };
    reference("UPDATE query_history SET creator=$1 WHERE creator=$2").await?;
    for (kind, key, context) in [
        ("IAM", "bindings", "failed to update IAM policies"),
        (
            "MASKING_EXEMPTION",
            "exemptions",
            "failed to update MASKING_EXCEPTION policies",
        ),
    ] {
        // IAM projects every binding's members. Masking exemptions with no match stay untouched.
        let sql=format!("UPDATE policy SET payload=jsonb_set(payload,ARRAY['{key}'],(
            SELECT jsonb_agg(CASE WHEN $3='IAM' OR item->'members' ? $1 THEN
                jsonb_set(item,'{{members}}',COALESCE((
                    SELECT jsonb_agg(CASE WHEN member=$1 THEN $2::text ELSE member END ORDER BY idx)
                    FROM jsonb_array_elements_text(item->'members') WITH ORDINALITY AS members(member,idx)
                ),'[]'::jsonb)) ELSE item END ORDER BY pos)
            FROM jsonb_array_elements(payload->'{key}') WITH ORDINALITY AS entries(item,pos)
        )) WHERE type=$3 AND EXISTS(
            SELECT 1 FROM jsonb_array_elements(payload->'{key}') item WHERE item->'members' ? $1)");
        tx.execute(&sql, &[&prior, &next, &kind])
            .await
            .map_err(|e| database(context, e))?;
    }
    reference("UPDATE saved_query_star SET principal=$1 WHERE principal=$2").await?;
    reference("UPDATE saved_query SET creator=$1 WHERE creator=$2").await?;
    let quoted_old = serde_json::Value::String(prior.clone()).to_string();
    let quoted_new = serde_json::Value::String(next.clone()).to_string();
    tx.execute("UPDATE saved_query SET bindings=replace(bindings::text,$1,$2)::jsonb WHERE strpos(bindings::text,$1)>0",
        &[&quoted_old,&quoted_new]).await.map_err(|e|database(&format!("failed to rewrite saved query grants for {old}"),e))?;
    reference("UPDATE issue_comment SET creator=$1 WHERE creator=$2").await?;
    reference("UPDATE issue SET creator=$1 WHERE creator=$2").await?;
    tx.execute(
        "UPDATE issue SET payload=jsonb_set(payload,'{roleGrant,user}',to_jsonb($2::text))
        WHERE payload->'roleGrant'->>'user'=$1",
        &[&prior, &next],
    )
    .await
    .map_err(|e| database("failed to update issue role grant", e))?;
    rewrite_array(
        tx,
        "issue",
        "approval,approvers",
        "principal",
        &prior,
        &next,
    )
    .await
    .map_err(|e| database("failed to update issue approval approvers", e))?;
    reference("UPDATE task_run SET creator=$1 WHERE creator=$2").await?;
    // Both task paths must follow BatchSkipTasks lock order.
    tx.query("SELECT project,id FROM task WHERE payload->>'skipper'=$1 OR EXISTS(
        SELECT FROM jsonb_array_elements(payload#>'{releaseState,deletedRevisions}') note WHERE note->>'deleter'=$1)
        ORDER BY project,id FOR UPDATE",&[&old]).await.map_err(|e|database("failed to lock tasks referencing the user",e))?;
    reference("UPDATE task SET payload=jsonb_set(payload,'{skipper}',to_jsonb($1::text)) WHERE payload->>'skipper'=$2").await?;
    rewrite_array(
        tx,
        "task",
        "releaseState,deletedRevisions",
        "deleter",
        old,
        new,
    )
    .await
    .map_err(|e| database("failed to update creator/deleter references", e))?;
    for stmt in [
        "UPDATE plan SET creator=$1 WHERE creator=$2",
        "UPDATE plan SET last_plan_editor=$1 WHERE last_plan_editor=$2",
        "UPDATE access_grant SET creator=$1 WHERE creator=$2",
        "UPDATE release SET creator=$1 WHERE creator=$2",
        "UPDATE revision SET deleter=$1 WHERE deleter=$2",
    ] {
        reference(stmt).await?;
    }
    rewrite_array(tx, "user_group", "members", "member", &prior, &next)
        .await
        .map_err(|e| database("failed to update user_group memberships", e))?;
    tx.execute("UPDATE audit_log SET payload=jsonb_set(payload,'{user}',to_jsonb($2::text)) WHERE payload->>'user'=$1",
        &[&prior,&next]).await.map_err(|e|database("failed to update audit_log user references",e))?;
    Ok(())
}

async fn rewrite_array(
    tx: &Transaction<'_>,
    table: &'static str,
    path: &'static str,
    field: &'static str,
    old: &str,
    new: &str,
) -> Result<(), tokio_postgres::Error> {
    let sql=format!("UPDATE {table} SET payload=jsonb_set(payload,'{{{path}}}',(
        SELECT jsonb_agg(CASE WHEN item->>'{field}'=$1 THEN jsonb_set(item,'{{{field}}}',to_jsonb($2::text))
            ELSE item END ORDER BY pos)
        FROM jsonb_array_elements(payload#>'{{{path}}}') WITH ORDINALITY AS entries(item,pos)
    )) WHERE EXISTS(SELECT FROM jsonb_array_elements(payload#>'{{{path}}}') item WHERE item->>'{field}'=$1)");
    tx.execute(&sql, &[&old, &new]).await?;
    Ok(())
}
