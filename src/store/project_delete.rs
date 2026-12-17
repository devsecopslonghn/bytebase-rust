//! Physical deletion follows the Go store's deepest-child-first order.
//! Project IDs are globally unique. The final workspace and archived guard
//! must return every requested ID or the entire transaction rolls back.
use super::request::{Error, RequestDb};

pub(crate) async fn archive(db: &RequestDb, ws: &str, ids: Vec<String>) -> Result<(), Error> {
    if !ids.is_empty() {
        db.query(
            "UPDATE project SET deleted=TRUE WHERE workspace=$1 AND resource_id=ANY($2)".into(),
            vec![Box::new(ws.to_string()), Box::new(ids)],
        )
        .await?;
    }
    Ok(())
}

const PRINCIPALS: &str = "SELECT email FROM service_account WHERE workspace=$2 AND project=ANY($1)
                       UNION ALL SELECT email FROM workload_identity WHERE workspace=$2 AND project=ANY($1)";

pub(crate) async fn purge(db: &RequestDb, ws: String, ids: Vec<String>) -> Result<(), Error> {
    if ids.is_empty() {
        return Ok(());
    }
    db.run(move |client| Box::pin(purge_on(client, ws, ids)))
        .await
}

async fn purge_on(
    client: &mut deadpool_postgres::Object,
    ws: String,
    ids: Vec<String>,
) -> Result<(), Error> {
    let joined = ids.join(", ");
    let resources: Vec<_> = ids.iter().map(|id| format!("projects/{id}")).collect();

    let preferred = format!("default-{ws}");
    let default=client.query_opt("SELECT resource_id FROM project WHERE workspace=$1 AND resource_id IN ($2,'default') ORDER BY resource_id=$2 DESC LIMIT 1",&[&ws,&preferred])
            .await.map_err(|e|Error::Other(format!("failed to get default project ID: {}",Error::Database(e))))?
            .map_or(preferred,|row|row.get(0));
    let tx = client.transaction().await.map_err(|e| {
        Error::Other(format!(
            "failed to begin transaction: {}",
            Error::Database(e)
        ))
    })?;
    let failed = |operation: &str, e| {
        Error::Other(format!(
            "failed to {operation} {joined}: {}",
            Error::Database(e)
        ))
    };
    // Managed samples need external cleanup before removal of metadata.
    if tx.query_opt("SELECT 1 FROM sample_instance_setup WHERE workspace=$1 AND deleted_at IS NULL
            AND (COALESCE(payload->>'projectId',payload->>'project_id')=ANY($2) OR EXISTS (SELECT FROM jsonb_array_elements(payload->'instances') i WHERE COALESCE(i->>'projectId',i->>'project_id')=ANY($2))) FOR UPDATE",&[&ws,&ids]).await?.is_some(){
            return Err(Error::Other("managed sample cleanup unavailable".into()))
        }
    tx.execute("DELETE FROM query_history WHERE project=ANY($1)", &[&ids])
        .await
        .map_err(|e| failed("delete query_history for projects", e))?;
    tx.execute(
        "DELETE FROM policy WHERE workspace=$1 AND resource_type='PROJECT' AND resource=ANY($2)",
        &[&ws, &resources],
    )
    .await
    .map_err(|e| failed("delete policy for projects", e))?;
    let stars=format!("WITH owners AS ({PRINCIPALS}) DELETE FROM saved_query_star
            WHERE principal IN (SELECT email FROM owners)
            OR saved_query IN (SELECT resource_id FROM saved_query WHERE creator IN (SELECT email FROM owners))");
    tx.execute(&stars, &[&ids, &ws])
        .await
        .map_err(|e| failed("delete saved_query_star for projects", e))?;
    tx.execute(
        &format!("DELETE FROM saved_query WHERE creator IN ({PRINCIPALS})"),
        &[&ids, &ws],
    )
    .await
    .map_err(|e| failed("delete saved queries for project principals", e))?;
    tx.execute(
        "UPDATE saved_query SET project=$1 WHERE project=ANY($2)",
        &[&default, &ids],
    )
    .await
    .map_err(|e| failed("update saved queries for projects", e))?;
    for table in [
        "issue_comment",
        "review_run",
        "issue",
        "plan_webhook_delivery",
        "plan_check_run",
        "task_run_log",
        "task_run",
        "task",
        "plan",
        "access_grant",
        "release",
        "db_group",
    ] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE project=ANY($1)"),
            &[&ids],
        )
        .await
        .map_err(|e| failed(&format!("delete {table} for projects"), e))?;
    }
    for table in ["changelog", "sync_history", "revision", "db_schema", "db"] {
        if table == "revision" {
            tx.execute(
                &format!("UPDATE revision SET deleter=NULL WHERE deleter IN ({PRINCIPALS})"),
                &[&ids, &ws],
            )
            .await
            .map_err(|e| failed("delete revision deleter for projects", e))?;
        }
        let sql = format!(
            "DELETE FROM {table} WHERE instance IN (SELECT resource_id FROM instance WHERE project=ANY($1))"
        );
        let label = if table == "db" { "database" } else { table };
        tx.execute(&sql, &[&ids])
            .await
            .map_err(|e| failed(&format!("delete {label} for projects"), e))?;
    }
    tx.execute(
        "UPDATE db SET project=$1 FROM instance WHERE db.instance=instance.resource_id
            AND db.project=ANY($2) AND instance.project IS NULL",
        &[&default, &ids],
    )
    .await
    .map_err(|e| {
        failed(
            "move workspace databases to default project for projects",
            e,
        )
    })?;
    for table in ["sheet_blob_ref", "project_webhook"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE project=ANY($1)"),
            &[&ids],
        )
        .await
        .map_err(|e| failed(&format!("delete {table} for projects"), e))?;
    }
    for (table, label) in [
        ("service_account", "service accounts"),
        ("workload_identity", "workload identities"),
    ] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE project=ANY($1) AND workspace=$2"),
            &[&ids, &ws],
        )
        .await
        .map_err(|e| failed(&format!("delete {label} for projects"), e))?;
    }
    tx.execute("DELETE FROM instance WHERE project=ANY($1)", &[&ids])
        .await
        .map_err(|e| failed("delete project instances for projects", e))?;
    let rows=tx.query("DELETE FROM project WHERE workspace=$1 AND resource_id=ANY($2) AND deleted RETURNING resource_id",&[&ws,&ids]).await
            .map_err(|e|failed("delete projects",e))?;
    let deleted: std::collections::HashSet<&str> = rows.iter().map(|row| row.get(0)).collect();
    if let Some(id) = ids.iter().find(|id| !deleted.contains(id.as_str())) {
        return Err(Error::Other(format!(
            "project {id} not found or not marked as deleted"
        )));
    }
    tx.commit().await.map_err(|e| {
        Error::Other(format!(
            "failed to commit transaction: {}",
            Error::Database(e)
        ))
    })
}
