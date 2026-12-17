use super::{
    metadata_json,
    request::{Error, RequestDb},
};

fn failure(action: &'static str) -> impl FnOnce(tokio_postgres::Error) -> Error {
    move |error| Error::Other(format!("failed to {action}: {}", Error::Database(error)))
}

pub(crate) async fn store_hash(db: &RequestDb, ws: String, hash: String) -> Result<(), Error> {
    db.run(move |client| {
        Box::pin(async move {
            let tx = client
                .transaction()
                .await
                .map_err(failure("begin transaction"))?;
            let row = tx
                .query_opt(
                    "SELECT value::text FROM setting
                     WHERE workspace=$1 AND name='WORKSPACE_PROFILE' FOR UPDATE",
                    &[&ws],
                )
                .await
                .map_err(failure("lock setting WORKSPACE_PROFILE"))?
                .ok_or_else(|| Error::Other("setting WORKSPACE_PROFILE not found".into()))?;
            let mut profile =
                metadata_json::decode("bytebase.store.WorkspaceProfileSetting", row.get(0))
                    .map_err(|e| {
                        Error::Other(format!(
                            "failed to unmarshal setting WORKSPACE_PROFILE: {e}"
                        ))
                    })?;
            profile.set_field_by_name(
                "directory_sync_token_hash",
                prost_reflect::Value::String(hash),
            );
            let payload =
                serde_json::to_string(&profile).map_err(|e| Error::Other(e.to_string()))?;
            tx.execute(
                "UPDATE setting SET value=$2::text::jsonb
                 WHERE workspace=$1 AND name='WORKSPACE_PROFILE'",
                &[&ws, &payload],
            )
            .await
            .map_err(failure("update setting WORKSPACE_PROFILE"))?;
            tx.commit().await.map_err(failure("commit transaction"))
        })
    })
    .await
}
