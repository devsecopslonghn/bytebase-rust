//! Serialize IAM replacements using the same transaction key as Go's
//! AcquireAdvisoryXactLockWithStringKey, including when no row exists.
use super::{
    metadata_json,
    request::{Error, RequestDb},
};
use serde_json::Value;

pub(crate) enum Replacement<T, E> {
    Stale,
    Invalid(E),
    Committed {
        previous: Value,
        etag: String,
        prepared: T,
    },
}

type Validation<'a, T, E> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, E>> + Send + 'a>>;

pub(crate) async fn replace<T, E, F>(
    db: &RequestDb,
    workspace: String,
    resource: String,
    expected: String,
    payload: Value,
    validate: F,
) -> Result<Replacement<T, E>, Error>
where
    E: Send + 'static,
    T: Send + 'static,
    F: for<'a> FnOnce(Value, &'a tokio_postgres::Transaction<'_>) -> Validation<'a, T, E>
        + Send
        + 'static,
{
    db.run(move |client| {
        Box::pin(replace_on(
            client, workspace, resource, expected, payload, validate,
        ))
    })
    .await
}

async fn replace_on<T, E, F>(
    client: &mut deadpool_postgres::Object,
    workspace: String,
    resource: String,
    expected: String,
    payload: Value,
    validate: F,
) -> Result<Replacement<T, E>, Error>
where
    F: for<'a> FnOnce(Value, &'a tokio_postgres::Transaction<'_>) -> Validation<'a, T, E>,
{
    let tx = client.transaction().await?;
    let kind = if resource.starts_with("workspaces/") {
        "WORKSPACE"
    } else {
        "PROJECT"
    };
    let (previous, etag) = lock(&tx, &workspace, kind, &resource).await?;
    if !expected.is_empty() && expected != etag {
        return Ok(Replacement::Stale);
    }
    let prepared = match validate(previous.clone(), &tx).await {
        Ok(response) => response,
        Err(error) => return Ok(Replacement::Invalid(error)),
    };
    let etag = save(&tx, &workspace, kind, &resource, &payload).await?;
    tx.commit().await?;
    Ok(Replacement::Committed {
        previous,
        prepared,
        etag,
    })
}

async fn lock(
    tx: &tokio_postgres::Transaction<'_>,
    workspace: &str,
    kind: &str,
    resource: &str,
) -> Result<(Value, String), Error> {
    let key = format!("{workspace}/{kind}/{resource}");
    tx.query_one("SELECT pg_advisory_xact_lock(1008, hashtext($1))", &[&key])
        .await?;
    let row = tx.query_opt("SELECT payload::text, floor(extract(epoch FROM updated_at)*1000)::bigint
            FROM policy WHERE workspace=$1 AND resource_type=$3 AND resource=$2 AND type='IAM' FOR UPDATE",
            &[&workspace,&resource,&kind]).await?;
    let (previous, etag) = match row {
        Some(row) => {
            let previous = metadata_json::decode("bytebase.store.IamPolicy", row.get(0))
                .and_then(serde_json::to_value)
                .map_err(|e| {
                    Error::Other(format!(
                        "failed to unmarshal iam policy for {resource}: {e}"
                    ))
                })?;
            (previous, row.get::<_, i64>(1).to_string())
        }
        None => (serde_json::json!({}), String::new()),
    };
    Ok((previous, etag))
}

async fn save(
    tx: &tokio_postgres::Transaction<'_>,
    workspace: &str,
    kind: &str,
    resource: &str,
    payload: &Value,
) -> Result<String, Error> {
    let saved=tx.query_one("INSERT INTO policy(workspace,resource_type,resource,type,payload,enforce,inherit_from_parent,updated_at)
            VALUES ($1,$4,$2,'IAM',$3::text::jsonb,true,false,clock_timestamp())
            ON CONFLICT(workspace,resource_type,resource,type) DO UPDATE SET payload=excluded.payload,
            enforce=true,inherit_from_parent=false,updated_at=excluded.updated_at
            RETURNING floor(extract(epoch FROM updated_at)*1000)::bigint",
            &[&workspace,&resource,&payload.to_string(),&kind]).await?;
    Ok(saved.get::<_, i64>(0).to_string())
}

/// Read the latest policy under the same advisory lock as a full IAM replacement.
pub(crate) async fn patch_project(
    db: &RequestDb,
    workspace: String,
    resource: String,
    mutate: impl FnOnce(&mut Value) -> Result<(), Error> + Send + 'static,
) -> Result<(), Error> {
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            let (mut policy, _) = lock(&tx, &workspace, "PROJECT", &resource).await?;
            mutate(&mut policy)?;
            save(&tx, &workspace, "PROJECT", &resource, &policy).await?;
            tx.commit().await?;
            Ok(())
        })
    })
    .await
}
