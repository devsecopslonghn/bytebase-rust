//! Manual instance discovery. As in Go, a batch resolves every target
//! before discovery, but successful writes survive a later target failure.
use super::{
    AuthService, BATCH_SYNC, Instance, READ, SYNC, catalog, convert, headers, internal,
    resource_ids, update::Target,
};
use crate::auth::wire::bytebase::v1::{
    BatchSyncInstancesRequest, BatchSyncInstancesResponse, SyncInstanceRequest,
    SyncInstanceResponse,
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::{collections::BTreeMap, time::Duration};

// A present but empty filter removes all databases from the active set.
// Decode via the store descriptor first so aliases and malformed values
// cannot turn a restricted sync into an unrestricted one.
fn allowlist(meta: &Value) -> Option<BTreeSet<&str>> {
    meta.get("syncDatabases").map(|filter| {
        filter["databases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    })
}

pub(super) enum Refresh {
    All,
    Discovered,
    Periodic,
}

impl From<bool> for Refresh {
    fn from(full: bool) -> Self {
        if full { Self::All } else { Self::Discovered }
    }
}

impl Target {
    // Creation commits before network I/O. A failed first inspection leaves
    // the newly registered instance usable for a later explicit refresh.
    pub(super) async fn after_creation(
        &self,
        service: &AuthService,
        db: &RequestDb,
        ws: &str,
        unified: bool,
        original: Instance,
    ) -> Instance {
        let full = original.sync_databases.as_option().is_none();
        if self.reconcile(service, db, ws, full.into()).await.is_err() {
            return original;
        }
        let query = format!(
            "{READ} WHERE i.workspace=$1 AND i.resource_id=$2
            AND i.project IS NOT DISTINCT FROM $3::text AND NOT i.deleted"
        );
        db.query(
            query,
            vec![
                Box::new(ws.to_owned()),
                Box::new(self.id.clone()),
                Box::new(self.owner.clone()),
            ],
        )
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|row| convert(row, unified).ok()))
        .unwrap_or(original)
    }

    pub(super) async fn reconcile(
        &self,
        service: &AuthService,
        db: &RequestDb,
        ws: &str,
        refresh_mode: Refresh,
    ) -> Result<Vec<String>, ConnectError> {
        let params = || -> crate::store::request::Parameters {
            vec![
                Box::new(ws.to_owned()),
                Box::new(self.id.clone()),
                Box::new(self.owner.clone()),
            ]
        };
        let changed = || ConnectError::not_found("instance target changed");
        let row = db
            .query_static(
                "SELECT metadata::text FROM instance WHERE workspace=$1
            AND resource_id=$2 AND project IS NOT DISTINCT FROM $3::text AND NOT deleted",
                params(),
            )
            .await
            .map_err(internal)?
            .pop()
            .ok_or_else(changed)?;
        let meta = json!(
            crate::store::metadata_json::decode("bytebase.store.Instance", row.get(0))
                .map_err(internal)?
        );
        let allowed = allowlist(&meta);
        let catalog = tokio::time::timeout(
            Duration::from_secs(900),
            catalog::discover(&meta, &service.secret, &self.id),
        )
        .await
        .map_err(|_| ConnectError::deadline_exceeded("instance sync timed out"))??;
        let mut args = params();
        args.push(Box::new(catalog.metadata.to_string()));
        db.query_static(
            "UPDATE instance SET metadata=(metadata - 'version' - 'lastSyncTime'
            - 'mysqlLowerCaseTableNames' - 'caseSensitiveDatabaseNames' - 'mysqlForeignKeyChecks'
            - 'roles') || $4::text::jsonb || jsonb_build_object('lastSyncTime',
            to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))
            WHERE workspace=$1 AND resource_id=$2 AND project IS NOT DISTINCT FROM $3::text
            AND NOT deleted RETURNING 1",
            args,
        )
        .await
        .map_err(internal)?
        .pop()
        .ok_or_else(changed)?;
        let mut existing = BTreeMap::<String, String>::new();
        for row in db
            .query_static(
                "SELECT name,project FROM db WHERE instance=$1 AND NOT deleted",
                vec![Box::new(self.id.clone())],
            )
            .await
            .map_err(internal)?
        {
            existing.insert(row.get(0), row.get(1));
        }
        let mut refresh = Vec::new();
        for name in &catalog.names {
            if allowed
                .as_ref()
                .is_some_and(|set| !set.contains(name.as_str()))
            {
                continue;
            }
            if let Some(project) = existing.remove(name) {
                if matches!(refresh_mode, Refresh::All)
                    && self.owner.as_ref().is_none_or(|p| *p == project)
                {
                    refresh.push((name, project));
                }
                continue;
            }
            // Reactivation clears deletion only. A workspace database may
            // have already been transferred out of the default project.
            let mut args = params();
            args.push(Box::new(name.clone()));
            let row = db
                .query_static(
                    "INSERT INTO db(instance,project,name,deleted)
                SELECT i.resource_id,COALESCE(i.project,(SELECT resource_id FROM project
                WHERE workspace=$1 AND resource_id IN ('default','default-'||$1)
                ORDER BY resource_id DESC LIMIT 1),'default-'||$1),$4,false
                FROM instance i WHERE i.workspace=$1 AND i.resource_id=$2
                AND i.project IS NOT DISTINCT FROM $3::text AND NOT i.deleted
                ON CONFLICT(instance,name) DO UPDATE SET deleted=false
                WHERE $3::text IS NULL OR db.project=$3 RETURNING project",
                    args,
                )
                .await
                .map_err(internal)?
                .pop()
                .ok_or_else(changed)?;
            if !matches!(refresh_mode, Refresh::Periodic) {
                refresh.push((name, row.get(0)));
            }
        }
        for (name, project) in existing {
            let mut args = params();
            args.push(Box::new(name));
            args.push(Box::new(project));
            db.query_static("UPDATE db d SET deleted=true FROM instance i
                WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3::text
                AND NOT i.deleted AND d.instance=i.resource_id AND d.name=$4 AND d.project=$5
                AND (i.project IS NULL OR i.project=d.project) RETURNING 1",args)
                .await.map_err(internal)?.pop().ok_or_else(changed)?;
        }
        for (name, project) in refresh {
            service
                .schema_syncs
                .enqueue(ws, &project, self.owner.is_some(), &self.id, name)
                .await;
        }
        Ok(catalog.names)
    }
}

impl AuthService {
    async fn sync_instances(
        &self,
        ctx: &RequestContext,
        batch: Option<&BatchSyncInstancesRequest>,
        requests: &[SyncInstanceRequest],
    ) -> Result<Vec<String>, ConnectError> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let method = if batch.is_some() { BATCH_SYNC } else { SYNC };
        let mut names = Vec::new();
        if let Some(parent) = batch.and_then(|req| req.parent.as_ref()) {
            names.push(parent.clone());
        }
        let mut targets = Vec::new();
        for req in requests {
            targets.push(Target::resolve(&db, ws, &req.name, false).await?);
            names.push(req.name.clone());
        }
        if names.is_empty() {
            return Err(ConnectError::internal(format!(
                "failed to check permission for method {method:?}, extra [], err: no resource found for IAM auth method"
            )));
        }
        let projects = self
            .authorize_project_principal(ctx, method, "bb.instances.sync", &names, &user, &claims)
            .await?;
        let parent = batch.and_then(|b| b.parent.as_deref());
        if let Some(p) = parent {
            let invalid =
                || ConnectError::invalid_argument(format!("invalid instance parent {p:?}"));
            let [id] = resource_ids(p, ["projects"]).map_err(|_| invalid())?;
            if id == "-" {
                return Err(invalid());
            }
            if id == "default" || id == format!("default-{ws}") {
                return Err(ConnectError::invalid_argument(format!(
                    "default project {p:?} cannot own instances"
                )));
            }
            if !projects
                .iter()
                .any(|project| project.id == id && !project.deleted)
            {
                return Err(ConnectError::not_found(format!("project {p:?} not found")));
            }
        }
        let mut ready = Vec::new();
        for (target, req) in targets.into_iter().zip(requests) {
            let name = &req.name;
            let target = target.ok_or_else(|| {
                ConnectError::invalid_argument(format!("invalid instance name {name:?}"))
            })?;
            if target.deleted {
                return Err(ConnectError::not_found(format!(
                    "instance {name:?} has been deleted"
                )));
            }
            if batch.is_some()
                && target
                    .owner
                    .as_ref()
                    .map(|p| format!("projects/{p}"))
                    .as_deref()
                    != parent
            {
                return Err(ConnectError::invalid_argument(format!(
                    "instance {name:?} is not in its requested collection"
                )));
            }
            ready.push((target, req.enable_full_sync));
        }
        let mut databases = Vec::new();
        for (target, full) in ready {
            databases = target
                .reconcile(self, &db, ws, full.into())
                .await
                .map_err(|err| {
                    if batch.is_some() {
                        ConnectError::internal(format!(
                            "failed to sync instance: {}",
                            err.message.unwrap_or_default()
                        ))
                    } else {
                        err
                    }
                })?;
        }
        Ok(databases)
    }

    pub(in crate::auth) async fn sync_instance(
        &self,
        ctx: RequestContext,
        req: SyncInstanceRequest,
    ) -> ServiceResult<SyncInstanceResponse> {
        let databases = self.sync_instances(&ctx, None, &[req]).await?;
        Ok(Response::new(SyncInstanceResponse {
            databases,
            ..Default::default()
        }))
    }

    pub(in crate::auth) async fn batch_sync_instances(
        &self,
        ctx: RequestContext,
        req: BatchSyncInstancesRequest,
    ) -> ServiceResult<BatchSyncInstancesResponse> {
        self.sync_instances(&ctx, Some(&req), &req.requests).await?;
        Ok(Response::new(BatchSyncInstancesResponse::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_empty_and_scoped_database_lists_are_distinct() {
        assert!(allowlist(&json!({})).is_none());
        assert_eq!(
            allowlist(&json!({"syncDatabases":{}})),
            Some(BTreeSet::new())
        );
        let raw = r#"{"sync_databases":{"databases":["a","A","a"]}}"#;
        let meta =
            json!(crate::store::metadata_json::decode("bytebase.store.Instance", raw).unwrap());
        assert_eq!(allowlist(&meta), Some(BTreeSet::from(["A", "a"])));
    }
}
