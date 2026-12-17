//! Explicit database synchronization. A batch stores validated identities
//! only, then reloads the live connection settings at dispatch.
use super::{
    AuthService, Parent, RequestDb, headers, internal, resource_ids,
    update::{Target, parse},
};
use crate::auth::{
    instances::preview,
    permissions, pg_schema,
    wire::bytebase::v1::{
        BatchSyncDatabasesRequest, BatchSyncDatabasesResponse, SyncDatabaseRequest,
        SyncDatabaseResponse,
    },
};
use crate::store::schema_history::Database;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use std::{collections::BTreeSet, time::Duration};

pub(in crate::auth) const SYNC: &str = "/bytebase.v1.DatabaseService/SyncDatabase";
pub(in crate::auth) const BATCH_SYNC: &str = "/bytebase.v1.DatabaseService/BatchSyncDatabases";
const PERMISSION: &str = "bb.databases.sync";

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Job {
    workspace: String,
    owner: Option<String>,
    instance: String,
    name: String,
    project: String,
}

#[derive(Default)]
pub(in crate::auth) struct SyncQueue(tokio::sync::Mutex<BTreeSet<Job>>);

impl SyncQueue {
    pub(in crate::auth) async fn enqueue(
        &self,
        workspace: &str,
        project: &str,
        scoped: bool,
        instance: &str,
        name: &str,
    ) {
        self.0.lock().await.insert(Job {
            workspace: workspace.into(),
            owner: scoped.then(|| project.into()),
            project: project.into(),
            instance: instance.into(),
            name: name.into(),
        });
    }
}

pub(super) async fn refresh_missing(
    service: &AuthService,
    target: &crate::auth::database_target::DatabaseTarget,
) -> Result<(), ConnectError> {
    Job {
        workspace: target.access.claims.workspace_id.clone(),
        owner: target.owner.clone(),
        instance: target.instance.clone(),
        name: target.database.clone(),
        project: target.project.clone(),
    }
    .run(service, &target.db, false)
    .await
}

impl Job {
    async fn refresh(
        &self,
        service: &AuthService,
        db: &RequestDb,
        queued: bool,
    ) -> Result<(), ConnectError> {
        let row = db
            .query(
                "SELECT i.metadata::text,i.deleted,
          EXISTS(SELECT FROM db backup WHERE backup.instance=i.resource_id AND backup.name='bbdataarchive' AND NOT backup.deleted)
          FROM instance i
          JOIN db d ON d.instance=i.resource_id AND NOT d.deleted
          JOIN project p ON p.resource_id=d.project AND p.workspace=i.workspace
          WHERE i.workspace=$1 AND i.resource_id=$2 AND d.name=$3 AND d.project=$4
          AND i.project IS NOT DISTINCT FROM $5::text
          AND (NOT $6 OR (NOT i.deleted AND NOT p.deleted))"
                    .into(),
                vec![
                    Box::new(self.workspace.clone()),
                    Box::new(self.instance.clone()),
                    Box::new(self.name.clone()),
                    Box::new(self.project.clone()),
                    Box::new(self.owner.clone()),
                    Box::new(queued),
                ],
            )
            .await
            .map_err(internal)?
            .pop()
            .ok_or_else(|| ConnectError::not_found("database target changed"))?;
        let meta = serde_json::json!(
            crate::store::metadata_json::decode("bytebase.store.Instance", row.get(0))
                .map_err(internal)?
        );
        // A lazy read can resolve an archived instance. Report a missing
        // admin source first, but never dial a retired target.
        if row.get::<_, bool>(1) {
            preview::admin_source(&meta, &self.instance)?;
            return Err(ConnectError::not_found("database target changed"));
        }
        let snapshot = if meta["engine"] == "REDIS" {
            crate::auth::instances::redis::schema(
                preview::admin_source(&meta, &self.instance)?,
                &service.secret,
                &self.instance,
                &self.name,
            )
            .await?
        } else if matches!(meta["engine"].as_str(), Some("MYSQL" | "MARIADB")) {
            crate::auth::instances::mysql::read_schema_for_engine(
                meta["engine"] == "MARIADB",
                preview::admin_source(&meta, &self.instance)?,
                &service.secret,
                &self.name,
                row.get(2),
            )
            .await?
        } else {
            let mut client =
                preview::sync_client(&meta, &service.secret, &self.instance, Some(&self.name))
                    .await?;
            let snapshot = pg_schema::read(&mut client)
                .await
                .map_err(internal)?
                .ok_or_else(|| ConnectError::unimplemented("unsupported PostgreSQL schema"))?;
            drop(client);
            snapshot
        };
        let instance = self.instance.clone();
        let name = self.name.clone();
        let project = self.project.clone();
        db.run(move |conn| {
            Box::pin(async move {
                Database {
                    instance: &instance,
                    name: &name,
                    project: &project,
                }
                .project(conn, &snapshot)
                .await
            })
        })
        .await
        .map_err(internal)
    }

    async fn run(
        &self,
        service: &AuthService,
        db: &RequestDb,
        queued: bool,
    ) -> Result<(), ConnectError> {
        tokio::time::timeout(Duration::from_secs(900), self.refresh(service, db, queued))
            .await
            .map_err(|_| ConnectError::deadline_exceeded("database synchronization timed out"))?
    }

    async fn report_failure(&self, service: &AuthService, error: ConnectError) {
        let Ok(conn) = service.pool.get().await else {
            return;
        };
        let reason = error.message.unwrap_or_default();
        let _=conn.execute("UPDATE db d SET metadata=d.metadata||jsonb_build_object(
            'syncStatus','SYNC_STATUS_FAILED','syncError',$5::text,'lastSyncTime',
            to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))
            FROM instance i,project p WHERE i.resource_id=d.instance AND p.resource_id=d.project
            AND i.workspace=$1 AND d.instance=$2 AND d.name=$3 AND d.project=$4 AND p.workspace=$1
            AND NOT i.deleted AND NOT d.deleted AND NOT p.deleted AND i.project IS NOT DISTINCT FROM $6::text",
            &[&self.workspace,&self.instance,&self.name,&self.project,&reason,&self.owner]).await;
    }
}

impl AuthService {
    pub async fn run_database_syncs(self) {
        let db = RequestDb::new(self.pool.clone(), None);
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if self.schema_syncs.0.lock().await.is_empty() {
                continue;
            }
            // Leave pending requests intact while another replica is active.
            if !self.can_scan_runs(&db).await {
                continue;
            }
            let jobs = std::mem::take(&mut *self.schema_syncs.0.lock().await);
            // Bound active managed connections without holding the queue
            // mutex or a metadata pool slot while waiting for a target.
            let mut active = tokio::task::JoinSet::new();
            for job in jobs {
                if active.len() >= 2 {
                    active.join_next().await;
                }
                let service = self.clone();
                active.spawn(async move {
                    let db = RequestDb::new(service.pool.clone(), None);
                    if let Err(error) = job.run(&service, &db, true).await {
                        job.report_failure(&service, error).await;
                    }
                });
            }
            while active.join_next().await.is_some() {}
        }
    }

    async fn synchronize(
        &self,
        ctx: &RequestContext,
        parent: Option<&str>,
        names: &[String],
    ) -> Result<(), ConnectError> {
        let method = if parent.is_some() { BATCH_SYNC } else { SYNC };
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        if names.is_empty() {
            return Err(ConnectError::internal(format!(
                "failed to check permission for method {method:?}, extra [], err: no resource found for IAM auth method"
            )));
        }
        let mut resources = Vec::new();
        let mut targets = Vec::new();
        for name in names {
            let target = Target::resolve(&db, ws, name).await?;
            let resource = target
                .as_ref()
                .map(|t| format!("projects/{}", t.project))
                .unwrap_or_default();
            if !resources.contains(&resource) {
                resources.push(resource)
            }
            targets.push(target);
        }
        if let Err(err) = self
            .authorize_project_principal(ctx, method, PERMISSION, &resources, &user, &claims)
            .await
        {
            if err.code == connectrpc::ErrorCode::PermissionDenied
                && !resources.iter().any(String::is_empty)
            {
                return Err(permissions::denied_resources(
                    method, PERMISSION, &resources,
                ));
            }
            return Err(err);
        }
        // Neither sync RPC has the audit option in the pinned descriptor.
        let scope = if let Some(p) = parent {
            if resource_ids(p, ["projects"]).is_ok() {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid parent {p:?}"
                )));
            }
            Parent::resolve(&db, ws, p).await?
        } else {
            Parent::default()
        };
        let mut jobs = BTreeSet::new();
        for (name, target) in names.iter().zip(targets) {
            let (_, i, d) = parse(name)?;
            if scope.instance.is_some_and(|id| id != i) {
                return Err(ConnectError::invalid_argument(format!(
                    "database {d:?} does not belong to parent instance"
                )));
            }
            let Some(t) = target else { continue };
            if t.deleted {
                if parent.is_some() {
                    continue;
                }
                return Err(ConnectError::not_found(format!(
                    "database {name:?} not found"
                )));
            }
            jobs.insert(Job {
                workspace: ws.clone(),
                owner: t.owner,
                instance: t.instance,
                name: t.name,
                project: t.project,
            });
        }
        if parent.is_some() {
            self.schema_syncs.0.lock().await.extend(jobs);
        } else if let Some(job) = jobs.pop_first() {
            job.run(self, &db, false).await?;
        }
        Ok(())
    }

    pub(crate) async fn sync_database(
        &self,
        ctx: RequestContext,
        req: SyncDatabaseRequest,
    ) -> ServiceResult<SyncDatabaseResponse> {
        self.synchronize(&ctx, None, std::slice::from_ref(&req.name))
            .await?;
        Ok(Response::new(SyncDatabaseResponse::default()))
    }
    pub(crate) async fn batch_sync_databases(
        &self,
        ctx: RequestContext,
        req: BatchSyncDatabasesRequest,
    ) -> ServiceResult<BatchSyncDatabasesResponse> {
        self.synchronize(&ctx, Some(&req.parent), &req.names)
            .await?;
        Ok(Response::new(BatchSyncDatabasesResponse::default()))
    }
}
