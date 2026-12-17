//! Bounded PostgreSQL, MySQL, MariaDB and Redis execution for backed, project-scoped migration sheets.
mod backup;
mod baseline;
mod create;
mod declarative;
mod execute;
mod mysql;
mod redis;
mod release;
use crate::auth::signals;

use super::{AuthService, Duration, Error, Instant, RequestDb, ha};
use crate::auth::{instances::preview, rollouts::runs::skip};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{oneshot, watch},
    task::JoinSet,
};
use tokio_postgres::{Client, Config, NoTls, Row};

// Use the same transport as the managed session for both API cancellation
// and process shutdown. PostgreSQL accepts the request on a new connection.
async fn cancel_target(
    token: tokio_postgres::CancelToken,
    tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
) -> Result<(), tokio_postgres::Error> {
    match tls {
        Some(secure) => token.cancel_query(secure).await,
        None => token.cancel_query(NoTls).await,
    }
}

// Lock only the attempt. Never hold a metadata transaction over target I/O.
const NEXT:&str="SELECT r.project,r.id,t.plan_id,t.id,t.instance,t.db_name,t.environment,
 b.content,b.sha256,i.metadata::text,COALESCE(
 p.setting#>>'{executionRetryPolicy,maximumRetries}',p.setting#>>'{execution_retry_policy,maximum_retries}',
 p.setting#>>'{executionRetryPolicy,maximum_retries}',p.setting#>>'{execution_retry_policy,maximumRetries}','0'),
 COALESCE(t.payload->'enablePriorBackup',t.payload->'enable_prior_backup','false')::text,
 COALESCE(r.payload->'skipPriorBackup',r.payload->'skip_prior_backup','false')::text, i.project IS NOT NULL,
 t.type='DATABASE_MIGRATE' AND NOT EXISTS(SELECT FROM changelog c WHERE c.instance=d.instance AND c.db_name=d.name),
 ARRAY[r.xmin::text,t.xmin::text,p.xmin::text,pl.xmin::text,i.xmin::text,COALESCE(d.xmin::text,''),COALESCE(b.xmin::text,''),COALESCE(v.xmin::text,'')],
 COALESCE(t.payload->>'release',''),v.payload::text,p.workspace,t.type,
 CASE WHEN t.type='DATABASE_CREATE' THEN pl.config::text END, i.environment,
 t.payload->>'specId', v.payload->>'type',
 COALESCE(p.setting->'postgresDatabaseTenantMode',p.setting->'postgres_database_tenant_mode','false'::jsonb)::text
 FROM task_run r JOIN task t ON t.project=r.project AND t.id=r.task_id
 JOIN project p ON p.resource_id=r.project AND NOT p.deleted
 JOIN plan pl ON pl.project=t.project AND pl.id=t.plan_id AND NOT pl.deleted
 JOIN instance i ON i.resource_id=t.instance AND i.workspace=p.workspace AND NOT i.deleted
 LEFT JOIN db d ON d.instance=t.instance AND d.name=t.db_name AND d.project=t.project AND NOT d.deleted
 LEFT JOIN sheet_blob_ref ref ON ref.project=t.project AND ref.sha256=CASE
 WHEN t.payload->>'sheetSha256' ~ '^[A-Fa-f0-9]{64}$' THEN decode(t.payload->>'sheetSha256','hex') END
 LEFT JOIN sheet_blob b ON b.sha256=ref.sha256
 LEFT JOIN release v ON v.project=t.project AND NOT v.deleted
    AND t.payload->>'release'='projects/'||t.project||'/releases/'||v.release_id
 WHERE r.status='AVAILABLE' AND (i.metadata->>'engine' IN ('POSTGRES','MYSQL','MARIADB')
   OR (i.metadata->>'engine'='REDIS' AND t.type='DATABASE_MIGRATE' AND (NOT t.payload ? 'release' OR v.payload->>'type'='VERSIONED')))
 AND ((t.type='DATABASE_MIGRATE' AND d.instance IS NOT NULL AND t.environment=COALESCE(d.environment,i.environment))
   OR (t.type='DATABASE_CREATE' AND t.db_name IS NOT NULL AND t.environment IS NOT NULL
       AND octet_length(pl.config::text)<=32768 AND NOT t.payload ? 'release'
       AND octet_length(b.content) BETWEEN 1 AND 8192))
 AND (i.project IS NULL OR i.project=t.project)
 AND NOT (t.payload ? 'enablePriorBackup' AND t.payload ? 'enable_prior_backup')
 AND NOT (r.payload ? 'skipPriorBackup' AND r.payload ? 'skip_prior_backup')
 AND NOT (p.setting ? 'postgresDatabaseTenantMode' AND p.setting ? 'postgres_database_tenant_mode')
 AND (r.project,r.id)>($1::text,$2::bigint)
 AND ((COALESCE(t.payload->>'release','')='' AND octet_length(b.content) BETWEEN 1 AND 8192)
   OR ((v.payload->>'type'='VERSIONED' OR
         (v.payload->>'type'='DECLARATIVE' AND i.metadata->>'engine'='POSTGRES'))
       AND NOT t.payload ?| ARRAY['sheetSha256','sheet_sha256']
       AND v.release_id ~ '^[a-zA-Z0-9_-]+$' AND octet_length(v.payload::text)<=32768
       AND (SELECT count(*) FROM release other WHERE other.project=v.project
         AND other.release_id=v.release_id AND NOT other.deleted)=1))
 ORDER BY r.project,r.id LIMIT 32 FOR UPDATE OF r SKIP LOCKED";
const CLAIM: &str =
    "UPDATE task_run SET status='RUNNING',replica_id=$3,started_at=now(),updated_at=now()
 WHERE project=$1 AND id=$2 AND status='AVAILABLE'";

enum Work {
    Create(create::Database),
    Mysql(mysql::Script),
    Redis(redis::Script),
    Single(execute::Script),
    Versioned(release::Release),
    Declarative(declarative::Change),
}

impl Work {
    fn is_redis(&self) -> bool {
        matches!(self, Self::Redis(_)) || matches!(self,Self::Versioned(r) if r.is_redis())
    }
}

struct Attempt {
    stopping: watch::Receiver<bool>,
    schema_syncs: std::sync::Arc<crate::auth::database::SyncQueue>,
    workspace: String,
    scoped: bool,
    project: String,
    id: i64,
    plan: i64,
    task: i64,
    instance: String,
    database: String,
    environment: String,
    replica: String,
    work: Work,
    source: Value,
    maria: bool,
    tenant: bool,
    config: Option<Config>,
    retries: u32,
    prior_backup: backup::Plan,
}

impl Attempt {
    async fn parse(
        row: Row,
        service: &AuthService,
        stopping: &watch::Receiver<bool>,
        tx: &tokio_postgres::Transaction<'_>,
    ) -> Option<Self> {
        let retries = row.get::<_, &str>(10).parse::<i32>().ok()?.max(0) as u32;
        let meta: Value = serde_json::from_str(row.get(9)).ok()?;
        let maria = meta["engine"] == "MARIADB";
        let (work, prior_backup) = if row.get::<_, &str>(19) == "DATABASE_CREATE" {
            (
                Work::Create(create::Database::parse(&row, &meta)?),
                backup::Plan::Disabled,
            )
        } else if row.get::<_, Option<&str>>(23) == Some("DECLARATIVE") {
            (
                Work::Declarative(declarative::Change::load(tx, &row).await?),
                backup::Plan::Disabled,
            )
        } else if !row.get::<_, &str>(16).is_empty() {
            if meta["engine"] != "POSTGRES" {
                row.get::<_, &str>(11).parse::<bool>().ok()?;
                row.get::<_, &str>(12).parse::<bool>().ok()?;
            }
            // Go dispatches versioned releases before standard sheet backup.
            // Each file records a revision, regardless of the task backup flag.
            let engine = match meta["engine"].as_str()? {
                "POSTGRES" => release::Engine::Postgres,
                "MYSQL" | "MARIADB" => release::Engine::Mysql,
                "REDIS" => release::Engine::Redis,
                _ => return None,
            };
            let release = release::Release::load(tx, &row, retries, engine).await?;
            (Work::Versioned(release), backup::Plan::Disabled)
        } else if meta["engine"] == "REDIS" {
            let sql: &str = row.get(7);
            if Sha256::digest(sql.as_bytes())[..] != *row.get::<_, &[u8]>(8) {
                return None;
            }
            let backup = row.get::<_, &str>(11).parse::<bool>().ok()?
                && !row.get::<_, &str>(12).parse::<bool>().ok()?;
            (
                Work::Redis(redis::Script::parse(sql, backup)?),
                backup::Plan::Disabled,
            )
        } else if maria || meta["engine"] == "MYSQL" {
            let backup = row.get::<_, &str>(11).parse::<bool>().ok()?
                && !row.get::<_, &str>(12).parse::<bool>().ok()?;
            let sql: &str = row.get(7);
            if Sha256::digest(sql.as_bytes())[..] != *row.get::<_, &[u8]>(8) {
                return None;
            }
            let script = mysql::Script::parse(sql)?;
            let plan = if backup {
                script.backup_plan(row.get(5))?
            } else {
                backup::Plan::Disabled
            };
            (Work::Mysql(script), plan)
        } else {
            let script: String = row.get(7);
            if Sha256::digest(script.as_bytes())[..] != *row.get::<_, &[u8]>(8) {
                return None;
            }
            let script = execute::Script::parse(&script)?;
            let enabled = row.get::<_, &str>(11).parse::<bool>().ok()?;
            let skip = row.get::<_, &str>(12).parse::<bool>().ok()?;
            let prior_backup = if !enabled || skip {
                backup::Plan::Disabled
            } else if script.changes_schema {
                // DDL mixed with prior backup needs a separate archive plan.
                return None;
            } else if script.inserts_only() {
                backup::Plan::NoRows
            } else {
                backup::Plan::copy(&script, row.get(13))?
            };
            if !script.can_execute(retries) {
                return None;
            }
            (Work::Single(script), prior_backup)
        };
        let source = meta["dataSources"]
            .as_array()?
            .iter()
            .find(|s| s["type"] == "ADMIN")?
            .clone();
        // Provisioning connects to the maintenance database as the login.
        // Only migrations switch to the owner of the managed database.
        let tenant = meta["engine"] == "POSTGRES"
            && !matches!(work, Work::Create(_))
            && row.get::<_, &str>(24).parse::<bool>().ok()?;
        let database: String = row.get(5);
        let id: i64 = row.get(1);
        let config = if work.is_redis() {
            None
        } else if matches!(meta["engine"].as_str(), Some("MYSQL" | "MARIADB")) {
            if !matches!(work, Work::Create(_) | Work::Mysql(_) | Work::Versioned(_)) {
                return None;
            }
            crate::auth::instances::mysql::options(&source, &service.secret).ok()?;
            None
        } else {
            let mut config = preview::connection(&source, &service.secret).ok()?;
            if !matches!(work, Work::Create(_)) {
                config.dbname(&database);
            }
            config.application_name(format!("bytebase-taskrun-{id}"));
            Some(config)
        };
        Some(Self {
            stopping: stopping.clone(),
            schema_syncs: service.schema_syncs.clone(),
            workspace: row.get(18),
            scoped: row.get(13),
            retries,
            prior_backup,
            project: row.get(0),
            id,
            plan: row.get(2),
            task: row.get(3),
            instance: row.get(4),
            database,
            environment: row.get(6),
            replica: service.replica_id.to_string(),
            work,
            source,
            maria,
            tenant,
            config,
        })
    }

    async fn owned(&self, db: &Client) -> Result<bool, Error> {
        Ok(db.query_opt("SELECT 1 FROM task_run WHERE project=$1 AND id=$2 AND replica_id=$3 AND status='RUNNING'",
            &[&self.project,&self.id,&self.replica]).await?.is_some())
    }

    async fn log(&self, db: &Client, mut event: Value) -> Result<(), Error> {
        event["replicaId"] = json!(self.replica);
        db.execute(
            "INSERT INTO task_run_log(project,task_run_id,payload) VALUES ($1,$2::bigint,$3::text::jsonb)",
            &[&self.project, &self.id, &event.to_string()],
        )
        .await?;
        Ok(())
    }

    fn task_run(&self) -> String {
        format!(
            "projects/{}/plans/{}/rollout/stages/{}/tasks/{}/taskRuns/{}",
            self.project, self.plan, self.environment, self.task, self.id
        )
    }
    async fn history(&self, db: &Client) -> Result<String, Error> {
        let payload = json!({"taskRun":self.task_run(),"gitCommit":option_env!("BYTEBASE_GIT_COMMIT").unwrap_or("unknown")});
        Ok(db.query_one("INSERT INTO changelog(instance,db_name,status,payload) VALUES($1,$2,'PENDING',$3::text::jsonb) RETURNING resource_id",
            &[&self.instance,&self.database,&payload.to_string()]).await?.get(0))
    }

    async fn finish(
        &self,
        service: &AuthService,
        db: &Client,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        let (status, payload) = match result {
            Ok(())
                if matches!(
                    self.prior_backup,
                    backup::Plan::Copy { .. } | backup::Plan::MysqlRows { .. }
                ) =>
            {
                ("DONE", json!({"hasPriorBackup":true}))
            }
            Ok(()) => ("DONE", json!({})),
            Err(Error::Cancelled) => ("CANCELED", json!({})),
            Err(err) => ("FAILED", json!({"detail":err.to_string()})),
        };
        if db
            .execute(
                "UPDATE task_run SET status=$4,result=$5::text::jsonb,updated_at=now()
            WHERE project=$1 AND id=$2 AND replica_id=$3 AND status='RUNNING'",
                &[
                    &self.project,
                    &self.id,
                    &self.replica,
                    &status,
                    &payload.to_string(),
                ],
            )
            .await?
            != 1
        {
            return Ok(());
        }
        let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&self.project, &self.plan];
        if status == "FAILED" && db.execute(ha::CLAIM, params).await? == 1 {
            service.rollout_notification(&self.project, self.plan, Some(&self.environment));
        }
        if status == "DONE" && db.query_opt(skip::CLAIM, params).await?.is_some() {
            service.rollout_notification(&self.project, self.plan, None);
            db.execute(skip::RESOLVE, params).await?;
        }
        Ok(())
    }
}

impl AuthService {
    pub async fn run_postgres_tasks(self, stopping: watch::Receiver<bool>) {
        let signals = self.signals.clone();
        tokio::select! {
            _ = signals.listen(&self.pool) => {},
            _ = self.dispatch_postgres(&signals, &stopping) => {},
        }
    }

    async fn dispatch_postgres(
        &self,
        signals: &signals::Signals,
        stopping: &watch::Receiver<bool>,
    ) {
        let mut poll = tokio::time::interval(Duration::from_secs(5));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Resume beyond an unsupported page so eligible work cannot starve.
        let mut cursor = (String::new(), 0_i64);
        // Bound attempt metadata and managed sessions per replica. The
        // pending scheduler still controls the plan's admission limit.
        const CAPACITY: usize = 2;
        let mut running = JoinSet::new();
        loop {
            tokio::select! {
                _ = poll.tick() => {},
                _ = self.postgres_tasks.notified(), if running.len() < CAPACITY => {},
                Some(result) = running.join_next(), if !running.is_empty() => {
                    if !matches!(result, Ok(Ok(()))) {
                        eprintln!("PostgreSQL worker failed to finish an attempt");
                    }
                }
            }
            if running.len() >= CAPACITY {
                continue;
            }
            let check = RequestDb::new(
                self.pool.clone(),
                Some(Instant::now() + Duration::from_secs(5)),
            );
            let Ok(rows) = check
                .query(
                    "SELECT 1 FROM task_run WHERE status='AVAILABLE' LIMIT 1".into(),
                    vec![],
                )
                .await
            else {
                continue;
            };
            if rows.is_empty() || !self.can_scan_runs(&check).await {
                continue;
            }
            while running.len() < CAPACITY {
                match self
                    .postgres_once(signals, stopping, &mut cursor, &mut running)
                    .await
                {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(_) => {
                        eprintln!("PostgreSQL task worker could not claim an attempt");
                        break;
                    }
                }
            }
        }
    }

    async fn postgres_once(
        &self,
        signals: &signals::Signals,
        stopping: &watch::Receiver<bool>,
        cursor: &mut (String, i64),
        running: &mut JoinSet<Result<(), Error>>,
    ) -> Result<bool, Error> {
        let (mut db, conn) = self
            .pool
            .connection()
            .map_err(|e| Error::Other(e.to_owned()))?
            .connect()
            .await?;
        tokio::spawn(conn);
        let mut tx = db.transaction().await?;
        let previous = cursor.clone();
        let rows = tx.query(NEXT, &[&cursor.0, &cursor.1]).await?;
        let full_page = rows.len() == 32;
        let page_len = rows.len();
        let mut next = None;
        for (index, row) in rows.into_iter().enumerate() {
            *cursor = (row.get(0), row.get(1));
            let needs_baseline: bool = row.get(14);
            let versions: Vec<String> = row.get(15);
            if let Some(job) = Attempt::parse(row, self, stopping, &tx).await {
                next = Some((
                    job,
                    index + 1 < page_len || full_page,
                    needs_baseline,
                    versions,
                ));
                break;
            }
        }
        let Some((mut job, more, needs_baseline, versions)) = next else {
            if !full_page {
                *cursor = Default::default();
            }
            return Ok(false);
        };
        let post_sync = match &job.work {
            Work::Create(_) => false,
            Work::Mysql(_) | Work::Redis(_) => true,
            Work::Single(script) => script.changes_schema,
            Work::Versioned(_) | Work::Declarative(_) => true,
        };
        let snapshot = if needs_baseline || post_sync {
            // Do not claim an unknown schema or hold metadata locks over
            // managed I/O. Revalidate the exact candidate before claiming.
            tx.rollback().await?;
            let inspect = async {
                if job.work.is_redis() {
                    return Ok(crate::auth::instances::redis::schema(
                        &job.source,
                        &self.secret,
                        &job.instance,
                        &job.database,
                    )
                    .await
                    .ok()
                    .map(Ok));
                }
                if job.config.is_none() {
                    let backup:bool=db.query_one("SELECT EXISTS(SELECT FROM db WHERE instance=$1 AND name='bbdataarchive' AND NOT deleted)",&[&job.instance]).await?.get(0);
                    let Ok(snapshot) = crate::auth::instances::mysql::inspect_schema(
                        job.maria,
                        &job.source,
                        &self.secret,
                        &job.database,
                        backup,
                    )
                    .await
                    else {
                        return Ok(None);
                    };
                    let supported = match &job.work {
                        Work::Mysql(script) => script.supports(snapshot.metadata()),
                        Work::Versioned(release) => release.supports_mysql(snapshot.metadata()),
                        _ => false,
                    };
                    return Ok(supported.then(|| snapshot.complete().map_err(Error::Other)));
                }
                let (mut managed, _) = job.connect_target(&self.secret).await?;
                baseline::read(&mut managed).await.map(|s| s.map(Ok))
            };
            let Ok(Ok(Some(snapshot))) =
                tokio::time::timeout(Duration::from_secs(10), inspect).await
            else {
                if !more {
                    *cursor = Default::default();
                }
                return Ok(more);
            };
            tx = db.transaction().await?;
            let current = tx.query(NEXT, &[&previous.0, &previous.1]).await?;
            if !current.iter().any(|r| {
                r.get::<_, &str>(0) == job.project
                    && r.get::<_, i64>(1) == job.id
                    && r.get::<_, bool>(14) == needs_baseline
                    && r.get::<_, Vec<String>>(15) == versions
            }) {
                *cursor = Default::default();
                return Ok(false);
            }
            if let Work::Versioned(release) = &job.work
                && !release.still_referenced(&tx, &job).await?
            {
                return Ok(more);
            }
            if let Work::Declarative(change) = &mut job.work {
                let Ok(live) = &snapshot else {
                    return Ok(more);
                };
                if !change
                    .current(
                        &tx,
                        &job.project,
                        &job.instance,
                        &job.database,
                        &live.metadata,
                    )
                    .await?
                {
                    return Ok(more);
                }
            }
            needs_baseline.then_some(snapshot)
        } else {
            None
        };
        if tx
            .execute(CLAIM, &[&job.project, &job.id, &job.replica])
            .await?
            != 1
        {
            return Ok(false);
        }
        let Some(canceled) = signals.register(&job.project, job.id) else {
            *cursor = Default::default();
            return Ok(false);
        };
        tx.commit().await?;
        // The listener already knows the project and run before the
        // claim becomes visible. Each attempt owns its cancel channel.
        let service = self.clone();
        running.spawn(async move {
            let outcome = job
                .execute(&mut db, &service.secret, canceled, snapshot)
                .await;
            job.finish(&service, &db, outcome).await
        });
        if !more {
            *cursor = Default::default();
        }
        Ok(more)
    }
}
