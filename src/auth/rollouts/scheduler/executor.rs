//! First steps of DatabaseMigrateExecutor. Claim only known failures.
//! A baseline sync precedes lookup of a release or a sheet.
use super::{Error, RequestDb, ha};
use serde_json::json;

const CLAIM:&str="WITH candidate AS (
 SELECT r.project,r.id,t.plan_id,t.instance,i.project AS owner,
        i.metadata->>'engine'='REDIS' AS redis,
        i.metadata->>'engine' IN ('MYSQL','MARIADB') AND NOT EXISTS(
          SELECT FROM db archive WHERE archive.instance=i.resource_id
            AND archive.name='bbdataarchive' AND NOT archive.deleted) AS missing_archive,
        EXISTS(SELECT FROM changelog c WHERE c.instance=t.instance AND c.db_name=t.db_name) AS baseline,
        COALESCE(t.payload->>'sheetSha256',t.payload->>'sheet_sha256','') AS sha,
        COALESCE(t.payload->>'release','') AS rel,
        COALESCE(t.payload->'enablePriorBackup',t.payload->'enable_prior_backup','false')='true'
          AND COALESCE(r.payload->'skipPriorBackup',r.payload->'skip_prior_backup','false')='false' AS backup,
        -- Claim only a missing list or a list made entirely of read replicas.
        -- An unknown or malformed entry is not evidence of a missing admin.
        CASE WHEN jsonb_typeof(src.items)='array' THEN NOT EXISTS (
          SELECT FROM jsonb_array_elements(src.items) item
          WHERE (item->>'type' IN ('READ_ONLY','2')) IS NOT TRUE
        ) ELSE false END AS no_admin,COALESCE(t.environment,'') AS env
 FROM task_run r
 JOIN task t ON t.project=r.project AND t.id=r.task_id
 JOIN project p ON p.resource_id=r.project AND NOT p.deleted
 JOIN instance i ON i.resource_id=t.instance AND i.workspace=p.workspace AND NOT i.deleted
 CROSS JOIN LATERAL (SELECT COALESCE(i.metadata->'dataSources',i.metadata->'data_sources','[]'::jsonb) AS items) src
 JOIN db d ON d.instance=t.instance AND d.name=t.db_name AND d.project=t.project AND NOT d.deleted
 WHERE r.status='AVAILABLE' AND t.type='DATABASE_MIGRATE' AND i.metadata->>'engine' IN ('POSTGRES','MYSQL','MARIADB','REDIS')
   AND (COALESCE(t.environment,'')='' OR t.environment=COALESCE(d.environment,i.environment))
), blocked AS (
 SELECT c.*,s.sha256 IS NOT NULL AS found FROM candidate c
 JOIN task_run r ON r.project=c.project AND r.id=c.id
 LEFT JOIN sheet_blob s ON s.sha256=CASE WHEN sha ~ '^[a-fA-F0-9]{64}$' THEN decode(sha,'hex') END
 WHERE r.status='AVAILABLE' AND (
 (NOT baseline AND no_admin) OR
 (baseline AND rel='' AND (s.sha256 IS NULL OR
    (no_admin AND octet_length(s.content)<=8192 AND position('gh-ost' in lower(s.content))=0))) OR
 (baseline AND rel ~ '^projects/[^/]+/releases/[^/]+$' AND NOT EXISTS (
   SELECT FROM release v WHERE v.project=split_part(rel,'/',2) AND v.release_id=split_part(rel,'/',4) AND NOT v.deleted)))
 ORDER BY r.project,r.id LIMIT 64 FOR UPDATE OF r SKIP LOCKED
)
UPDATE task_run r SET status='RUNNING',updated_at=now(),replica_id=$1
 FROM blocked b WHERE r.project=b.project AND r.id=b.id AND r.status='AVAILABLE'
 RETURNING r.project,r.id,b.plan_id,b.instance,b.baseline,b.sha,b.rel,b.found,b.backup,b.env,b.owner,b.missing_archive,b.redis";
const START: &str = "UPDATE task_run SET started_at=now(),updated_at=now()
 WHERE project=$1 AND id=$2 AND status='RUNNING' AND replica_id=$3";
const LOG: &str = "INSERT INTO task_run_log(project,task_run_id,payload)
 SELECT project,id,$4::text::jsonb FROM task_run WHERE project=$1 AND id=$2 AND status='RUNNING' AND replica_id=$3";
const FAIL: &str = "UPDATE task_run SET status='FAILED',updated_at=clock_timestamp(),result=jsonb_build_object('detail',$4::text)
 WHERE project=$1 AND id=$2 AND status='RUNNING' AND replica_id=$3";

pub(super) async fn process(db: &RequestDb, service: super::AuthService) -> Result<(), Error> {
    db.run(move |conn| {
        Box::pin(async move {
            let replica = service.replica_id.to_string();
            for row in conn.query(CLAIM, &[&replica]).await? {
                fail_attempt(&service, conn, &replica, &row).await;
            }
            Ok(())
        })
    })
    .await
}

// Every step commits independently. A cancellation that wins the terminal
// update also prevents this attempt from claiming a failure notification.
async fn fail_attempt(
    service: &super::AuthService,
    conn: &deadpool_postgres::Object,
    replica: &str,
    row: &tokio_postgres::Row,
) {
    let project: &str = row.get(0);
    let id: i64 = row.get(1);
    let plan: i64 = row.get(2);
    let instance: &str = row.get(3);
    let baseline: bool = row.get(4);
    let sha: &str = row.get(5);
    let rel: &str = row.get(6);
    match conn.execute(START, &[&project, &id, &replica]).await {
        Ok(1) => {}
        Ok(_) => return,
        Err(_) => {
            eprintln!("failed to record migration start");
            return;
        }
    }
    let found: bool = row.get(7);
    let backup: bool = row.get(8);
    let redis: bool = row.get(12);
    let message = format!("admin data source not found for instance {instance:?}");
    // MySQL or MariaDB looks up the backup database before opening an admin driver.
    // PostgreSQL uses a schema within the source database instead.
    let backup_error = if row.get::<_, bool>(11) {
        let prefix = row
            .get::<_, Option<&str>>(10)
            .map(|p| format!("projects/{p}/"))
            .unwrap_or_default();
        let target = format!("{prefix}instances/{instance}/databases/bbdataarchive");
        format!("backup database {target:?} not found")
    } else {
        format!("failed to get database driver: {message}")
    };
    if !baseline || (rel.is_empty() && found && backup) {
        // Redis has no BackupGenerator. Go logs the start, skips the
        // backup block and proceeds to the admin driver lookup.
        let events = if !baseline {
            [
                json!({"type":"DATABASE_SYNC_START","replicaId":replica,"databaseSyncStart":{}}),
                json!({"type":"DATABASE_SYNC_END","replicaId":replica,"databaseSyncEnd":{"error":message}}),
            ]
        } else {
            [
                json!({"type":"PRIOR_BACKUP_START","replicaId":replica,"priorBackupStart":{}}),
                json!({"type":"PRIOR_BACKUP_END","replicaId":replica,"priorBackupEnd":{"error":backup_error}}),
            ]
        };
        let count = if baseline && redis { 1 } else { 2 };
        for event in events.into_iter().take(count) {
            let payload = event.to_string();
            if conn
                .execute(LOG, &[&project, &id, &replica, &payload])
                .await
                .is_err()
            {
                eprintln!("failed to append migration prerequisite log");
            }
        }
    }
    let detail = if !baseline {
        format!(
            "failed to ensure baseline changelog: failed to sync database schema for baseline: {message}"
        )
    } else if rel.is_empty() && found {
        if backup && !redis {
            backup_error
        } else {
            format!("failed to get driver connection for instance {instance:?}: {message}")
        }
    } else if rel.is_empty() {
        format!("sheet not found: {sha}")
    } else {
        format!(
            "release {} not found",
            rel.rsplit('/').next().unwrap_or_default()
        )
    };
    match conn
        .execute(FAIL, &[&project, &id, &replica, &detail])
        .await
    {
        Ok(1) => match conn.execute(ha::CLAIM, &[&project, &plan]).await {
            Ok(1) => service.rollout_notification(project, plan, Some(row.get(9))),
            Ok(_) => {}
            Err(_) => eprintln!("failed to claim migration failure notification"),
        },
        Ok(_) => {}
        Err(_) => eprintln!("failed to record migration failure"),
    }
}
