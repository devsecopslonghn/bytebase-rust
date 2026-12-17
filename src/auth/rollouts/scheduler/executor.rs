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
   -- A release and a sheet are mutually exclusive Task.source variants.
   AND NOT (t.payload ? 'release' AND t.payload ?| ARRAY['sheetSha256','sheet_sha256'])
   AND (COALESCE(t.environment,'')='' OR t.environment=COALESCE(d.environment,i.environment))
), blocked AS (
 SELECT c.*,s.sha256 IS NOT NULL AS found,
        v.matches,v.kind,v.file_count,v.file_sha,
        CASE WHEN v.matches=1 AND v.kind IN ('DECLARATIVE','2') AND v.file_count=1
                  AND file.sha256 IS NOT NULL THEN v.file_version END AS file_version,
        file.sha256 IS NOT NULL AS file_found
 FROM candidate c
 JOIN task_run r ON r.project=c.project AND r.id=c.id
 LEFT JOIN sheet_blob s ON s.sha256=CASE WHEN sha ~ '^[a-fA-F0-9]{64}$' THEN decode(sha,'hex') END
 -- Count active releases before choosing a file. A release ID is not
 -- unique across trains, and GetRelease rejects ambiguous lookups.
 LEFT JOIN LATERAL (
    SELECT count(*) OVER () AS matches, payload->>'type' AS kind,
       CASE WHEN jsonb_typeof(payload->'files')='array' THEN jsonb_array_length(payload->'files')
            WHEN NOT payload ? 'files' THEN 0 END AS file_count,
       COALESCE(payload#>>'{files,0,sheetSha256}',payload#>>'{files,0,sheet_sha256}','') AS file_sha,
       COALESCE(payload#>>'{files,0,version}','') AS file_version
    FROM release WHERE baseline AND rel ~ '^projects/[^/]+/releases/[^/]+$' AND project=split_part(rel,'/',2)
      AND release_id=split_part(rel,'/',4) AND NOT deleted LIMIT 1
 ) v ON true
 LEFT JOIN sheet_blob file ON file.sha256=CASE WHEN v.file_sha ~ '^[a-fA-F0-9]{64}$'
     THEN decode(v.file_sha,'hex') END
 WHERE r.status='AVAILABLE' AND (
 (NOT baseline AND no_admin) OR
 (baseline AND rel='' AND (s.sha256 IS NULL OR
    (no_admin AND octet_length(s.content)<=8192 AND position('gh-ost' in lower(s.content))=0))) OR
 (baseline AND rel<>'' AND (
    (rel !~ '^projects/[^/]+/releases/[^/]+$' AND rel ~ '^[a-zA-Z0-9_./-]{1,255}$') OR
    (rel ~ '^projects/[^/]+/releases/[^/]+$' AND (
       v.matches IS DISTINCT FROM 1 OR
       COALESCE(v.kind,'') IN ('','0','SCHEMA_CHANGE_TYPE_UNSPECIFIED') OR
       (v.kind IN ('DECLARATIVE','2') AND (v.file_count<>1 OR
          (v.file_count=1 AND (file.sha256 IS NULL OR no_admin)))))))))
 ORDER BY r.project,r.id LIMIT 64 FOR UPDATE OF r SKIP LOCKED
)
UPDATE task_run r SET status='RUNNING',updated_at=now(),replica_id=$1
 FROM blocked b WHERE r.project=b.project AND r.id=b.id AND r.status='AVAILABLE'
 RETURNING r.project,r.id,b.plan_id,b.instance,b.baseline,b.sha,b.rel,b.found,b.backup,b.env,b.owner,b.missing_archive,b.redis,
   b.matches,b.kind,b.file_count,b.file_sha,b.file_version,b.file_found";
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

fn release_error(name: &str, row: &tokio_postgres::Row, driver_error: String) -> String {
    let mut parts = name.split('/');
    let project_prefix = parts.next();
    let project = parts.next();
    let release_prefix = parts.next();
    let id = parts.next();
    let reason = if id.is_none() || parts.next().is_some() {
        Some(format!("invalid request {name:?}"))
    } else if project_prefix != Some("projects") || project == Some("") {
        Some(format!("invalid prefix \"projects/\" in request {name:?}"))
    } else if release_prefix != Some("releases") || id == Some("") {
        Some(format!("invalid prefix \"releases/\" in request {name:?}"))
    } else {
        None
    };
    if let Some(reason) = reason {
        return format!("failed to parse release name {name:?}: {reason}");
    }
    let id = id.unwrap_or_default();
    match row.get::<_, Option<i64>>("matches") {
        None => return format!("release {id} not found"),
        Some(1) => {}
        Some(n) => return format!("failed to get release {id}: found {n} releases, expect 1"),
    }
    if !matches!(
        row.get::<_, Option<&str>>("kind"),
        Some("DECLARATIVE" | "2")
    ) {
        return "unsupported release type \"SCHEMA_CHANGE_TYPE_UNSPECIFIED\"".into();
    }
    match row.get::<_, i32>("file_count") {
        0 => "no files found in declarative release".into(),
        1 if row.get("file_found") => driver_error,
        1 => format!("sheet not found: {}", row.get::<_, &str>("file_sha")),
        n => format!("declarative release should have exactly one file, found {n}"),
    }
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
    if let Some(version) = row.get::<_, Option<&str>>("file_version") {
        let mut file = json!({});
        if !version.is_empty() {
            file["version"] = json!(version);
        }
        let payload =
            json!({"type":"RELEASE_FILE_EXECUTE","replicaId":replica,"releaseFileExecute":file})
                .to_string();
        if conn
            .execute(LOG, &[&project, &id, &replica, &payload])
            .await
            .is_err()
        {
            eprintln!("failed to append declarative release event");
        }
    }
    let driver_error =
        || format!("failed to get driver connection for instance {instance:?}: {message}");
    let detail = if !baseline {
        format!(
            "failed to ensure baseline changelog: failed to sync database schema for baseline: {message}"
        )
    } else if rel.is_empty() && found {
        if backup && !redis {
            backup_error
        } else {
            driver_error()
        }
    } else if rel.is_empty() {
        format!("sheet not found: {sha}")
    } else {
        release_error(rel, row, driver_error())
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
