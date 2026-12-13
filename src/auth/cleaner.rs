//! Detect abandoned work on startup and every 30 seconds.
use super::{
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
};
use crate::store::request::RequestDb;
use std::time::{Duration, Instant};

const TASK: &str = r#"UPDATE task_run SET status='FAILED', updated_at=now(),
    result='{"detail":"Task run abandoned: owning replica stopped responding"}'
    WHERE status='RUNNING' AND replica_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM replica_heartbeat h WHERE h.replica_id=task_run.replica_id
            AND h.last_heartbeat >= now()-interval '1 minute')"#;

const PLAN: &str = "UPDATE plan_check_run SET status='FAILED', updated_at=now(),
    result=jsonb_build_object(
        'approvalInputVersion',COALESCE((result->>'approvalInputVersion')::bigint,0),
        'results',jsonb_build_array(jsonb_build_object(
            'status','ERROR','title','Plan check run timed out',
            'content','The plan check run was abandoned because it exceeded the maximum execution time.')))
    WHERE status='RUNNING' AND updated_at < now()-interval '10 minutes'";

const REVIEW: &str = "UPDATE review_run SET status='FAILED', updated_at=now(),
    payload=jsonb_strip_nulls(jsonb_build_object(
        'error','Review run abandoned: owning replica stopped responding',
        'approvalInputVersion',payload->'approvalInputVersion'))
    WHERE status='RUNNING' AND replica_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM replica_heartbeat h WHERE h.replica_id=review_run.replica_id
            AND h.last_heartbeat >= now()-interval '1 minute')";

impl AuthService {
    async fn can_scan_runs(&self, db: &RequestDb) -> bool {
        if self.saas {
            return true;
        }
        let sql = "SELECT (SELECT resource_id FROM workspace WHERE NOT deleted LIMIT 1),
            count(*)>1 FROM replica_heartbeat WHERE last_heartbeat > now()-interval '30 seconds'";
        let Ok(rows) = db.query(sql.into(), vec![]).await else {
            return false;
        };
        let row = &rows[0];
        !row.get::<_, bool>(1)
            || SessionPolicy::new(self.pool.clone(), self.license.clone())
                .effective(
                    row.get::<_, Option<&str>>(0).unwrap_or_default(),
                    now_seconds(),
                )
                .await
                .ha
    }

    pub async fn detect_stale_runs(self) {
        let mut ticks = tokio::time::interval(Duration::from_secs(30));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut startup = true;
        let mut purge = Instant::now();
        loop {
            ticks.tick().await;
            let db = RequestDb::new(
                self.pool.clone(),
                Some(Instant::now() + Duration::from_secs(25)),
            );
            // Go performs the startup scan before applying its periodic replica guard.
            if !startup && !self.can_scan_runs(&db).await {
                continue;
            }
            startup = false;
            if Instant::now() >= purge {
                let sql =
                    "DELETE FROM replica_heartbeat WHERE last_heartbeat < now()-interval '1 hour'";
                if db.query(sql.into(), vec![]).await.is_err() {
                    eprintln!("failed to remove stale heartbeats");
                }
                purge += Duration::from_secs(3600);
            }
            for (kind, sql) in [("task", TASK), ("plan check", PLAN), ("review", REVIEW)] {
                if db.query(sql.into(), vec![]).await.is_err() {
                    eprintln!("failed to detect stale {kind} runs");
                }
            }
        }
    }
}
