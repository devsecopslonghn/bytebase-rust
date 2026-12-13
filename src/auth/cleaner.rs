//! Expire metadata hourly and detect abandoned work every 30 seconds.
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
    pub(super) async fn can_scan_runs(&self, db: &RequestDb) -> bool {
        matches!(self.replica_limit(db).await, Ok(None))
    }

    pub(super) async fn replica_limit(
        &self,
        db: &RequestDb,
    ) -> Result<Option<i32>, crate::store::request::Error> {
        if self.saas {
            return Ok(None);
        }
        let rows = db
            .query(
                "SELECT resource_id FROM workspace WHERE NOT deleted LIMIT 1".into(),
                vec![],
            )
            .await?;
        let workspace = rows
            .first()
            .map(|r| r.get::<_, &str>(0))
            .unwrap_or_default();
        if SessionPolicy::new(self.pool.clone(), self.license.clone())
            .effective(workspace, now_seconds())
            .await
            .ha
        {
            return Ok(None);
        }
        let count = self.actuator.replicas(&self.pool).await;
        Ok((count > 1).then_some(count))
    }

    pub async fn run_cleaner(self) {
        let mut scans = tokio::time::interval(Duration::from_secs(30));
        let mut hourly = tokio::time::interval(Duration::from_secs(3600));
        scans.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        hourly.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Both intervals tick immediately. The startup pass precedes the
        // replica guard and performs retention before checking ownership.
        hourly.tick().await;
        scans.tick().await;
        let startup = maintenance_db(&self);
        purge_expired(&startup).await;
        fail_abandoned(&startup).await;
        loop {
            let purge = tokio::select! {
                _=hourly.tick()=>true,
                _=scans.tick()=>false,
            };
            let db = maintenance_db(&self);
            if !self.can_scan_runs(&db).await {
                continue;
            }
            if purge {
                purge_expired(&db).await;
            } else {
                fail_abandoned(&db).await;
            }
        }
    }
}

fn maintenance_db(service: &AuthService) -> RequestDb {
    RequestDb::new(
        service.pool.clone(),
        Some(Instant::now() + Duration::from_secs(25)),
    )
}

async fn fail_abandoned(db: &RequestDb) {
    for (kind, sql) in [("task", TASK), ("plan check", PLAN), ("review", REVIEW)] {
        if db.query(sql.into(), vec![]).await.is_err() {
            eprintln!("failed to detect stale {kind} runs");
        }
    }
}

// The login retention period must outlive every active lockout window.
// Use elapsed hours so a DST transition cannot shorten retention.
const CLIENT_EXPIRY: &str = "DELETE FROM oauth2_client WHERE last_active_at < to_timestamp($1)";
const EXPIRY: &[(&str, &str)] = &[
    (
        "OAuth authorization codes",
        "DELETE FROM oauth2_authorization_code WHERE expires_at < now()",
    ),
    (
        "OAuth refresh tokens",
        "DELETE FROM oauth2_refresh_token WHERE expires_at < now()",
    ),
    ("OAuth clients", CLIENT_EXPIRY),
    (
        "web refresh tokens",
        "DELETE FROM web_refresh_token WHERE expires_at < now()",
    ),
    (
        "email verification codes",
        "DELETE FROM email_verification_code WHERE expires_at < now()",
    ),
    (
        "login attempts",
        "DELETE FROM login_attempt WHERE last_attempt_at < now()-interval '1 hour'",
    ),
    (
        "replica heartbeats",
        "DELETE FROM replica_heartbeat WHERE last_heartbeat < now()-interval '1 hour'",
    ),
    (
        "VCS provider users",
        "DELETE FROM vcs_provider_user WHERE last_seen_at < now()-interval '2160 hours'",
    ),
];

async fn purge_expired(db: &RequestDb) {
    for &(kind, sql) in EXPIRY {
        let mut params = crate::store::request::Parameters::new();
        if sql == CLIENT_EXPIRY {
            // The Go client retention cutoff uses the server clock.
            params.push(Box::new(now_seconds() - 30.0 * 86400.0));
        }
        if db.query(sql.into(), params).await.is_err() {
            eprintln!("failed to purge expired {kind}");
        }
    }
}
