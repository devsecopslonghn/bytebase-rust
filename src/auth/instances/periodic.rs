//! Periodic discovery uses the pinned syncer's transaction lock. Explicit
//! requests and the ten-second dispatch loop do not participate in it.
use super::{AuthService, SessionPolicy, now_seconds, sync::Refresh, update::Target};
use crate::auth::session_policy::duration;
use crate::store::{metadata_json, request::RequestDb};
use prost_reflect::DynamicMessage;
use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_postgres::{Config, NoTls};

const PERIOD: Duration = Duration::from_secs(15 * 60);

fn supported_engine(meta: &DynamicMessage) -> bool {
    matches!(
        serde_json::json!(meta)["engine"].as_str(),
        Some("POSTGRES" | "MYSQL" | "MARIADB")
    )
}

fn due(meta: &DynamicMessage, interval: i64, now: i128) -> bool {
    if interval == 0 {
        return false;
    }
    let stamp = meta.get_field_by_name("last_sync_time").unwrap();
    let stamp = stamp.as_message().unwrap();
    let seconds = stamp
        .get_field_by_name("seconds")
        .unwrap()
        .as_i64()
        .unwrap();
    let nanos = stamp.get_field_by_name("nanos").unwrap().as_i32().unwrap();
    let last = i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
    now >= last + i128::from(interval)
}

impl AuthService {
    pub async fn run_instance_syncs(self, config: Config) {
        let mut ticker = tokio::time::interval(PERIOD);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if self.scan_instance_syncs(&config).await.is_err() {
                eprintln!("periodic instance discovery failed");
            }
        }
    }

    async fn scan_instance_syncs(
        &self,
        config: &Config,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let db = RequestDb::new(self.pool.clone(), None);
        if !self.can_scan_runs(&db).await {
            return Ok(());
        }
        // One dedicated lock connection per scan keeps the metadata pool
        // available during managed I/O. Dropping it rolls the lock back.
        let (mut client, conn) = config.connect(NoTls).await?;
        tokio::spawn(conn);
        let tx = client.transaction().await?;
        tx.batch_execute("SET LOCAL idle_in_transaction_session_timeout = 0")
            .await?;
        if !tx
            .query_one("SELECT pg_try_advisory_xact_lock(1003)", &[])
            .await?
            .get::<_, bool>(0)
        {
            return Ok(());
        }
        let rows=tx.query("SELECT i.workspace,i.resource_id,i.project,
            (i.metadata-'dataSources'-'data_sources'-'roles')::text
            FROM instance i LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
            WHERE NOT i.deleted AND (i.project IS NULL OR NOT p.deleted)
            AND i.metadata ?| ARRAY['syncInterval','sync_interval'] ORDER BY i.resource_id",&[]).await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as i128;
        let policy = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let mut unified = HashMap::new();
        let mut schedules = HashMap::new();
        for row in rows {
            let ws: String = row.get(0);
            let Ok(meta) = metadata_json::decode("bytebase.store.Instance", row.get(3)) else {
                continue;
            };
            let interval = duration(&meta, "sync_interval").1;
            if interval == 0 || !supported_engine(&meta) {
                continue;
            }
            let active = match unified.get(&ws) {
                Some(active) => *active,
                None => {
                    let active = policy
                        .effective(&ws, now_seconds())
                        .await
                        .unified_instances();
                    unified.insert(ws.clone(), active);
                    active
                }
            };
            if !active
                && !meta
                    .get_field_by_name("activation")
                    .unwrap()
                    .as_bool()
                    .unwrap()
            {
                continue;
            }
            let target = Target {
                id: row.get(1),
                owner: row.get(2),
                deleted: false,
            };
            if due(&meta, interval, now) {
                if tx.client().is_closed() {
                    return Err("lost schema sync lock connection".into());
                }
                if target
                    .reconcile(self, &db, &ws, Refresh::Periodic)
                    .await
                    .is_err()
                {
                    eprintln!("periodic instance refresh failed");
                }
            }
            schedules.insert(target.id, (ws, target.owner, interval));
        }
        // Query the current set after reconciliation. Database schedules
        // inherit the interval, but use their own last sync timestamp.
        if schedules.is_empty() {
            return Ok(());
        }
        let ids: Vec<&str> = schedules.keys().map(String::as_str).collect();
        // Bound database metadata memory even when a workspace has many
        // databases. The dispatch queue holds only target identities.
        let select = tx
            .prepare(
                "SELECT d.instance,d.name,d.project,d.metadata::text,i.workspace,i.project
            FROM db d JOIN instance i ON i.resource_id=d.instance
            JOIN project p ON p.workspace=i.workspace AND p.resource_id=d.project
            WHERE NOT d.deleted AND NOT i.deleted AND NOT p.deleted
            AND d.instance=ANY($1) AND (i.project IS NULL OR i.project=d.project)",
            )
            .await?;
        let portal = tx.bind(&select, &[&ids]).await?;
        loop {
            let page = tx.query_portal(&portal, 256).await?;
            let finished = page.len() < 256;
            for row in page {
                let id: &str = row.get(0);
                let Some((ws, owner, interval)) = schedules.get(id) else {
                    continue;
                };
                if row.get::<_, &str>(4) != ws || row.get::<_, Option<&str>>(5) != owner.as_deref()
                {
                    continue;
                }
                let Ok(meta) = metadata_json::decode("bytebase.store.DatabaseMetadata", row.get(3))
                else {
                    continue;
                };
                if due(&meta, *interval, now) {
                    self.schema_syncs
                        .enqueue(ws, row.get(2), owner.is_some(), id, row.get(1))
                        .await;
                }
            }
            if finished {
                break;
            }
        }
        tx.rollback().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_schedule_engines_with_catalog_and_schema_readers() {
        for (engine, expected) in [
            ("MYSQL", true),
            ("POSTGRES", true),
            ("TIDB", false),
            ("MARIADB", true),
        ] {
            let meta = metadata_json::decode(
                "bytebase.store.Instance",
                &serde_json::json!({"engine":engine}).to_string(),
            )
            .unwrap();
            assert_eq!(supported_engine(&meta), expected, "{engine}");
        }
    }

    #[test]
    fn database_due_at_exact_boundary() {
        let meta = metadata_json::decode(
            "bytebase.store.DatabaseMetadata",
            r#"{"lastSyncTime":"1970-01-01T00:00:01.000000001Z"}"#,
        )
        .unwrap();
        assert!(!due(&meta, 1_000_000_000, 2_000_000_000));
        assert!(due(&meta, 1_000_000_000, 2_000_000_001));
        assert!(!due(&meta, 0, i128::MAX));
        let instance =
            metadata_json::decode("bytebase.store.Instance", r#"{"syncInterval":"1.5s"}"#).unwrap();
        assert!(due(
            &instance,
            duration(&instance, "sync_interval").1,
            1_500_000_000
        ));
    }
}
