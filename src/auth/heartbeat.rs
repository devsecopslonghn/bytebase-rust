//! One registration per server process, removed on graceful shutdown.
use super::service::AuthService;
use crate::store::request::RequestDb;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

const UPSERT: &str = "INSERT INTO replica_heartbeat(replica_id,last_heartbeat)
    VALUES ($1,now()) ON CONFLICT (replica_id) DO UPDATE SET last_heartbeat=now()";
const DELETE: &str = "DELETE FROM replica_heartbeat WHERE replica_id=$1";

impl AuthService {
    pub async fn send_heartbeats(self, mut stop: oneshot::Receiver<()>) {
        let mut ticks = tokio::time::interval(Duration::from_secs(10));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut id = None::<String>;
        loop {
            let stopping = tokio::select! {
                _ = &mut stop => true,
                _ = ticks.tick() => false,
            };
            let db = RequestDb::new(
                self.pool.clone(),
                Some(Instant::now() + Duration::from_secs(4)),
            );
            if id.is_none() {
                if stopping {
                    return;
                }
                let Ok(rows) = db
                    .query("SELECT gen_random_uuid()::text".into(), vec![])
                    .await
                else {
                    eprintln!("failed to generate replica ID");
                    continue;
                };
                id = Some(rows[0].get(0));
            }
            let sql = if stopping { DELETE } else { UPSERT };
            if db
                .query(sql.into(), vec![Box::new(id.clone())])
                .await
                .is_err()
            {
                eprintln!("failed to update replica heartbeat");
            }
            if stopping {
                return;
            }
        }
    }
}
