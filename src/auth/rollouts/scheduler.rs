//! Admit due task runs. Claiming AVAILABLE tasks belongs to the executor.
mod drift;
mod executor;
mod ha;
mod postgres;
use super::{AuthService, RequestDb};
use crate::store::request::Error;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use tokio_postgres::Row;

const QUEUE: &str = "SELECT r.project,r.id,t.plan_id,t.instance,t.db_name,
 t.type='DATABASE_MIGRATE' AND coalesce(t.payload->>'release','')!='',
 r.status='PENDING', coalesce(p.setting->>'parallelTasksPerRollout',p.setting->>'parallel_tasks_per_rollout','0')
 FROM task_run r JOIN task t ON t.project=r.project AND t.id=r.task_id
 JOIN project p ON p.resource_id=r.project JOIN instance i ON i.resource_id=t.instance
 WHERE r.status IN ('AVAILABLE','RUNNING') OR
 (r.status='PENDING' AND NOT p.deleted AND NOT i.deleted
 AND (r.run_at IS NULL OR r.run_at<=clock_timestamp()))
 ORDER BY (r.status='PENDING'),r.project,r.id";
const WAIT: &str = r#"UPDATE task_run SET updated_at=now(),payload=jsonb_build_object(
 'schedulerInfo',jsonb_build_object('reportTime',to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'waitingCause',jsonb_build_object('parallelTasksLimit',true))) WHERE project=$1 AND id=$2"#;
const CLEAR: &str = "UPDATE task_run SET payload='{}',updated_at=now() WHERE project=$1 AND id=$2";
const PROMOTE: &str = "UPDATE task_run SET status='AVAILABLE',updated_at=now()
 WHERE project=$1 AND id=$2 AND status='PENDING'";

#[derive(Default)]
struct Capacity<'a> {
    plans: HashMap<(&'a str, i64), usize>,
    releases: HashSet<(&'a str, &'a str)>,
}

enum Decision {
    Block,
    Wait,
    Promote,
}

impl<'a> Capacity<'a> {
    fn database(row: &'a Row) -> Option<(&'a str, &'a str)> {
        row.get::<_, Option<&str>>(4)
            .filter(|_| row.get::<_, bool>(5))
            .map(|name| (row.get(3), name))
    }

    fn undo(&mut self, row: &'a Row) {
        if let Some(n) = self.plans.get_mut(&(row.get(0), row.get(2))) {
            *n -= 1;
        }
        if let Some(key) = Self::database(row) {
            self.releases.remove(&key);
        }
    }

    // Only release migrations serialize per database. All active runs count
    // against the rollout limit, including attempts from previous scans.
    fn reserve(&mut self, row: &'a Row) -> Decision {
        let pending: bool = row.get(6);
        let key = (row.get(0), row.get(2));
        let active = self.plans.entry(key).or_default();
        let database = Self::database(row);
        if pending {
            if database.is_some_and(|d| self.releases.contains(&d)) {
                return Decision::Block;
            }
            let limit = row.get::<_, &str>(7).parse::<usize>().unwrap_or_default();
            if limit > 0 && *active >= limit {
                return Decision::Wait;
            }
        }
        *active += 1;
        if let Some(db) = database {
            self.releases.insert(db);
        }
        if pending {
            Decision::Promote
        } else {
            Decision::Block
        }
    }
}

async fn scan(db: &RequestDb, available: Arc<Notify>, postgres: Arc<Notify>) -> Result<(), Error> {
    let work = db.clone();
    db.run(move |guard| {
        Box::pin(async move {
            let lock = guard.transaction().await?;
            let acquired: bool = lock
                .query_one("SELECT pg_try_advisory_xact_lock(1001::bigint)", &[])
                .await?
                .get(0);
            if !acquired {
                return Ok(());
            }
            let rows = lock.query(QUEUE, &[]).await?;
            if rows.last().is_some_and(|r| r.get::<_, bool>(6)) {
                // Go holds the advisory lock in one transaction but commits
                // scheduler metadata and each promotion independently.
                work.run(move |client| {
                    Box::pin(async move {
                        let mut capacity = Capacity::default();
                        for row in &rows {
                            let project: &str = row.get(0);
                            let id: i64 = row.get(1);
                            let decision = capacity.reserve(row);
                            let sql = match decision {
                                Decision::Block => continue,
                                Decision::Wait => WAIT,
                                Decision::Promote => CLEAR,
                            };
                            if client.execute(sql, &[&project, &id]).await.is_err() {
                                eprintln!("failed to update task scheduler payload");
                            }
                            if matches!(decision, Decision::Promote) {
                                match client.execute(PROMOTE, &[&project, &id]).await {
                                    Ok(1) => {
                                        // Independent consumers must not compete for
                                        // the same permit after a committed promotion.
                                        available.notify_one();
                                        postgres.notify_one();
                                    }
                                    Ok(_) => capacity.undo(row),
                                    Err(_) => {
                                        capacity.undo(row);
                                        eprintln!("failed to promote pending task");
                                    }
                                }
                            }
                        }
                        Ok(())
                    })
                })
                .await?;
            }
            lock.commit().await?;
            Ok(())
        })
    })
    .await
}

impl AuthService {
    pub async fn run_pending_tasks(self) {
        let period = Duration::from_secs(5);
        let mut poll = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut grace = ha::Grace::default();
        loop {
            let periodic = tokio::select! {
                _=poll.tick()=>true,
                _=self.pending_tasks.notified()=>false,
            };
            let db = RequestDb::new(
                self.pool.clone(),
                Some(Instant::now() + Duration::from_secs(20)),
            );
            let Ok(excess) = self.replica_limit(&db).await else {
                continue;
            };
            let action = grace.observe(Instant::now(), periodic, excess);
            let result = match action {
                ha::Action::Wait => continue,
                ha::Action::Scan => {
                    scan(
                        &db,
                        self.available_tasks.clone(),
                        self.postgres_tasks.clone(),
                    )
                    .await
                }
                ha::Action::Fail(count) => ha::fail_waiting(&db, count, self.clone()).await,
            };
            if result.is_err() {
                eprintln!("failed to scan pending tasks");
            }
        }
    }
}
