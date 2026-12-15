//! Give stale heartbeats during rolling restarts time to expire.
use super::{Duration, Error, Instant, RequestDb};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Grace(Option<Instant>);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    Scan,
    Wait,
    Fail(i32),
}

impl Grace {
    // Notifications can reset grace, but only a periodic scan starts or expires it.
    pub(super) fn observe(&mut self, now: Instant, periodic: bool, excess: Option<i32>) -> Action {
        let Some(count) = excess else {
            self.0 = None;
            return Action::Scan;
        };
        if periodic && now.duration_since(*self.0.get_or_insert(now)) >= Duration::from_secs(600) {
            return Action::Fail(count);
        }
        Action::Wait
    }
}

const WAITING: &str = "SELECT r.project,r.id,t.plan_id,COALESCE(t.environment,'') FROM task_run r
 JOIN task t ON t.project=r.project AND t.id=r.task_id
 WHERE r.status IN ('PENDING','AVAILABLE') ORDER BY r.project,r.id";
const FAIL: &str = "UPDATE task_run SET status='FAILED',updated_at=clock_timestamp(),
 result=jsonb_build_object('detail',$3::text) WHERE project=$1 AND id=$2
 AND status IN ('PENDING','AVAILABLE')";
pub(super) const CLAIM: &str = "INSERT INTO plan_webhook_delivery(project,plan_id,event_type)
 VALUES ($1,$2,'PIPELINE_FAILED') ON CONFLICT(project,plan_id) DO NOTHING";

pub(super) async fn fail_waiting(
    db: &RequestDb,
    count: i32,
    service: super::AuthService,
) -> Result<(), Error> {
    let detail = format!(
        "multiple Bytebase server replicas detected ({count}) sharing the metadata database, but HA is not enabled in license; scale Bytebase server down to 1 replica or upgrade to an HA license"
    );
    db.run(move |conn| {
        Box::pin(async move {
            let mut plans = BTreeMap::new();
            // A cancellation or claim between the list and the update wins.
            // Each transition commits independently, including across replicas.
            let rows = conn.query(WAITING, &[]).await?;
            for row in &rows {
                let project: &str = row.get(0);
                let id: i64 = row.get(1);
                match conn.execute(FAIL, &[&project, &id, &detail]).await {
                    Ok(1) => {
                        plans
                            .entry((project, row.get::<_, i64>(2)))
                            .or_insert_with(|| row.get::<_, &str>(3));
                    }
                    Ok(_) => {}
                    Err(_) => eprintln!("failed to update task run for replica limit"),
                }
            }
            for ((project, plan), environment) in plans {
                match conn.execute(CLAIM, &[&project, &plan]).await {
                    Ok(1) => service.rollout_notification(project, plan, Some(environment)),
                    Ok(_) => {}
                    Err(_) => eprintln!("failed to claim pipeline failure notification"),
                }
            }
            Ok(())
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grace_tracks_only_periodic_failures_and_resets_on_success() {
        let start = Instant::now();
        let mut g = Grace::default();
        let mut observe =
            |t, periodic, count| g.observe(start + Duration::from_secs(t), periodic, count);
        assert_eq!(observe(0, false, Some(2)), Action::Wait);
        assert_eq!(observe(600, true, Some(2)), Action::Wait);
        assert_eq!(observe(1199, true, Some(3)), Action::Wait);
        assert_eq!(observe(1200, false, Some(3)), Action::Wait);
        assert_eq!(observe(1200, true, Some(3)), Action::Fail(3));
        assert_eq!(observe(1205, true, Some(2)), Action::Fail(2));
        assert_eq!(observe(1206, false, None), Action::Scan);
        assert_eq!(observe(1210, true, Some(2)), Action::Wait);
        assert_eq!(observe(1809, true, Some(2)), Action::Wait);
        assert_eq!(observe(1810, true, None), Action::Scan);
        assert_eq!(observe(1815, true, Some(2)), Action::Wait);
    }
}
