//! Claim only attempts that fail freshness checks before a driver is needed.
use super::{AuthService, Duration, Error, Instant, RequestDb};

// A valid migration must stay AVAILABLE until its executor exists. The
// freshness snapshot and claim share a statement and never lock a target DB.
const CLAIM: &str = "WITH blocked AS (
 SELECT r.project,r.id,t.instance,t.db_name,COALESCE(t.environment,'') AS environment,d.project AS actual_project,
        COALESCE(d.environment,i.environment) AS actual_env
 FROM task_run r JOIN task t ON t.project=r.project AND t.id=r.task_id
 JOIN project p ON p.resource_id=r.project
 JOIN instance i ON i.resource_id=t.instance
 LEFT JOIN db d ON d.instance=t.instance AND d.name=t.db_name AND NOT d.deleted
 WHERE r.status='AVAILABLE' AND NOT p.deleted AND NOT i.deleted
 AND t.type='DATABASE_MIGRATE' AND t.db_name IS NOT NULL
 AND (d.project IS NULL OR d.project<>r.project
      OR (t.environment<>'' AND COALESCE(d.environment,i.environment)<>t.environment))
 ORDER BY r.project,r.id LIMIT 64 FOR UPDATE OF r SKIP LOCKED
)
UPDATE task_run r SET status='RUNNING',updated_at=now(),replica_id=$1
 FROM blocked b WHERE r.project=b.project AND r.id=b.id AND r.status='AVAILABLE'
 RETURNING r.project,r.id,b.instance,b.db_name,b.environment,b.actual_project,b.actual_env";

const FAIL: &str = "UPDATE task_run SET status='FAILED',updated_at=clock_timestamp(),
 result=jsonb_build_object('detail',$4::text)
 WHERE project=$1 AND id=$2 AND status='RUNNING' AND replica_id=$3";

async fn check_targets(db: &RequestDb, replica: String) -> Result<(), Error> {
    db.run(move |conn| Box::pin(async move{
        for row in conn.query(CLAIM,&[&replica]).await? {
            let project:&str=row.get(0);
            let id:i64=row.get(1);
            let instance:&str=row.get(2);
            let database:&str=row.get(3);
            let expected:&str=row.get(4);
            let detail=match row.get::<_,Option<&str>>(5) {
                None=>format!("target database {database:?} on instance {instance:?} has been deleted"),
                Some(owner) if owner!=project=>format!("target database belongs to project {owner:?}, but plan belongs to project {project:?}"),
                Some(_)=>{
                    let actual:&str=row.get(6);
                    format!("target database is in environment {actual:?}, but task expected environment {expected:?}")
                }
            };
            if conn.execute(FAIL,&[&project,&id,&replica,&detail]).await.is_err(){
                eprintln!("failed to record task drift");
            }
        }
        Ok(())
    })).await
}

impl AuthService {
    pub async fn run_available_tasks(self) {
        let period = Duration::from_secs(5);
        let mut poll = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=poll.tick()=>{},
                _=self.available_tasks.notified()=>{},
            }
            let db = RequestDb::new(
                self.pool.clone(),
                Some(Instant::now() + Duration::from_secs(20)),
            );
            if !self.can_scan_runs(&db).await {
                continue;
            }
            if check_targets(&db, self.replica_id.to_string())
                .await
                .is_err()
            {
                eprintln!("failed to check task targets");
            }
            if super::executor::process(&db, self.replica_id.to_string())
                .await
                .is_err()
            {
                eprintln!("failed to check migration prerequisites");
            }
        }
    }
}
