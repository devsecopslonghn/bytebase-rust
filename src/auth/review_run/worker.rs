//! Claim review slots that need neither a live SQL evaluator nor a model.
mod unsynced;
use super::{AuthService, RequestDb, completion};
use crate::store::request::Error;
use std::time::{Duration, Instant};

// Scope the preview to direct targets. Unknown groups, engines, disabled
// instances and missing databases must not silently produce clean reviews.
const CLAIM: &str = r#"WITH candidate AS (
 SELECT r.project,r.issue_id FROM review_run r
 JOIN issue i ON i.project=r.project AND i.id=r.issue_id
 JOIN project p ON p.resource_id=r.project
 JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
 WHERE r.status='AVAILABLE' AND NOT p.deleted
 AND NOT EXISTS(SELECT FROM setting WHERE workspace=p.workspace AND name='AI'
   AND value @> '{"enabled":true,"sqlReviewEnabled":true}')
 AND COALESCE((r.payload->>'approvalInputVersion')::bigint,0)
     =COALESCE((pl.config->>'approvalInputVersion')::bigint,0)
 AND (COALESCE((
   SELECT NOT EXISTS(SELECT FROM jsonb_array_elements_text(pol.payload->'rules') rule
     WHERE rule IN ('SYNTAX','1'))
   FROM policy pol WHERE pol.workspace=p.workspace AND pol.type='REVIEW_RULE' AND pol.enforce
   AND ((pol.resource_type='PROJECT' AND pol.resource='projects/'||r.project)
     OR (pol.resource_type='WORKSPACE' AND pol.resource='workspaces/'||p.workspace))
   ORDER BY pol.resource_type LIMIT 1
 ),false) OR (NOT EXISTS(
    SELECT FROM jsonb_array_elements(pl.config->'specs') spec
    WHERE NOT (spec ? 'changeDatabaseConfig' OR spec ? 'createDatabaseConfig')
    OR EXISTS(SELECT FROM sheet_blob b WHERE b.sha256=CASE WHEN spec#>>'{changeDatabaseConfig,sheetSha256}' ~ '^[0-9a-fA-F]{64}$' THEN decode(spec#>>'{changeDatabaseConfig,sheetSha256}','hex') END
      AND position('gh-ost' in lower(b.content))>0)
 ) AND NOT EXISTS(
    SELECT FROM jsonb_array_elements(pl.config->'specs') spec
    CROSS JOIN LATERAL jsonb_array_elements_text(spec#>'{changeDatabaseConfig,targets}') t(target)
    WHERE COALESCE(spec#>>'{changeDatabaseConfig,release}','')=''
    AND NOT EXISTS(
       SELECT FROM instance ins JOIN db ON db.instance=ins.resource_id
       WHERE ins.workspace=p.workspace AND NOT ins.deleted AND NOT db.deleted
       AND ins.metadata->>'engine' IN ('CLICKHOUSE','REDIS')
       AND (ins.project IS NULL OR ins.project=db.project)
       AND target=COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||db.name
    )
 )))
 ORDER BY r.project,r.issue_id LIMIT 1 FOR UPDATE OF r SKIP LOCKED
)
UPDATE review_run r SET status='RUNNING',updated_at=now(),replica_id=$1
 FROM candidate c WHERE r.project=c.project AND r.issue_id=c.issue_id AND r.status='AVAILABLE'
 RETURNING r.project,r.issue_id,r.attempt"#;

const CHECK:&str="SELECT pl.id,COALESCE((pl.config->>'approvalInputVersion')::bigint,0),c.xmin::text::bigint
 FROM issue i JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
 JOIN plan_check_run c ON c.project=pl.project AND c.plan_id=pl.id
 WHERE i.project=$1 AND i.id=$2 AND c.status='DONE'
 AND COALESCE((c.result->>'approvalInputVersion')::bigint,0)=COALESCE((pl.config->>'approvalInputVersion')::bigint,0)";

impl AuthService {
    pub async fn run_review_worker(self) {
        let mut poll = tokio::time::interval(Duration::from_secs(5));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=poll.tick()=>{},
                _=self.review_runs.notified()=>{}
            }
            let db = self.review_db();
            if !self.review_v2 || !self.can_scan_runs(&db).await {
                continue;
            }
            for _ in 0..64 {
                match self.process_review().await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => {
                        eprintln!("failed to process review run");
                        break;
                    }
                }
            }
        }
    }

    fn review_db(&self) -> RequestDb {
        RequestDb::new(
            self.pool.clone(),
            Some(Instant::now() + Duration::from_secs(20)),
        )
    }

    async fn process_review(&self) -> Result<bool, Error> {
        let db = self.review_db();
        let replica = self.replica_id.to_string();
        let rows = db
            .query(CLAIM.into(), vec![Box::new(replica.clone())])
            .await?;
        let Some(row) = rows.first() else {
            let Some((project, issue, completed)) = unsynced::process(&db, replica).await? else {
                return Ok(false);
            };
            if completed {
                self.check_review_rollout(&db, project, issue).await?;
            }
            return Ok(true);
        };
        let project: String = row.get(0);
        let issue: i64 = row.get(1);
        let attempt: i32 = row.get(2);
        let key = project.clone();
        let completed = db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    completion::lock_results(&tx, &key, issue).await?;
                    if !completion::finish_empty(&tx, &key, issue, &replica, attempt).await? {
                        return Ok(false);
                    }
                    tx.commit().await?;
                    Ok(true)
                })
            })
            .await?;
        if completed {
            self.check_review_rollout(&db, project, issue).await?;
        }
        Ok(true)
    }

    async fn check_review_rollout(
        &self,
        db: &RequestDb,
        project: String,
        issue: i64,
    ) -> Result<(), Error> {
        let checks = db
            .query(
                CHECK.into(),
                vec![Box::new(project.clone()), Box::new(issue)],
            )
            .await?;
        if let Some(check) = checks.first() {
            self.rollout_after_check(project, check.get(0), check.get(1), check.get(2))
                .await
                .map_err(|_| Error::Other("review rollout failed".into()))?;
        }
        Ok(())
    }
}
