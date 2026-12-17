//! Claim review slots that need neither a live SQL evaluator nor a model.
mod findings;
mod projections;
mod rules;
mod unsynced;
use super::{AuthService, RequestDb, completion};
use crate::store::request::Error;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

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
       WHERE ins.workspace=p.workspace AND db.project=r.project AND NOT ins.deleted AND NOT db.deleted
       AND ins.metadata->>'engine'=ANY($2::text[])
       AND (ins.project IS NULL OR ins.project=db.project)
       AND target=COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||db.name
    )
 )))
 ORDER BY r.project,r.issue_id LIMIT 1 FOR UPDATE OF r SKIP LOCKED
)
UPDATE review_run r SET status='RUNNING',updated_at=now(),replica_id=$1
 FROM candidate c WHERE r.project=c.project AND r.issue_id=c.issue_id AND r.status='AVAILABLE'
 RETURNING r.project,r.issue_id,r.attempt"#;

struct Claim {
    project: String,
    issue: i64,
    attempt: i32,
    findings: Vec<serde_json::Value>,
}

impl AuthService {
    pub async fn run_review_worker(self) {
        let mut poll = tokio::time::interval(Duration::from_secs(5));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // A locked finding must not block another issue's completion.
        // Bound the number of result transactions borrowing pool clients.
        const CAPACITY: usize = 2;
        let mut running = JoinSet::new();
        let mut cursor = projections::Cursor::default();
        loop {
            tokio::select! {
                _=poll.tick()=>{},
                _=self.review_runs.notified()=>{},
                Some(result) = running.join_next(), if !running.is_empty() => {
                    if !matches!(result, Ok(Ok(()))) {
                        eprintln!("failed to complete review run");
                    }
                }
            }
            if running.len() >= CAPACITY {
                continue;
            }
            let db = self.review_db();
            if !self.review_v2 || !self.can_scan_runs(&db).await {
                continue;
            }
            for _ in 0..64 {
                if running.len() >= CAPACITY {
                    break;
                }
                match self.process_review(&mut running, &mut cursor).await {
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

    async fn process_review(
        &self,
        running: &mut JoinSet<Result<(), Error>>,
        cursor: &mut projections::Cursor,
    ) -> Result<bool, Error> {
        let db = self.review_db();
        let replica = self.replica_id.to_string();
        let rows = db
            .query(
                CLAIM.into(),
                vec![
                    Box::new(replica.clone()),
                    Box::new(crate::auth::engine_checks::without_reviewer()),
                ],
            )
            .await?;
        let claim = if let Some(row) = rows.first() {
            Claim {
                project: row.get(0),
                issue: row.get(1),
                attempt: row.get(2),
                findings: Vec::new(),
            }
        } else if let Some((project, issue, completed)) =
            unsynced::process(&db, replica.clone()).await?
        {
            if completed {
                self.check_review_rollout(&self.review_db(), project, issue)
                    .await?;
            }
            return Ok(true);
        } else if let Some(job) = cursor.claim(&db, &replica).await? {
            job
        } else {
            return Ok(false);
        };
        let worker = self.clone();
        running.spawn(async move { worker.complete_review(claim, replica).await });
        Ok(true)
    }

    async fn complete_review(&self, claim: Claim, replica: String) -> Result<(), Error> {
        // The scheduler owns an admitted completion until shutdown. Expiring
        // the scan deadline while waiting for an earlier finding would orphan
        // a RUNNING attempt on a live replica. JoinSet bounds the borrowers
        // and dropping it cancels RequestDb, including the open transaction.
        let db = RequestDb::new(self.pool.clone(), None);
        let Claim {
            project,
            issue,
            attempt,
            findings,
        } = claim;
        let key = project.clone();
        let completed = db
            .run(move |client| {
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    completion::lock_results(&tx, &key, issue).await?;
                    if !completion::finish(&tx, &key, issue, &replica, attempt, findings).await? {
                        return Ok(false);
                    }
                    tx.commit().await?;
                    Ok(true)
                })
            })
            .await?;
        if completed {
            self.check_review_rollout(&self.review_db(), project, issue)
                .await?;
        }
        Ok(())
    }

    async fn check_review_rollout(
        &self,
        db: &RequestDb,
        project: String,
        issue: i64,
    ) -> Result<(), Error> {
        // Completion may resolve the last open finding even when the
        // plan has no check. Re-read the link after committing results.
        let rows = db
            .query_static(
                "SELECT plan_id FROM issue WHERE project=$1 AND id=$2 AND plan_id IS NOT NULL",
                vec![Box::new(project.clone()), Box::new(issue)],
            )
            .await?;
        if let (Some(queue), Some(row)) = (&self.rollout_checks, rows.first()) {
            queue
                .send((project, row.get(0)))
                .await
                .map_err(|_| Error::Other("review rollout queue closed".into()))?;
        }
        Ok(())
    }
}
