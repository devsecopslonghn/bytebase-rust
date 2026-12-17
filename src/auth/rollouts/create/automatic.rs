//! Post-commit handoff from completed plan checks to the rollout workflow.
use super::{AuthService, ConnectError, Input, RequestDb, approved, pipeline, version, write};
use crate::auth::rollouts::stored;
use std::time::{Duration, Instant};

mod review;

#[derive(Clone, Copy)]
pub(super) struct Guard {
    pub generation: Option<i64>,
    pub review_v2: bool,
    pub needs_review: bool,
}

const ELIGIBLE: &str = r#"SELECT p.workspace,pl.config::text,i.id,i.creator,i.payload::text,
 COALESCE((p.setting->>'requireIssueApproval')::bool,false),r.status,r.payload::text,
 EXISTS(SELECT FROM issue_comment ic WHERE ic.project=i.project AND ic.issue_id=i.id
        AND ic.thread_state='OPEN')
 FROM plan pl JOIN project p ON p.resource_id=pl.project
 JOIN issue i ON i.project=pl.project AND i.plan_id=pl.id
 LEFT JOIN plan_check_run c ON c.project=pl.project AND c.plan_id=pl.id
 LEFT JOIN review_run r ON r.project=i.project AND r.issue_id=i.id
 WHERE pl.project=$1 AND pl.id=$2 AND NOT p.deleted AND NOT pl.deleted
 AND i.type='DATABASE_CHANGE' AND i.status<>'CANCELED'
 AND c.xmin::text::bigint IS NOT DISTINCT FROM $3
 AND (c.plan_id IS NULL OR COALESCE((c.result->>'approvalInputVersion')::bigint,0)<>COALESCE((pl.config->>'approvalInputVersion')::bigint,0)
 OR (c.status='DONE' AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(c.result->'results') a WHERE a->>'status' IN ('ERROR','3'))))
"#;

impl AuthService {
    /// Match the source bus capacity. The consumer has no copy of the
    /// sender, so dropping the service closes the queue.
    pub fn with_rollout_checks(mut self, workers: &mut tokio::task::JoinSet<()>) -> Self {
        let worker = self.clone();
        let (send, mut receive) = tokio::sync::mpsc::channel::<(String, i64)>(100);
        self.rollout_checks = Some(send);
        workers.spawn(async move {
            while let Some((project, plan)) = receive.recv().await {
                let db = RequestDb::new(
                    worker.pool.clone(),
                    Some(Instant::now() + Duration::from_secs(20)),
                );
                // The same eligibility query handles retries and thread
                // resolutions, including an absent or obsolete check.
                let result = db.query(
                    "SELECT COALESCE((pl.config->>'approvalInputVersion')::bigint,0),c.xmin::text::bigint
                     FROM plan pl LEFT JOIN plan_check_run c ON c.project=pl.project AND c.plan_id=pl.id
                     WHERE pl.project=$1 AND pl.id=$2".into(),
                    vec![Box::new(project.clone()),Box::new(plan)],
                ).await;
                match result {
                    Ok(rows) => {
                        if let Some(row) = rows.first()
                            && worker
                                .rollout_after_check(project, plan, row.get(0), row.get(1))
                                .await
                                .is_err()
                        {
                            eprintln!("failed to check rollout after rollout request");
                        }
                    }
                    Err(_) => {
                        eprintln!("failed to read current plan check after rollout request")
                    }
                }
            }
        });
        self
    }

    pub(in crate::auth) async fn rollout_after_check(
        &self,
        project: String,
        plan: i64,
        expected: i64,
        generation: Option<i64>,
    ) -> Result<(), ConnectError> {
        let db = RequestDb::new(
            self.pool.clone(),
            Some(Instant::now() + Duration::from_secs(20)),
        );
        let error = || ConnectError::internal("failed to load automatic rollout inputs");
        let rows = db
            .query(
                ELIGIBLE.into(),
                vec![
                    Box::new(project.clone()),
                    Box::new(plan),
                    Box::new(generation),
                ],
            )
            .await
            .map_err(|_| error())?;
        let [row] = rows.as_slice() else {
            return Ok(());
        };
        let config = stored("bytebase.store.PlanConfig", row.get(1)).map_err(|_| error())?;
        let specs = config["specs"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if config["hasRollout"] == true
            || version(&config) != expected
            || specs.is_empty()
            || specs
                .iter()
                .any(|spec| !spec["changeDatabaseConfig"].is_object())
        {
            return Ok(());
        }
        let issue = stored("bytebase.store.Issue", row.get(4)).map_err(|_| error())?;
        if issue["draft"] == true || !approved(&issue["approval"], expected)? {
            return Ok(());
        }
        let needs_review = specs.iter().any(|s| {
            s["changeDatabaseConfig"]["release"]
                .as_str()
                .is_none_or(str::is_empty)
        });
        // A stale review must restart even with open findings. Completing
        // it inline can supersede them, so only use the original thread
        // snapshot while the current review is unchanged.
        let mut open: bool = row.get(8);
        if self.review_v2 {
            let latest = row
                .get::<_, Option<&str>>(7)
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| error())?;
            match latest {
                Some(payload) if version(&payload) == expected => {
                    if row.get::<_, &str>(6) != "DONE" {
                        return Ok(());
                    }
                }
                None if !needs_review => {}
                _ => {
                    let instances =
                        pipeline::review_instances(&db, row.get(0), &project, specs).await?;
                    if instances.is_empty() && needs_review && latest.is_none() {
                        return Ok(());
                    }
                    let request = review::Review {
                        project: project.clone(),
                        plan,
                        issue: row.get(2),
                        generation,
                        expected,
                        instances,
                        replica: self.replica_id.to_string(),
                    };
                    if !request.complete(&db).await? {
                        self.review_runs.notify_one();
                        return Ok(());
                    }
                    if open {
                        open = !db.query_static(
                            "SELECT 1 FROM issue_comment WHERE project=$1 AND issue_id=$2::bigint AND thread_state='OPEN' LIMIT 1",
                            vec![Box::new(project.clone()),Box::new(row.get::<_,i64>(2))],
                        ).await.map_err(|_|error())?.is_empty();
                    }
                }
            }
        }
        // Do not make unrelated plans wait on a blocked plan's writer.
        // persist still checks again under lock for newly opened threads.
        if open {
            return Ok(());
        }
        let tasks = pipeline::build(&db, row.get(0), &project, &config, None).await?;
        let input = Input {
            automatic: Some(Guard {
                generation,
                review_v2: self.review_v2,
                needs_review,
            }),
            project,
            plan,
            config,
            required: row.get(5),
            issue: Some(row.get(2)),
            approval: issue["approval"].clone(),
        };
        if write::commit(&db, input, tasks, row.get(3)).await? {
            self.pending_tasks.notify_one();
        }
        Ok(())
    }
}
