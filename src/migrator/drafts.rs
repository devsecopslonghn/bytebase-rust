//! Backfill the missing review issues for UI plans (migration 3.21.1).
use super::{Client, Result};
use std::time::SystemTime;

const PAGE: i64 = 100;
const CANDIDATES: &str = r#"
        SELECT plan.id, plan.creator, plan.project, plan.name, plan.description
        FROM plan
        WHERE NOT plan.deleted
          AND COALESCE(plan.config->>'hasRollout', 'false') = 'false'
          AND plan.created_at >= $1::TIMESTAMPTZ - INTERVAL '30 days'
          AND plan.project = $2
          AND ($3::BIGINT[] IS NULL OR plan.id = ANY($3))
          AND ($4::BIGINT IS NULL OR plan.id > $4)
          AND ($5::BIGINT IS NULL OR plan.id <= $5)
          AND NOT EXISTS (
              SELECT 1
              FROM issue linked_issue
              WHERE linked_issue.project = plan.project
                AND linked_issue.plan_id = plan.id
          )
          AND jsonb_typeof(plan.config->'specs') = 'array'
          AND jsonb_array_length(plan.config->'specs') > 0
          AND (
              NOT EXISTS (
                  SELECT 1
                  FROM jsonb_array_elements(plan.config->'specs') AS spec
                  WHERE jsonb_typeof(spec->'createDatabaseConfig') IS DISTINCT FROM 'object'
                     OR spec ? 'changeDatabaseConfig'
                     OR spec ? 'exportDataConfig'
              )
              OR NOT EXISTS (
                  SELECT 1
                  FROM jsonb_array_elements(plan.config->'specs') AS spec
                  WHERE jsonb_typeof(spec->'changeDatabaseConfig') IS DISTINCT FROM 'object'
                     OR spec ? 'createDatabaseConfig'
                     OR spec ? 'exportDataConfig'
                     OR NULLIF(spec->'changeDatabaseConfig'->>'release', '') IS NOT NULL
              )
          )
        ORDER BY plan.project, plan.id"#;

pub(super) async fn backfill(db: &mut Client) -> Result<()> {
    let at: SystemTime = db.query_one("SELECT CURRENT_TIMESTAMP", &[]).await?.get(0);
    let mut after = String::new();
    let query = format!("{CANDIDATES} LIMIT $6");
    loop {
        let ids:Vec<String>=db.query("SELECT resource_id FROM project WHERE resource_id>$1 ORDER BY resource_id LIMIT $2",&[&after,&PAGE]).await?
            .into_iter().map(|r|r.get(0)).collect();
        let Some(last) = ids.last() else {
            return Ok(());
        };
        after.clone_from(last);

        // Capture the upper bounds together, independently of each later batch.
        let tx = db.transaction().await?;
        let locked: Vec<String> = tx
            .query(
                "SELECT resource_id FROM project WHERE resource_id=ANY($1)
            ORDER BY resource_id FOR NO KEY UPDATE",
                &[&ids],
            )
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        let bounds=tx.query("SELECT p.project_id,x.id FROM unnest($1::text[]) p(project_id)
            CROSS JOIN LATERAL (SELECT id FROM plan WHERE project=p.project_id ORDER BY id DESC LIMIT 1) x
            ORDER BY p.project_id",&[&locked]).await?;
        tx.commit().await?;
        for row in bounds {
            let project: &str = row.get(0);
            let high: i64 = row.get(1);
            let mut cursor = 0_i64;
            loop {
                let plans: Vec<i64> = db
                    .query(
                        &query,
                        &[&at, &project, &None::<Vec<i64>>, &cursor, &high, &PAGE],
                    )
                    .await?
                    .into_iter()
                    .map(|p| p.get(0))
                    .collect();
                let Some(last) = plans.last() else { break };
                batch(db, at, project, &plans).await?;
                cursor = *last;
            }
        }
    }
}

async fn batch(db: &mut Client, at: SystemTime, project: &str, plans: &[i64]) -> Result<()> {
    let tx = db.transaction().await?;
    for id in plans {
        tx.query_one(
            "SELECT pg_advisory_xact_lock(1005,hashtext($1))",
            &[&format!("{project}/{id}")],
        )
        .await?;
    }
    // A rolling upgrade may still have writers. Recheck eligibility after
    // locking each plan and before serializing this project's issue IDs.
    let query = format!("{CANDIDATES} FOR UPDATE OF plan");
    let rows = tx
        .query(&query, &[&at, &project, &plans, &None::<i64>, &None::<i64>])
        .await?;
    if !rows.is_empty() {
        tx.query_one(
            "SELECT resource_id FROM project WHERE resource_id=$1 FOR NO KEY UPDATE",
            &[&project],
        )
        .await?;
        let mut next: i64 = tx
            .query_one(
                "SELECT GREATEST(COALESCE(MAX(id),0),100) FROM issue WHERE project=$1",
                &[&project],
            )
            .await?
            .get(0);
        let insert=tx.prepare(r#"INSERT INTO issue
            (id,creator,created_at,updated_at,project,plan_id,name,status,type,description,payload,ts_vector)
            VALUES ($1,$2,$3,$3,$4,$5,$6,'OPEN','DATABASE_CHANGE',$7,'{"draft":true}',to_tsvector('simple',$6||' '||$7))"#).await?;
        for row in rows {
            next = next.checked_add(1).ok_or("project issue ID exhausted")?;
            let plan: i64 = row.get(0);
            let creator: &str = row.get(1);
            let name: &str = row.get(3);
            let description: &str = row.get(4);
            tx.execute(
                &insert,
                &[&next, &creator, &at, &project, &plan, &name, &description],
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}
