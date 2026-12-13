//! Plan-check transitions that require no live SQL analyzer.
use super::{AuthService, RequestDb, resource_ids};
use crate::auth::{
    database_groups,
    session_policy::{SessionPolicy, now_seconds},
};
use serde_json::{Value, json};
use std::time::Duration;

const PENDING: &str = "SELECT r.project,r.id,p.workspace,pl.config::text,
 COALESCE((r.result->>'approvalInputVersion')::bigint,0),
 COALESCE((pl.config->>'approvalInputVersion')::bigint,0),
 COALESCE((p.setting->>'ciSamplingSize')::int,0),
 (SELECT count(*) FROM replica_heartbeat WHERE last_heartbeat>now()-interval '30 seconds')>1
 FROM plan_check_run r JOIN project p ON p.resource_id=r.project
 JOIN plan pl ON pl.project=r.project AND pl.id=r.plan_id
 WHERE NOT p.deleted AND r.status='AVAILABLE'
 AND (r.project,r.id)>($1,$2) ORDER BY r.project,r.id LIMIT 64";

// A preview must not consume work that requires the full SQL executor.
// Recheck the previewed inputs when claiming. Both transitions commit
// together so a shutdown cannot strand a partially handled run.
const CLAIM: &str = "UPDATE plan_check_run r SET status='RUNNING',updated_at=now()
 WHERE r.project=$1 AND r.id=$2 AND (r.project,r.id) IN (
 SELECT c.project,c.id FROM plan_check_run c
 JOIN plan pl ON pl.project=c.project AND pl.id=c.plan_id
 JOIN project p ON p.resource_id=c.project
 WHERE c.project=$1 AND c.id=$2 AND NOT p.deleted AND c.status='AVAILABLE'
 AND COALESCE((c.result->>'approvalInputVersion')::bigint,0)=$3
 AND pl.config=$4::text::jsonb FOR UPDATE OF c SKIP LOCKED)";
const FINISH: &str = "UPDATE plan_check_run SET status=$4,result=$5::text::jsonb,updated_at=now()
 WHERE project=$1 AND id=$2 AND status='RUNNING'
 AND COALESCE((result->>'approvalInputVersion')::bigint,0)=$3";

struct Outcome(&'static str, Value);

fn missing_sheet(target: &str, sha: &str, kind: &str) -> Value {
    let mut advice = json!({"status":"ERROR","target":target,"type":kind,"title":"Check failed",
        "content":format!("sheet full {sha} not found"),"code":1});
    if !sha.is_empty() {
        advice["sheetSha256"] = json!(sha)
    }
    advice
}

// Rule review V2 replaces advice on supported engines. In development,
// turning off the SYNTAX rule restores the V1 advice executor.
const COVERED:&str="SELECT CASE WHEN i.project IS NULL THEN '' ELSE 'projects/'||i.project||'/' END
 ||'instances/'||i.resource_id||'/databases/'||d.name
 FROM db d JOIN instance i ON i.resource_id=d.instance
 WHERE i.workspace=$1 AND d.project=$2 AND NOT i.deleted AND NOT d.deleted
 AND (i.project IS NULL OR i.project=d.project)
 AND i.metadata->>'engine' IN ('POSTGRES','MSSQL','MYSQL','MARIADB','TIDB','SNOWFLAKE','OCEANBASE','ORACLE')
 AND ($3::boolean OR COALESCE((SELECT EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(pol.payload->'rules') rule WHERE rule IN ('SYNTAX','1'))
    FROM policy pol WHERE pol.workspace=$1 AND pol.type='REVIEW_RULE' AND pol.enforce
    AND ((pol.resource_type='PROJECT' AND pol.resource='projects/'||$2)
    OR (pol.resource_type='WORKSPACE' AND pol.resource='workspaces/'||$1))
    ORDER BY pol.resource_type LIMIT 1),true))
 AND (CASE WHEN i.project IS NULL THEN '' ELSE 'projects/'||i.project||'/' END
 ||'instances/'||i.resource_id||'/databases/'||d.name)=ANY($4)";

#[derive(Clone, Copy)]
enum Review {
    Legacy,
    Development,
    Cloud,
}

async fn evaluate(review: Review, db: &RequestDb, row: &tokio_postgres::Row) -> Option<Outcome> {
    if row.get::<_, i64>(4) != row.get::<_, i64>(5) {
        return Some(Outcome("CANCELED", json!({"error":"stale plan check run"})));
    }
    let project: &str = row.get(0);
    let ws: &str = row.get(2);
    let config: Value = serde_json::from_str(row.get(3)).ok()?;
    let limit = usize::try_from(row.get::<_, i32>(6)).unwrap_or_default();
    let mut results = Vec::new();
    for spec in config["specs"].as_array().into_iter().flatten() {
        if spec.get("createDatabaseConfig").is_some() {
            continue;
        }
        let change = spec.get("changeDatabaseConfig")?;
        if change["release"].as_str().is_some_and(|v| !v.is_empty()) {
            continue;
        }
        let mut targets = change["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        if let [name] = targets.as_slice()
            && let Ok([owner, key]) = resource_ids(name, ["projects", "databaseGroups"])
        {
            if owner != project {
                return None;
            }
            let group = match database_groups::load_group(db, ws, project, key, true).await {
                Ok(v) => v,
                Err(e) if e.code == connectrpc::ErrorCode::NotFound => {
                    return Some(Outcome(
                        "FAILED",
                        json!({"error":format!("database group {name:?} not found")}),
                    ));
                }
                Err(_) => return None,
            };
            targets = group
                .matched_databases
                .iter()
                .map(|d| d.name.clone())
                .collect();
        }
        if limit > 0 {
            targets.truncate(limit)
        }
        if targets.is_empty() {
            continue;
        }
        let sha = change["sheetSha256"].as_str().unwrap_or_default();
        if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            let sheets = db
                .query(
                    "SELECT 1 FROM sheet_blob WHERE sha256=decode($1,'hex')".into(),
                    vec![Box::new(sha.to_owned())],
                )
                .await
                .ok()?;
            if !sheets.is_empty() {
                return None;
            }
        }
        let mut covered = std::collections::HashSet::new();
        if !matches!(review, Review::Legacy) {
            let rows = db
                .query(
                    COVERED.into(),
                    vec![
                        Box::new(ws.to_owned()),
                        Box::new(project.to_owned()),
                        Box::new(matches!(review, Review::Cloud)),
                        Box::new(targets.clone()),
                    ],
                )
                .await
                .ok()?;
            covered.extend(rows.iter().map(|r| r.get::<_, String>(0)));
        }
        for target in targets {
            if !covered.contains(&target) {
                results.push(missing_sheet(
                    &target,
                    sha,
                    "PLAN_CHECK_TYPE_STATEMENT_ADVISE",
                ));
            }
            results.push(missing_sheet(
                &target,
                sha,
                "PLAN_CHECK_TYPE_STATEMENT_SUMMARY_REPORT",
            ));
        }
    }
    let mut report = json!({});
    if !results.is_empty() {
        report["results"] = Value::Array(results)
    }
    Some(Outcome("DONE", report))
}

impl AuthService {
    pub async fn run_plan_check_worker(self, mode: crate::auth::session_policy::LicenseMode) {
        let review = match mode {
            crate::auth::session_policy::LicenseMode::Development => Review::Development,
            _ if self.saas => Review::Cloud,
            _ => Review::Legacy,
        };
        let mut cursor = (String::new(), 0i64);
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let db = RequestDb::new(
                self.pool.clone(),
                Some(std::time::Instant::now() + Duration::from_secs(20)),
            );
            let Ok(rows) = db
                .query(
                    PENDING.into(),
                    vec![Box::new(cursor.0.clone()), Box::new(cursor.1)],
                )
                .await
            else {
                continue;
            };
            for row in &rows {
                let project: String = row.get(0);
                let id: i64 = row.get(1);
                cursor = (project.clone(), id);
                if !self.saas
                    && row.get::<_, bool>(7)
                    && !SessionPolicy::new(self.pool.clone(), self.license.clone())
                        .effective(row.get(2), now_seconds())
                        .await
                        .ha
                {
                    continue;
                }
                let Some(Outcome(status, mut result)) = evaluate(review, &db, row).await else {
                    continue;
                };
                let version: i64 = row.get(4);
                if version != 0 {
                    result["approvalInputVersion"] = json!(version.to_string())
                }
                let original: String = row.get(3);
                let write = db
                    .run(move |client| {
                        Box::pin(async move {
                            let tx = client.transaction().await?;
                            if tx
                                .execute(CLAIM, &[&project, &id, &version, &original])
                                .await?
                                == 1
                                && tx
                                    .execute(
                                        FINISH,
                                        &[&project, &id, &version, &status, &result.to_string()],
                                    )
                                    .await?
                                    == 1
                            {
                                tx.commit().await?;
                            }
                            Ok(())
                        })
                    })
                    .await;
                if write.is_err() {
                    eprintln!("failed to finalize plan check")
                }
            }
            if rows.len() < 64 {
                cursor = (String::new(), 0)
            }
        }
    }
}
