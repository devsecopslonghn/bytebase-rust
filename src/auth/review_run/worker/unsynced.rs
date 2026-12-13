//! A missing schema fails the run before SQL analysis. Restrict this
//! path to known direct targets, with no unresolved evaluation units.
use super::{Error, RequestDb};

const CLAIM: &str = r#"WITH candidate AS (
 SELECT r.project,r.issue_id,units.total,units.missing,units.details
 FROM review_run r JOIN issue i ON i.project=r.project AND i.id=r.issue_id
 JOIN project p ON p.resource_id=r.project
 JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
 CROSS JOIN LATERAL (
  SELECT count(*) AS total,count(*) FILTER(WHERE failed) AS missing,
   (array_agg(target ORDER BY spec_idx,target_idx) FILTER(WHERE failed))[1:3] AS details,
   bool_and(safe) AS supported
  FROM (
   SELECT spec_idx,target_idx,target,
      ins.metadata->>'engine' IN ('POSTGRES','MYSQL') AND ds.instance IS NULL AS failed,
      ins.resource_id IS NOT NULL AND d.name IS NOT NULL AND b.sha256 IS NOT NULL
      AND position('gh-ost' IN lower(b.content))=0
      AND COALESCE(ins.metadata->>'engine','') IN ('POSTGRES','MYSQL','CLICKHOUSE','REDIS')
      AND (ds.instance IS NULL OR ins.metadata->>'engine' IN ('CLICKHOUSE','REDIS')) AS safe
   FROM jsonb_array_elements(pl.config->'specs') WITH ORDINALITY specs(spec,spec_idx)
   CROSS JOIN LATERAL jsonb_array_elements_text(spec#>'{changeDatabaseConfig,targets}') WITH ORDINALITY t(target,target_idx)
   LEFT JOIN sheet_blob b ON b.sha256=CASE WHEN spec#>>'{changeDatabaseConfig,sheetSha256}' ~ '^[a-fA-F0-9]{64}$'
       THEN decode(spec#>>'{changeDatabaseConfig,sheetSha256}','hex') END
   LEFT JOIN instance ins ON ins.workspace=p.workspace AND NOT ins.deleted
      AND ins.resource_id=CASE WHEN target LIKE 'projects/%' THEN split_part(target,'/',4) ELSE split_part(target,'/',2) END
   LEFT JOIN db d ON d.instance=ins.resource_id AND NOT d.deleted AND d.project=p.resource_id
      AND (ins.project IS NULL OR ins.project=d.project)
      AND target=COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||d.name
   LEFT JOIN db_schema ds ON ds.instance=ins.resource_id AND ds.db_name=d.name
   WHERE COALESCE(spec#>>'{changeDatabaseConfig,release}','')=''
     AND (COALESCE((p.setting->>'ciSamplingSize')::int,0)<=0 OR target_idx<=(p.setting->>'ciSamplingSize')::int)
  ) checks
 ) units
 WHERE r.status='AVAILABLE' AND NOT p.deleted AND units.supported AND units.missing>0
 AND NOT EXISTS(SELECT FROM jsonb_array_elements(pl.config->'specs') spec
    WHERE NOT (spec ? 'changeDatabaseConfig' OR spec ? 'createDatabaseConfig'))
 AND COALESCE((r.payload->>'approvalInputVersion')::bigint,0)=COALESCE((pl.config->>'approvalInputVersion')::bigint,0)
 AND COALESCE((
   SELECT EXISTS(SELECT FROM jsonb_array_elements_text(pol.payload->'rules') rule WHERE rule IN ('SYNTAX','1'))
   FROM policy pol WHERE pol.workspace=p.workspace AND pol.type='REVIEW_RULE' AND pol.enforce
   AND ((pol.resource_type='PROJECT' AND pol.resource='projects/'||r.project)
     OR (pol.resource_type='WORKSPACE' AND pol.resource='workspaces/'||p.workspace))
   ORDER BY pol.resource_type LIMIT 1
 ),true)
 ORDER BY r.project,r.issue_id LIMIT 1 FOR UPDATE OF r SKIP LOCKED
)
UPDATE review_run r SET status='RUNNING',updated_at=now(),replica_id=$1
 FROM candidate c WHERE r.project=c.project AND r.issue_id=c.issue_id AND r.status='AVAILABLE'
 RETURNING r.project,r.issue_id,r.attempt,c.total,c.missing,c.details"#;
const FAIL:&str="UPDATE review_run SET status='FAILED',updated_at=now(),
 payload=jsonb_strip_nulls(jsonb_build_object('approvalInputVersion',payload->'approvalInputVersion',
    'code','FAILED_PRECONDITION','error',$5::text))
 WHERE project=$1 AND issue_id=$2 AND replica_id=$3 AND attempt=$4 AND status='RUNNING'
 RETURNING issue_id";

pub(super) async fn process(
    db: &RequestDb,
    replica: String,
) -> Result<Option<(String, i64, bool)>, Error> {
    let rows = db
        .query(CLAIM.into(), vec![Box::new(replica.clone())])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let project: String = row.get(0);
    let issue: i64 = row.get(1);
    let attempt: i32 = row.get(2);
    let total: i64 = row.get(3);
    let missing: i64 = row.get(4);
    let details: Vec<String> = row.get(5);
    let reasons = details
        .iter()
        .map(|name| format!("{name}: metadata not synced"))
        .collect::<Vec<_>>()
        .join("; ");
    let mut error = format!("{missing} of {total} review units failed: {reasons}");
    if missing > 3 {
        error.push_str(&format!(" (+{} more)", missing - 3));
    }
    let changed = db
        .query(
            FAIL.into(),
            vec![
                Box::new(project.clone()),
                Box::new(issue),
                Box::new(replica),
                Box::new(attempt),
                Box::new(error),
            ],
        )
        .await?;
    Ok(Some((project, issue, !changed.is_empty())))
}
