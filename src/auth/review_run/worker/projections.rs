//! Claim synchronized constant projections and bounded PostgreSQL and MySQL rule reviews.
use super::{Error, RequestDb};
use crate::auth::plans::constant_projections;

const PAGE: &str = r#"SELECT r.project,r.issue_id,b.content,
 pl.config#>>'{specs,0,id}',spec.cfg->>'sheetSha256',ARRAY(SELECT jsonb_array_elements_text(spec.cfg->'targets')),
 (jsonb_array_length(spec.cfg->'targets') BETWEEN 1 AND 16
   AND COALESCE((p.setting->>'ciSamplingSize')::int,0)<=0
   AND pol.payload->'rules' <@ '["SYNTAX","REQUIRE_IS_NULL","REQUIRE_WHERE","DISALLOW_DROP_OBJECT","DISALLOW_TRUNCATE","DISALLOW_RENAME",1,5,6,7,8,10]'
 ) IS TRUE, (pol.payload->'rules')::text,
 ARRAY(SELECT DISTINCT ins.metadata->>'engine' FROM instance ins JOIN db d ON d.instance=ins.resource_id
     WHERE ins.workspace=p.workspace AND NOT ins.deleted AND NOT d.deleted AND d.project=r.project
     AND (spec.cfg->'targets') ? (COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||d.name))
 FROM review_run r
 JOIN issue i ON i.project=r.project AND i.id=r.issue_id
 JOIN project p ON p.resource_id=r.project
 JOIN plan pl ON pl.project=i.project AND pl.id=i.plan_id
 CROSS JOIN LATERAL (SELECT pl.config#>'{specs,0,changeDatabaseConfig}' AS cfg) spec
 JOIN sheet_blob b ON b.sha256=CASE WHEN spec.cfg->>'sheetSha256' ~ '^[0-9a-fA-F]{64}$'
    THEN decode(spec.cfg->>'sheetSha256','hex') END
 JOIN sheet_blob_ref ref ON ref.sha256=b.sha256 AND ref.project=r.project
 LEFT JOIN LATERAL (SELECT payload
    FROM policy pol
    WHERE pol.workspace=p.workspace AND pol.type='REVIEW_RULE' AND pol.enforce
    AND ((pol.resource_type='PROJECT' AND pol.resource='projects/'||r.project)
      OR (pol.resource_type='WORKSPACE' AND pol.resource='workspaces/'||p.workspace))
    ORDER BY pol.resource_type LIMIT 1) pol ON true
 WHERE r.status='AVAILABLE' AND NOT p.deleted AND NOT pl.deleted
 AND (r.project,r.issue_id)>($1,$2)
 AND COALESCE(r.payload->>'approvalInputVersion','0')=COALESCE(pl.config->>'approvalInputVersion','0')
 AND octet_length(b.content)<=65536
 AND jsonb_array_length(pl.config->'specs')=1 AND COALESCE(spec.cfg->>'release','')=''
 AND jsonb_array_length(spec.cfg->'targets')>0
 AND NOT EXISTS(SELECT FROM setting WHERE workspace=p.workspace AND name='AI'
    AND value @> '{"enabled":true,"sqlReviewEnabled":true}')
 AND position('gh-ost' in lower(b.content))=0
 AND COALESCE((
    jsonb_typeof(pol.payload->'rules')='array'
       AND (pol.payload->'rules' @> '["SYNTAX"]' OR pol.payload->'rules' @> '[1]')
       AND pol.payload->'rules' <@ '["SYNTAX","WALK_THROUGH","ONLINE_MIGRATION","PRIOR_BACKUP",
          "REQUIRE_IS_NULL","REQUIRE_WHERE","DISALLOW_DROP_OBJECT","DISALLOW_TRUNCATE",
          "DISALLOW_DROP_CONSTRAINT","DISALLOW_RENAME","REQUIRE_PRIMARY_KEY",1,2,3,4,5,6,7,8,9,10,11]'
 ),true)
 AND NOT EXISTS (
    SELECT FROM jsonb_array_elements_text(spec.cfg->'targets') t(target)
    WHERE NOT EXISTS (
        SELECT FROM instance ins JOIN db d ON d.instance=ins.resource_id
        JOIN db_schema ds ON ds.instance=d.instance AND ds.db_name=d.name
        WHERE ins.workspace=p.workspace AND NOT ins.deleted AND NOT d.deleted
        AND ins.metadata->>'engine' IN ('POSTGRES','MYSQL')
        AND d.project=r.project AND (ins.project IS NULL OR ins.project=d.project)
        AND target=COALESCE('projects/'||ins.project||'/','')||'instances/'||ins.resource_id||'/databases/'||d.name
    )
 )
 ORDER BY r.project,r.issue_id LIMIT 8 FOR UPDATE OF r SKIP LOCKED"#;

#[derive(Default)]
pub(super) struct Cursor(String, i64);

impl Cursor {
    pub(super) async fn claim(
        &mut self,
        db: &RequestDb,
        replica: &str,
    ) -> Result<Option<super::Claim>, Error> {
        let replica = replica.to_owned();
        let project = self.0.clone();
        let issue = self.1;
        let (next,job)=db.run(move |client| Box::pin(async move {
            let tx=client.transaction().await?;
            let rows=tx.query(PAGE,&[&project,&issue]).await?;
            let mut next=Self::default();
            for row in &rows {
                next=Self(row.get(0),row.get(1));
                let findings=if constant_projections(row.get(2)) {Vec::new()}
                else if row.get::<_,bool>(6) {
                    let Some(spec)=row.get::<_,Option<&str>>(3).filter(|s| !s.is_empty()) else {continue};
                    let engines:Vec<String>=row.get(8);
                    let [engine]=engines.as_slice() else {continue};
                    let Some(results)=super::findings::evaluate(row.get(2),spec,row.get(4),row.get(5),row.get(7),engine) else {continue};
                    results
                } else {continue};
                let changed=tx.query_opt("UPDATE review_run SET status='RUNNING',updated_at=now(),replica_id=$3
                    WHERE project=$1 AND issue_id=$2 AND status='AVAILABLE' RETURNING attempt",
                    &[&next.0,&next.1,&replica]).await?;
                if let Some(attempt)=changed {
                    tx.commit().await?;
                    let job=super::Claim{project:next.0.clone(),issue:next.1,attempt:attempt.get(0),findings};
                    return Ok((next,Some(job)));
                }
            }
            if rows.len()<8 {next=Self::default();}
            Ok((next,None))
        })).await?;
        *self = next;
        Ok(job)
    }
}
