//! Release checks inspect project sheets without inserting release or sheet rows.
use super::*;
use crate::auth::{
    projections::reports::Batch,
    wire::bytebase::v1::{CheckReleaseRequest, CheckReleaseResponse},
};
use std::collections::{HashMap, HashSet};

pub(in crate::auth) const CHECK: &str = "/bytebase.v1.ReleaseService/CheckRelease";

impl AuthService {
    pub(in crate::auth) async fn check_release(
        &self,
        ctx: RequestContext,
        mut req: CheckReleaseRequest,
    ) -> ServiceResult<CheckReleaseResponse> {
        // CheckRelease has IAM metadata and no audit annotation in the pinned API.
        let access = self
            .authorize_projects(
                &ctx,
                CHECK,
                "bb.releases.check",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        run(self, &db, &access, &mut req).await.map(Response::new)
    }
}

fn unsupported() -> ConnectError {
    ConnectError::unimplemented("release check requires additional analysis")
}

struct ReleaseBatch {
    summary: Batch,
    inserts: Vec<Insert>,
}

struct Insert {
    sql: String,
    line: usize,
    rows: usize,
}

impl ReleaseBatch {
    fn parse(sql: &str) -> Option<Self> {
        let mut inserts = Vec::new();
        let mut cursor = 0;
        let mut line = 1;
        let summary = Batch::parse_with(sql, |start, end, rows| {
            line += sql[cursor..start].matches('\n').count();
            cursor = start;
            inserts.push(Insert {
                sql: sql[start..end].to_owned(),
                line,
                rows,
            });
        })?;
        Some(Self { summary, inserts })
    }

    fn check_limit(&self, rule: &Value, advices: &mut Vec<Value>) -> Result<(), ConnectError> {
        if self.inserts.is_empty() {
            return Ok(());
        }
        let limit = rule["numberPayload"]["number"]
            .as_u64()
            .ok_or_else(unsupported)?;
        for insert in &self.inserts {
            let rows = insert.rows;
            if rows as u64 <= limit {
                continue;
            }
            let Some(status @ ("WARNING" | "ERROR")) = rule["level"].as_str() else {
                return Err(unsupported());
            };
            let sql = &insert.sql;
            let statement = if rule["engine"] == "POSTGRES" {
                format!("The statement \"{sql}\"")
            } else {
                format!("\"{sql};\"")
            };
            let content = format!("{statement} inserts {rows} rows. The count exceeds {limit}.");
            advices.push(
                json!({"status":status,"code":1101,"title":"STATEMENT_INSERT_ROW_LIMIT",
                "content":content,"startPosition":{"line":insert.line},"ruleType":"PARSER_BASED"}),
            );
        }
        Ok(())
    }
}

fn validate_user(req: &CheckReleaseRequest) -> Result<(), ConnectError> {
    let Some(v) = req.vcs_user.as_option() else {
        return Ok(());
    };
    match v.vcs_type.to_i32() {
        0 => {
            return Err(ConnectError::invalid_argument(
                "vcs_user.vcs_type is required",
            ));
        }
        1..=4 => {}
        n => {
            return Err(ConnectError::invalid_argument(format!(
                "vcs_user.vcs_type {n} is invalid"
            )));
        }
    }
    if v.user_id.is_empty() {
        return Err(ConnectError::invalid_argument(
            "vcs_user.user_id is required",
        ));
    }
    if v.user_id.chars().count() > 256 {
        return Err(ConnectError::invalid_argument(
            "vcs_user.user_id exceeds maximum length 256",
        ));
    }
    for (name, value) in [
        ("user_id", &v.user_id),
        ("user_name", &v.user_name),
        ("display_name", &v.display_name),
    ] {
        if value.chars().any(char::is_control) {
            return Err(ConnectError::invalid_argument(format!(
                "vcs_user.{name} contains control characters"
            )));
        }
    }
    Ok(())
}

struct Target {
    name: String,
    instance: String,
    database: String,
    engine: String,
    synced: bool,
    sources: Vec<Value>,
    standard: bool,
    rules: Vec<Value>,
}

async fn resolve(
    db: &RequestDb,
    ws: &str,
    project: &str,
    name: &str,
) -> Result<Target, ConnectError> {
    let (instance, database) = if let Ok([i, d]) = resource_ids(name, ["instances", "databases"]) {
        (i, d)
    } else if let Ok([p, i, d]) = resource_ids(name, ["projects", "instances", "databases"]) {
        if p != project {
            return Err(ConnectError::invalid_argument(format!(
                "database target {name:?} does not belong to project {project:?}"
            )));
        }
        (i, d)
    } else {
        return Err(ConnectError::invalid_argument(format!(
            "unsupported target {name:?}"
        )));
    };
    let row=db.query("SELECT COALESCE(i.metadata->>'engine',''),s.instance IS NOT NULL,
        COALESCE(i.metadata->'dataSources',i.metadata->'data_sources','[]'::jsonb)::text,
        COALESCE(p.setting->>'postgresDatabaseTenantMode',p.setting->>'postgres_database_tenant_mode','false')='false',
        COALESCE((SELECT COALESCE(c.payload->'sqlReviewRules',c.payload->'sql_review_rules','[]'::jsonb)::text
            FROM policy t JOIN review_config c ON c.workspace=t.workspace AND c.enabled
            AND t.payload#>>'{tags,bb.tag.review_config}'='reviewConfigs/'||c.id
            WHERE t.workspace=i.workspace AND t.type='TAG' AND t.enforce
            AND ((t.resource_type='ENVIRONMENT' AND t.resource='environments/'||COALESCE(d.environment,i.environment))
               OR (t.resource_type='PROJECT' AND t.resource='projects/'||d.project))
            ORDER BY t.resource_type LIMIT 1),'[]')
        FROM instance i JOIN db d ON d.instance=i.resource_id JOIN project p ON p.resource_id=d.project AND p.workspace=i.workspace
        LEFT JOIN db_schema s ON s.instance=d.instance AND s.db_name=d.name
        WHERE i.workspace=$1 AND d.project=$2 AND NOT i.deleted AND NOT d.deleted
        AND i.resource_id=$3 AND d.name=$4 AND (i.project IS NULL OR i.project=d.project)
        AND COALESCE('projects/'||i.project||'/','')||'instances/'||i.resource_id||'/databases/'||d.name=$5".into(),
        vec![Box::new(ws.to_owned()),Box::new(project.to_owned()),Box::new(instance.to_owned()),Box::new(database.to_owned()),Box::new(name.to_owned())])
        .await.map_err(internal)?.pop().ok_or_else(||ConnectError::not_found(format!("database {name} not found")))?;
    Ok(Target {
        name: name.to_owned(),
        instance: instance.to_owned(),
        database: database.to_owned(),
        engine: row.get(0),
        synced: row.get(1),
        sources: serde_json::from_str(row.get(2)).map_err(internal)?,
        standard: row.get(3),
        rules: serde_json::from_str(row.get(4)).map_err(internal)?,
    })
}

async fn run(
    service: &AuthService,
    db: &RequestDb,
    access: &ResolvedProjects,
    req: &mut CheckReleaseRequest,
) -> Result<CheckReleaseResponse, ConnectError> {
    let [project] = resource_ids(&req.parent, ["projects"])?;
    let entry = access
        .rows
        .iter()
        .find(|p| p.id == project)
        .ok_or_else(|| ConnectError::not_found(format!("project {project:?} not found")))?;
    if entry.deleted {
        return Err(ConnectError::failed_precondition(format!(
            "project {project:?} is archived"
        )));
    }
    let kind = req
        .release
        .as_option()
        .ok_or_else(|| ConnectError::invalid_argument("release is required"))?
        .r#type
        .to_i32();
    if !matches!(kind, 1 | 2) {
        let text = if kind == 0 {
            "TYPE_UNSPECIFIED".to_owned()
        } else {
            kind.to_string()
        };
        return Err(ConnectError::invalid_argument(format!(
            "unexpected release type {text:?}"
        )));
    }
    validate_user(req)?;
    if req.targets.is_empty() {
        return Err(ConnectError::invalid_argument("targets cannot be empty"));
    }
    let ws = &access.claims.workspace_id;
    let mut targets = Vec::new();
    if req.targets.len() > 16 {
        return Err(unsupported());
    }
    for target in &req.targets {
        if let Ok([owner, id]) = resource_ids(target, ["projects", "databaseGroups"]) {
            if owner != project {
                return Err(ConnectError::invalid_argument(format!(
                    "database group target {target:?} does not belong to project {project:?}"
                )));
            }
            let group = crate::auth::database_groups::load_group(db, ws, project, id, true).await?;
            if group.matched_databases.len() + targets.len() > 16 {
                return Err(unsupported());
            }
            for database in group.matched_databases {
                targets.push(resolve(db, ws, project, &database.name).await?);
            }
        } else {
            if targets.len() >= 16 {
                return Err(unsupported());
            }
            targets.push(resolve(db, ws, project, target).await?);
        }
    }
    // Validate all targets before applying the project's ordered sample.
    if let Some(limit) = entry.settings().map_err(internal)?["ciSamplingSize"]
        .as_u64()
        .filter(|n| *n > 0)
    {
        targets.truncate(limit as usize);
    }
    let release = req.release.as_option_mut().unwrap();
    let files = prepare(release)?;
    if release.files.len() > 16 {
        return Err(unsupported());
    }
    let mut batches = HashMap::new();
    for item in &files.inline {
        if let Some(sheet) = item.sheet.as_option()
            && let Ok(sql) = std::str::from_utf8(&sheet.content)
            && let Some(batch) = ReleaseBatch::parse(sql)
        {
            batches.insert(
                data_encoding::HEXLOWER.encode(&Sha256::digest(&sheet.content)),
                batch,
            );
        }
    }
    if !files.refs.is_empty() {
        let rows=db.query("SELECT encode(b.sha256,'hex'),CASE WHEN octet_length(content)<=65536 THEN content END
            FROM sheet_blob b JOIN sheet_blob_ref f USING(sha256)
            WHERE f.project=$1 AND b.sha256 IN (SELECT decode(h,'hex') FROM unnest($2::text[]) h WHERE h ~ '^[0-9a-f]{64}$')".into(),
            vec![Box::new(project.to_owned()),Box::new(files.refs)]).await.map_err(internal)?;
        let mut found = HashSet::new();
        for row in rows {
            let hash: String = row.get(0);
            if let Some(batch) = row.get::<_, Option<&str>>(1).and_then(ReleaseBatch::parse) {
                batches.insert(hash.clone(), batch);
            }
            found.insert(hash);
        }
        for file in &release.files {
            if !file.sheet.is_empty() && !found.contains(&file.sheet_sha256) {
                return Err(ConnectError::not_found(format!(
                    "sheet {:?} not found",
                    file.sheet
                )));
            }
        }
    }
    if kind != 1 || !req.custom_rules.is_empty() {
        return Err(unsupported());
    }
    let versions: Vec<_> = release.files.iter().map(|f| f.version.clone()).collect();
    touch(service, db, ws, req).await?;
    let mut results = Vec::new();
    let mut low = false;
    let mut total = 0usize;
    for target in targets {
        if !target.synced {
            return Err(internal(format!(
                "failed to check release versioned: not_found: database schema not found for {}",
                target.database
            )));
        }

        let revisions=db.query("SELECT version,COALESCE(payload->>'sheetSha256','') FROM revision
            WHERE instance=$1 AND db_name=$2 AND version=ANY($3) AND deleted_at IS NULL AND payload->>'type'='VERSIONED'".into(),
            vec![Box::new(target.instance.to_owned()),Box::new(target.database.to_owned()),Box::new(versions.clone())]).await.map_err(internal)?;
        let applied: HashMap<&str, &str> = revisions.iter().map(|r| (r.get(0), r.get(1))).collect();
        for file in files.payload["files"].as_array().ok_or_else(unsupported)? {
            let path = file["path"].as_str().unwrap_or_default();
            let version = file["version"].as_str().ok_or_else(unsupported)?;
            let hash = file["sheetSha256"].as_str().ok_or_else(unsupported)?;
            if let Some(old) = applied.get(version) {
                if *old != hash {
                    let content = format!(
                        "The file {path:?} with version {version:?} has already been applied to the database, but its content has been modified. Applied SHA256: {old}, Release SHA256: {hash}"
                    );
                    results.push(json!({"target":target.name,"file":path,"advices":[{"status":"WARNING","code":1,"title":"Applied file has been modified","content":content}]}));
                }
                continue;
            }
            if crate::auth::engine_checks::file_only(&target.engine) {
                results.push(json!({"target":target.name,"file":path}));
                continue;
            }
            let batch = batches.get(hash).ok_or_else(unsupported)?;
            let rows = batch
                .summary
                .affected_rows(&target.engine)
                .ok_or_else(unsupported)?;
            if !matches!(target.engine.as_str(), "MYSQL" | "MARIADB" | "POSTGRES") {
                return Err(unsupported());
            }
            if target.sources.is_empty() {
                let content = format!(
                    "internal: failed to get SQL summary report: admin data source not found for instance {:?}",
                    target.instance
                );
                results.push(json!({"target":target.name,"file":path,"advices":[{"status":"ERROR","code":1,"title":"Failed to check","content":content}]}));
                continue;
            }
            let [source] = target.sources.as_slice() else {
                return Err(unsupported());
            };
            if let Err(message) = crate::auth::instances::preview::report_driver(
                &target.engine,
                source,
                &service.secret,
                &target.database,
                target.standard,
            )
            .await
            .ok_or_else(unsupported)?
            {
                let content = format!("internal: failed to get SQL summary report: {message}");
                results.push(json!({"target":target.name,"file":path,"advices":[{"status":"ERROR","code":1,"title":"Failed to check","content":content}]}));
                continue;
            }
            low = true;
            let mut advices = Vec::new();
            // The pinned parser still emits configuration errors on a constant
            // SELECT, including unsupported advisors configured as warnings.
            for rule in &target.rules {
                if rule["engine"] != target.engine {
                    continue;
                }
                if rule["type"] == "STATEMENT_INSERT_ROW_LIMIT" {
                    batch.check_limit(rule, &mut advices)?;
                    continue;
                }
                if target.engine != "POSTGRES" {
                    return Err(unsupported());
                }
                match rule["type"].as_str(){
                    Some("NAMING_IDENTIFIER_CASE")=>advices.push(json!({"status":"ERROR","code":1,
                        "title":"NAMING_IDENTIFIER_CASE","ruleType":"PARSER_BASED",
                        "content":"Rule check failed: advisor: unknown advisor NAMING_IDENTIFIER_CASE for POSTGRES"})),
                    Some("NAMING_TABLE"|"COLUMN_REQUIRED"|"COLUMN_COMMENT"|"STATEMENT_SELECT_NO_SELECT_ALL")=>{},
                    _=>return Err(unsupported()),
                }
            }
            let mut result =
                json!({"target":target.name,"file":path,"riskLevel":"LOW","advices":advices});
            if rows > 0 {
                result["affectedRows"] = json!(rows.to_string());
                total += rows;
            }
            results.push(result);
        }
    }
    let mut result = json!({"results":results});
    if total > 0 {
        result["affectedRows"] = json!(total.to_string());
    }
    if low {
        result["riskLevel"] = json!("LOW");
    }
    serde_json::from_value(result).map_err(internal)
}

async fn touch(
    service: &AuthService,
    db: &RequestDb,
    ws: &str,
    req: &CheckReleaseRequest,
) -> Result<(), ConnectError> {
    use crate::auth::session_policy::{SessionPolicy, now_seconds};
    let Some(user) = req.vcs_user.as_option() else {
        return Ok(());
    };
    let provider = match user.vcs_type.to_i32() {
        1 => "GITHUB",
        2 => "GITLAB",
        3 => "BITBUCKET",
        4 => "AZURE_DEVOPS",
        _ => return Err(unsupported()),
    };
    let mut payload = json!({});
    for (key, value) in [
        ("userName", &user.user_name),
        ("displayName", &user.display_name),
    ] {
        if !value.is_empty() {
            payload[key] = json!(value.chars().take(256).collect::<String>());
        }
    }
    let limit = SessionPolicy::new(service.pool.clone(), service.license.clone())
        .effective(ws, now_seconds())
        .await
        .user_limit();
    let ws = ws.to_owned();
    let id = user.user_id.clone();
    let payload = payload.to_string();
    let admitted=db.run(move |client|Box::pin(async move{
        let args:&[&(dyn tokio_postgres::types::ToSql+Sync)]=&[&ws,&provider,&id,&payload];
        const REFRESH:&str="UPDATE vcs_provider_user SET last_seen_at=now(),payload=$4::text::jsonb
            WHERE workspace=$1 AND vcs_type=$2 AND user_id=$3 AND last_seen_at>=now()-interval '2160 hours'";
        if client.execute(REFRESH,args).await?==1{return Ok(true);}
        let tx=client.transaction().await?;
        tx.query_one("SELECT pg_advisory_xact_lock(1004,hashtext($1))",&[&ws]).await?;
        if tx.execute(REFRESH,args).await?==0{
            let count:i64=tx.query_one("SELECT count(*) FROM vcs_provider_user WHERE workspace=$1 AND last_seen_at>=now()-interval '2160 hours'",&[&ws]).await?.get(0);
            if count as usize>=limit{tx.commit().await?;return Ok(false);}
            tx.execute("INSERT INTO vcs_provider_user(workspace,vcs_type,user_id,payload) VALUES($1,$2,$3,$4::text::jsonb)
                ON CONFLICT(workspace,vcs_type,user_id) DO UPDATE SET last_seen_at=now(),payload=excluded.payload",args).await?;
        }
        tx.commit().await?;
        Ok(true)
    })).await.map_err(|e|internal(format!("failed to touch VCS provider user: {e}")))?;
    if !admitted {
        return Err(ConnectError::resource_exhausted(
            "new VCS user would exceed the license user limit; increase the license user limit or wait for inactive VCS users to age out of the 90-day window",
        ));
    }
    Ok(())
}
