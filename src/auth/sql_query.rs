//! Read-only Redis commands and PostgreSQL, MySQL and MariaDB constant projections from the SQL editor.
use super::{
    database_target::DatabaseTarget,
    instances::{permit_reader, preview, redis::editor},
    project_create::{AuditDetail, ProjectAudit},
    projections::{limit_projection, projection_statements},
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{QueryRequest, QueryResponse},
};
use crate::store::{metadata_json, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

mod export;
mod mysql;

struct Grant {
    name: String,
    unmask: bool,
}

// Only called after the entire batch passed the read-only projection parser.
// A failed lookup falls back to ordinary IAM, never to an implied grant.
async fn projection_grant(
    target: &DatabaseTarget,
    req: &QueryRequest,
    export: bool,
) -> Option<Grant> {
    let rows = target
        .db
        .query_static(
            "SELECT g.id,g.payload::text FROM access_grant g
         JOIN project p ON p.resource_id=g.project AND NOT p.deleted
         WHERE p.workspace=$1 AND g.project=$2 AND g.creator=$3
           AND g.status='ACTIVE' AND g.expire_time>now()
           AND g.payload->'targets' @> jsonb_build_array($4::text)
           AND g.payload->>'queryHash'=$5
           AND COALESCE(g.payload->>'schema','')=$6
           AND COALESCE(g.payload->>'container','')=$7
           AND (NOT $8 OR g.payload->'export'='true'::jsonb)
         ORDER BY g.created_at DESC,g.id DESC",
            vec![
                Box::new(target.access.claims.workspace_id.clone()),
                Box::new(target.project.clone()),
                Box::new(target.access.user.email.clone()),
                Box::new(req.name.clone()),
                Box::new(super::access_grants::query_hash(&req.statement)),
                Box::new(req.schema.clone().unwrap_or_default()),
                Box::new(req.container.clone().unwrap_or_default()),
                Box::new(export),
            ],
        )
        .await
        .ok()?;
    let mut best: Option<Grant> = None;
    for row in rows {
        let raw: &str = row.get(1);
        let payload = metadata_json::decode("bytebase.store.AccessGrantPayload", raw).ok()?;
        let payload = serde_json::to_value(payload).ok()?;
        let unmask = payload["unmask"] == true;
        if best
            .as_ref()
            .is_none_or(|current| unmask && !current.unmask)
        {
            best = Some(Grant {
                name: format!(
                    "projects/{}/accessGrants/{}",
                    target.project,
                    row.get::<_, &str>(0)
                ),
                unmask,
            });
        }
    }
    best
}

pub(super) const EXPORT: &str = "/bytebase.v1.SQLService/Export";
pub(super) const QUERY: &str = "/bytebase.v1.SQLService/Query";

fn duration(elapsed: Duration) -> String {
    format!("{}.{:09}s", elapsed.as_secs(), elapsed.subsec_nanos())
}

fn unsupported() -> ConnectError {
    ConnectError::unimplemented("unsupported SQL query or data source")
}

fn internal(_: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal("failed to run PostgreSQL query")
}

struct QueryPolicy {
    limit: i32,
    allow_admin: bool,
}

fn query_policy(
    licensed: bool,
    requested: i32,
    workspace: Option<&str>,
    project: Option<&str>,
) -> Result<QueryPolicy, ConnectError> {
    let mut limit = i32::MAX;
    if requested > 0 {
        limit = requested;
    }
    let mut allow_admin = !licensed;
    if licensed {
        // GetPolicy includes disabled records. Only the workspace may permit admin routing.
        for (is_workspace, payload) in [(true, workspace), (false, project)] {
            let Some(payload) = payload else { continue };
            let policy = metadata_json::decode("bytebase.store.QueryDataPolicy", payload)
                .map_err(internal)?;
            if let Some(rows) = policy
                .get_field_by_name("maximum_result_rows")
                .and_then(|v| v.as_i32())
                && rows > 0
            {
                limit = limit.min(rows);
            }
            if is_workspace {
                allow_admin = policy
                    .get_field_by_name("allow_admin_data_source")
                    .and_then(|v| v.as_bool())
                    == Some(true);
            }
        }
    }
    Ok(QueryPolicy {
        limit: if limit == i32::MAX { 0 } else { limit },
        allow_admin,
    })
}

// Constant SELECTs prefer the only reader. Explicit selection must never
// fall back to a different connection when a license or transport fails.
fn resolve_source<'a>(sources: &'a [Value], id: &str) -> Result<&'a Value, ConnectError> {
    if !id.is_empty() {
        let mut matches = sources.iter().filter(|s| s["id"] == id);
        let source = matches
            .next()
            .ok_or_else(|| ConnectError::not_found(format!("data source {id:?} not found")))?;
        if matches.next().is_some()
            || !matches!(source["type"].as_str(), Some("ADMIN" | "READ_ONLY"))
        {
            return Err(unsupported());
        }
        return Ok(source);
    }
    let mut readers = sources.iter().filter(|s| s["type"] == "READ_ONLY");
    let reader = readers.next();
    if readers.next().is_some() {
        return Err(ConnectError::failed_precondition(
            "instance has multiple read-only data sources, please specify data_source_id explicitly",
        ));
    }
    let source = reader
        .or_else(|| sources.iter().rev().find(|s| s["type"] == "ADMIN"))
        .ok_or_else(|| ConnectError::failed_precondition("instance has no admin data source"))?;
    let selected = source["id"].as_str().unwrap_or_default();
    if selected.is_empty() {
        return Err(if reader.is_some() {
            ConnectError::invalid_argument("data source id is required")
        } else {
            ConnectError::failed_precondition("instance has no admin data source")
        });
    }
    resolve_source(sources, selected)
}

// Never materialize row values in the audit JSON. Detach the wire vectors
// without cloning their contents and restore them before returning to RPC.
fn audit_response(response: &mut QueryResponse) -> Value {
    let rows: Vec<_> = response
        .results
        .iter_mut()
        .map(|result| std::mem::take(&mut result.rows))
        .collect();
    let audit = json!(&*response);
    for (result, original) in response.results.iter_mut().zip(rows) {
        result.rows = original;
    }
    audit
}

impl AuthService {
    pub(super) async fn sql_query(
        &self,
        ctx: RequestContext,
        req: QueryRequest,
    ) -> ServiceResult<QueryResponse> {
        let started = Instant::now();
        let request = json!(req);
        let target = self
            .editor_target(&ctx, started, QUERY, &req.name, &request)
            .await?;
        let mut result = self
            .project_constants(&ctx, &target, &req, QUERY, |r, _| Ok(r))
            .await;
        let audit = result
            .as_mut()
            .map(audit_response)
            .map_err(|err| err.clone());
        let denial = audit
            .as_ref()
            .is_ok_and(|body| {
                body["results"].as_array().is_some_and(|results| {
                    results
                        .iter()
                        .any(|result| result.get("permissionDenied").is_some())
                })
            })
            .then_some(AuditDetail::HiddenDenial);
        ProjectAudit {
            started,
            method: QUERY,
            parent: format!("projects/{}", target.project),
            resource: req.name.clone(),
            request,
        }
        .write_with_data(
            self,
            &ctx,
            &target.access.user,
            target.access.claims,
            &audit,
            denial,
        )
        .await;
        result.map(Response::new)
    }

    async fn editor_target(
        &self,
        ctx: &RequestContext,
        started: Instant,
        method: &'static str,
        name: &str,
        request: &Value,
    ) -> Result<DatabaseTarget, ConnectError> {
        use super::projects::resource_ids;
        if resource_ids(name, ["instances", "databases"]).is_err()
            && let Err(e) = resource_ids(name, ["projects", "instances", "databases"])
        {
            let access = self
                .authorize_projects(ctx, method, "bb.databases.get", &[])
                .await?;
            let error = ConnectError::invalid_argument(format!(
                "failed to parse {:?}: {}",
                name,
                e.message.unwrap_or_default()
            ));
            ProjectAudit {
                started,
                method,
                parent: format!("workspaces/{}", access.claims.workspace_id),
                resource: name.to_owned(),
                request: request.clone(),
            }
            .write::<Value>(self, ctx, &access.user, access.claims, &Err(error.clone()))
            .await;
            return Err(error);
        }
        self.database_target(ctx, name, method, "bb.databases.get", "")
            .await
    }

    async fn project_constants<T: Send + 'static>(
        &self,
        ctx: &RequestContext,
        target: &DatabaseTarget,
        req: &QueryRequest,
        method: &'static str,
        finish: impl FnOnce(QueryResponse, export::Engine) -> Result<T, ConnectError> + Send + 'static,
    ) -> Result<T, ConnectError> {
        if req.statement.len() > 65536
            || req.container.as_deref().is_some_and(|s| !s.is_empty())
            || !matches!(req.schema.as_deref(), None | Some("" | "public"))
        {
            return Err(unsupported());
        }
        let access = &target.access;
        let ws = &access.claims.workspace_id;
        let rows=target.db.query_static(
            "SELECT i.metadata::text, wp.payload::text, pp.payload::text,
            COALESCE(p.setting->'allowJustInTimeAccess',p.setting->'allow_just_in_time_access','false'::jsonb)='true'::jsonb
            FROM instance i JOIN db d ON d.instance=i.resource_id
            JOIN project p ON p.resource_id=d.project AND p.workspace=i.workspace
            LEFT JOIN policy wp ON wp.workspace=i.workspace AND wp.resource_type='WORKSPACE'
              AND wp.resource='workspaces/'||i.workspace AND wp.type='QUERY_DATA'
            LEFT JOIN policy pp ON pp.workspace=i.workspace AND pp.resource_type='PROJECT'
              AND pp.resource='projects/'||p.resource_id AND pp.type='QUERY_DATA'
            WHERE i.workspace=$1 AND i.resource_id=$2 AND d.name=$3 AND d.project=$4
              AND i.project IS NOT DISTINCT FROM $5::text AND NOT i.deleted AND NOT d.deleted AND NOT p.deleted",
            vec![Box::new(ws.clone()),Box::new(target.instance.clone()),Box::new(target.database.clone()),
                Box::new(target.project.clone()),Box::new(target.owner.clone())]).await.map_err(internal)?;
        let row = rows
            .first()
            .ok_or_else(|| ConnectError::not_found(format!("database {:?} not found", req.name)))?;
        let meta =
            json!(metadata_json::decode("bytebase.store.Instance", row.get(0)).map_err(internal)?);
        let sources = meta["dataSources"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let is_mysql = matches!(meta["engine"].as_str(), Some("MYSQL" | "MARIADB"));
        let is_redis = meta["engine"] == "REDIS";
        let engine = if is_redis {
            export::Engine::Redis
        } else if is_mysql {
            export::Engine::MySql
        } else {
            export::Engine::Postgres
        };
        let mut redis_reads = None;
        let statements = if is_redis {
            if req.explain || req.schema.as_deref().is_some_and(|v| !v.is_empty()) {
                return Err(unsupported());
            }
            redis_reads = Some(editor::statements(&req.statement).ok_or_else(unsupported)?);
            Some(Vec::new())
        } else if is_mysql {
            if req.schema.as_deref().is_some_and(|s| !s.is_empty()) {
                return Err(unsupported());
            }
            super::projections::mysql_projections(&req.statement)
        } else if meta["engine"] == "POSTGRES" {
            projection_statements(&req.statement)
        } else {
            None
        }
        .ok_or_else(unsupported)?;
        let explain = if req.explain && (is_mysql || meta["engine"] == "POSTGRES") {
            let requested = req
                .query_option
                .as_option()
                .map_or(0, |q| q.explain_format.to_i32());
            Some(match requested {
                0 | 1 if meta["engine"] == "MYSQL" => "DEFAULT",
                0 | 1 => "TEXT",
                2 => "JSON",
                _ if is_mysql => {
                    let name = match requested {
                        3 => "XML".to_owned(),
                        4 => "YAML".to_owned(),
                        _ => requested.to_string(),
                    };
                    return Err(ConnectError::invalid_argument(format!(
                        "{} does not support explain format {name}, supported formats: TEXT, JSON",
                        meta["engine"].as_str().unwrap_or_default()
                    )));
                }
                3 => "XML",
                4 => "YAML",
                _ => {
                    return Err(ConnectError::invalid_argument(format!(
                        "POSTGRES does not support explain format {requested}, supported formats: TEXT, JSON, XML, YAML"
                    )));
                }
            })
        } else {
            None
        };
        let source = resolve_source(sources, &req.data_source_id)?;
        let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await;
        let policy = query_policy(
            plan.feature_enabled("FEATURE_QUERY_POLICY"),
            req.limit,
            row.get(1),
            row.get(2),
        )?;
        let masking = plan.feature_enabled("FEATURE_DATA_MASKING")
            && (plan.unified_instances() || meta["activation"] == true);
        if sources.iter().any(|s| s["type"] == "READ_ONLY") {
            if source["type"] == "READ_ONLY" {
                permit_reader(&plan, meta["activation"] == true, &target.instance)?;
            } else if !policy.allow_admin {
                return Err(ConnectError::permission_denied(format!(
                    "data source {:?} is not queryable",
                    req.data_source_id
                )));
            }
        }
        let grant = if row.get::<_, bool>(3) {
            projection_grant(target, req, method == EXPORT).await
        } else {
            None
        };
        let masking = masking && !grant.as_ref().is_some_and(|g| g.unmask);
        // An active read grant cannot confer permission to see the plan.
        if grant.is_none() || explain.is_some() {
            let permission = if method == EXPORT {
                "bb.sql.export"
            } else if explain.is_some() {
                "bb.sql.explain"
            } else {
                "bb.sql.select"
            };
            if let Err(error) = self
                .authorize_project_principal(
                    ctx,
                    method,
                    permission,
                    &[format!("projects/{}", target.project)],
                    &access.user,
                    &access.claims,
                )
                .await
            {
                if error.code != connectrpc::ErrorCode::PermissionDenied {
                    return Err(error);
                }
                // Go reports the SQL permission denial in a result for Query,
                // but returns a transport error for Export. Both record history.
                let resource = if explain.is_some() {
                    format!("[{}]", req.name)
                } else {
                    req.name.clone()
                };
                let message = format!("permission denied to access resources: {resource}");
                let detail = format!("permission_denied: {message}");
                self.record_query_history(
                    target,
                    req,
                    method,
                    json!({"duration":"0s","error":detail}),
                )
                .await;
                if method == EXPORT {
                    return Err(ConnectError::permission_denied(message));
                }
                let mut response: QueryResponse = serde_json::from_value(json!({
                    "results":[{"statement":req.statement,"error":detail,
                                "permissionDenied":{"requiredPermissions":[permission],"resources":[req.name]}}]
                })).map_err(internal)?;
                if let Some(grant) = grant {
                    response.applied_access_grant = grant.name;
                }
                return finish(response, engine);
            }
        }
        if is_redis && masking {
            return Err(unsupported());
        }
        let mut postgres = if is_mysql || is_redis {
            None
        } else {
            Some(
                preview::source_client(
                    source,
                    &self.secret,
                    Some(&target.database),
                    "bytebase-sql-editor",
                )
                .await?,
            )
        };
        let started = Instant::now();
        let outcome = tokio::time::timeout(Duration::from_secs(10), async {
            if let Some(reads) = redis_reads {
                editor::read(source, &self.secret, &target.database, reads).await
            } else if let Some(db) = &mut postgres {
                read(db, statements, policy.limit, masking, explain).await
            } else {
                mysql::read(
                    source,
                    &self.secret,
                    &target.database,
                    statements,
                    policy.limit,
                    masking,
                    explain,
                )
                .await
            }
        })
        .await
        .map_err(|_| ConnectError::deadline_exceeded("query timed out"))
        .and_then(|x| x);
        drop(postgres);
        let outcome = outcome.map(|mut response| {
            if let Some(grant) = grant {
                response.applied_access_grant = grant.name;
            }
            response
        });
        // Per-entry key derivation, workbook generation and compression are
        // CPU work. Keep the permit until the blocking job actually exits.
        let outcome = match outcome {
            Ok(response) if method == EXPORT => {
                static ARCHIVES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
                let permit = ARCHIVES.acquire().await.map_err(internal)?;
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    finish(response, engine)
                })
                .await
                .map_err(internal)
                .and_then(|r| r)
            }
            other => other.and_then(|response| finish(response, engine)),
        };
        let mut payload = json!({"duration":duration(started.elapsed())});
        if let Err(error) = &outcome {
            payload["error"] = json!(error.message.as_deref().unwrap_or_default());
        }
        self.record_query_history(target, req, method, payload)
            .await;
        outcome
    }

    async fn record_query_history(
        &self,
        target: &DatabaseTarget,
        req: &QueryRequest,
        method: &str,
        payload: Value,
    ) {
        let access = &target.access;
        let history = RequestDb::new(
            self.pool.clone(),
            Some(Instant::now() + Duration::from_secs(10)),
        );
        if history
            .query_static(
                "INSERT INTO query_history(creator,project,database,statement,type,payload)
            VALUES ($1,$2,$3,$4,$6,$5::text::jsonb)",
                vec![
                    Box::new(access.user.email.clone()),
                    Box::new(target.project.clone()),
                    Box::new(req.name.clone()),
                    Box::new(req.statement.clone()),
                    Box::new(payload.to_string()),
                    Box::new(if method == EXPORT { "EXPORT" } else { "QUERY" }),
                ],
            )
            .await
            .is_err()
        {
            eprintln!("failed to record SQL query history");
        }
    }
}

// Use the PostgreSQL type description with text-format rows. NUMERIC must
// preserve all digits, including trailing zeros, across the JSON boundary.
async fn read(
    db: &mut tokio_postgres::Client,
    statements: Vec<&str>,
    limit: i32,
    masking: bool,
    explain: Option<&str>,
) -> Result<QueryResponse, ConnectError> {
    use tokio_postgres::{SimpleQueryMessage, types::Type};
    let tx = db
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(internal)?;
    // Resolve the editor's fixed set of cast names against built-ins even
    // when the target role places an application schema before pg_catalog.
    const SETTINGS: &str = "SET LOCAL search_path = pg_catalog, pg_temp; SET LOCAL DateStyle = 'ISO, YMD'; SET LOCAL extra_float_digits = 3; SET LOCAL standard_conforming_strings = on; SET LOCAL bytea_output = hex";
    let mut zone = chrono_tz::UTC;
    if statements.iter().any(|s| s.contains("::")) {
        if statements.iter().any(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("timestamptz") || lower.contains(" with time zone")
        }) {
            // One fixed batch reads the original display zone before switching
            // the wire representation to UTC. User SQL stays separate.
            let setup = format!("{SETTINGS}; SHOW TimeZone; SET LOCAL TIME ZONE 'UTC'");
            let messages = tx.simple_query(&setup).await.map_err(internal)?;
            let name = messages
                .iter()
                .find_map(|message| match message {
                    SimpleQueryMessage::Row(row) => row.get(0),
                    _ => None,
                })
                .ok_or_else(unsupported)?;
            zone = name.parse().unwrap_or(chrono_tz::UTC);
        } else {
            tx.batch_execute(SETTINGS).await.map_err(internal)?;
        }
    }
    let mut results = Vec::with_capacity(statements.len());
    for statement in statements {
        let sql = match explain {
            Some("TEXT") => format!("EXPLAIN {statement}").into(),
            Some(format) => format!("EXPLAIN (FORMAT {format}) {statement}").into(),
            None => limit_projection(statement, limit),
        };
        let statement = sql.as_ref();
        let start = Instant::now();
        // Pipeline description and text execution for this statement only.
        // The server processes them in order in the read-only transaction.
        // Never queue the next statement before handling this one's errors.
        let execution = tokio::try_join!(biased; tx.prepare(statement), tx.simple_query(statement));
        let (prepared, messages) = match execution {
            Ok(pair) => pair,
            Err(error) => {
                let Some(pg) = error.as_db_error().filter(|e| e.code().code() == "22003") else {
                    return Err(internal(error));
                };
                // Query returns earlier results and one error. The
                // aborted read-only transaction cannot run the suffix.
                results.push(json!({
                    "statement":statement,"latency":duration(start.elapsed()),
                    "error":format!("{}: {} (SQLSTATE {})",pg.severity(),pg.message(),pg.code().code()),
                    "postgresError":{"severity":pg.severity(),"code":pg.code().code(),
                        "message":pg.message(),"file":pg.file(),"line":pg.line(),"routine":pg.routine()}
                }));
                tx.rollback().await.map_err(internal)?;
                return serde_json::from_value(json!({"results":results})).map_err(internal);
            }
        };
        let mut names = Vec::new();
        let mut types = Vec::new();
        for col in prepared.columns() {
            names.push(col.name());
            types.push(col.type_().name().to_ascii_uppercase());
        }
        let mut rows = Vec::new();
        for message in &messages {
            let SimpleQueryMessage::Row(row) = message else {
                continue;
            };
            let mut values = Vec::new();
            for (i, column) in prepared.columns().iter().enumerate() {
                let value = match (column.type_(), row.try_get(i).map_err(internal)?) {
                    (_, None) => json!({"nullValue":null}),
                    (&Type::INT2 | &Type::INT4 | &Type::INT8, Some(n)) => json!({"int64Value":n}),
                    // PostgreSQL emits the shortest round-trip decimal
                    // for each width. Omni widens that decimal for FLOAT4.
                    (&Type::FLOAT4 | &Type::FLOAT8, Some(n)) => {
                        let number = n.parse::<f64>().map_err(internal)?;
                        if !number.is_finite() {
                            return Err(unsupported());
                        }
                        json!({"doubleValue":number})
                    }
                    (&Type::TIME, Some(time)) => {
                        let text = match time.split_once('.') {
                            Some((hms, fraction)) => format!("{hms}.{fraction:0<6}"),
                            None => time.to_string(),
                        };
                        json!({"stringValue":text})
                    }
                    (&Type::TIMESTAMP, Some(text)) => {
                        // Like pgx, encode wall-clock fields without applying
                        // a client or host time-zone offset.
                        let (date, time) = text.split_once(' ').ok_or_else(unsupported)?;
                        json!({"timestampValue":{"googleTimestamp":format!("{date}T{time}Z"),"accuracy":pg_accuracy(column.type_modifier())}})
                    }
                    (&Type::TIMESTAMPTZ, Some(text)) => {
                        zoned_timestamp(text, zone, pg_accuracy(column.type_modifier()))?
                    }
                    (&Type::BYTEA, Some(text)) => {
                        let hex = text.strip_prefix(r"\x").ok_or_else(unsupported)?;
                        let bytes = data_encoding::HEXLOWER
                            .decode(hex.as_bytes())
                            .map_err(internal)?;
                        json!({"bytesValue":binary_text(&bytes)})
                    }
                    // The pinned pgx SQL driver scans bit strings into their text bytes.
                    (&Type::BIT | &Type::VARBIT, Some(text)) => {
                        json!({"bytesValue":binary_text(text.as_bytes())})
                    }
                    (&Type::BOOL, Some(flag)) => json!({"boolValue":flag=="t"}),
                    (
                        &Type::VARCHAR
                        | &Type::UUID
                        | &Type::DATE
                        | &Type::TEXT
                        | &Type::NUMERIC
                        | &Type::XML
                        | &Type::INET
                        | &Type::CIDR
                        | &Type::MACADDR
                        | &Type::JSONB
                        | &Type::JSON,
                        Some(text),
                    ) => {
                        json!({"stringValue":text})
                    }
                    _ => return Err(unsupported()),
                };
                values.push(value);
            }
            rows.push(json!({"values":values}));
        }
        let mut result = json!({"statement":statement,"columnNames":names,"columnTypeNames":types,
            "rowsCount":rows.len().to_string(),"rows":rows,"latency":duration(start.elapsed())});
        // Only literal projections reach this path. They have no originating
        // table columns. The licensed masker still emits a reason per column.
        if let Some(format) = explain {
            result["queryPlan"] = json!({"format":format});
        } else if masking {
            result["masked"] = Value::Array(vec![json!({}); names.len()]);
        }
        results.push(result);
    }
    tx.commit().await.map_err(internal)?;
    serde_json::from_value(json!({"results":results})).map_err(internal)
}

fn binary_text(bytes: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    STANDARD.encode(bytes)
}

// UNION can discard the declared scale. pgx reports microseconds for
// unspecified precision, even when the text protocol omits trailing zeroes.
fn pg_accuracy(modifier: i32) -> i32 {
    if modifier == -1 { 6 } else { modifier }
}

fn zoned_timestamp(text: &str, zone: chrono_tz::Tz, accuracy: i32) -> Result<Value, ConnectError> {
    use chrono::Offset;
    let instant = chrono::NaiveDateTime::parse_from_str(
        text.strip_suffix("+00").ok_or_else(unsupported)?,
        "%Y-%m-%d %H:%M:%S%.f",
    )
    .map_err(internal)?
    .and_utc();
    let local = instant.with_timezone(&zone);
    Ok(json!({"timestampTzValue":{
        "googleTimestamp":instant.to_rfc3339_opts(chrono::SecondsFormat::AutoSi,true),
        "zone":local.offset().to_string(),
        "offset":local.offset().fix().local_minus_utc(),
        "accuracy":accuracy
    }}))
}

#[cfg(test)]
mod tests {
    use super::projection_statements;

    #[test]
    fn audit_omits_every_row_without_changing_the_response() {
        let mut response: super::QueryResponse = serde_json::from_value(serde_json::json!({
            "appliedAccessGrant":"projects/p/accessGrants/1",
            "results":[
                {"rowsCount":"1","rows":[{"values":[{"stringValue":"private"}]}]},
                {"error":"failed"},
                {"rowsCount":"1","rows":[{"values":[{"bytesValue":"AP8="}]}]}
            ]
        }))
        .unwrap();
        let original = serde_json::to_value(&response).unwrap();
        let audit = super::audit_response(&mut response);
        assert_eq!(original, serde_json::to_value(&response).unwrap());
        assert_eq!(audit["appliedAccessGrant"], original["appliedAccessGrant"]);
        assert_eq!(audit["results"][0]["rowsCount"], "1");
        assert_eq!(audit["results"][1]["error"], "failed");
        assert!(
            audit["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r.get("rows").is_none())
        );
    }

    #[test]
    fn session_zone_tracks_each_instant() {
        let zone = chrono_tz::America::New_York;
        for (text, name, east) in [
            ("2025-11-02 05:30:00.0123+00", "EDT", -14400),
            ("2025-11-02 06:30:00+00", "EST", -18000),
        ] {
            let row = super::zoned_timestamp(text, zone, 4).unwrap();
            assert_eq!(row["timestampTzValue"]["accuracy"], 4);
            assert_eq!(row["timestampTzValue"]["zone"], name);
            assert_eq!(row["timestampTzValue"]["offset"], east);
        }
        assert!(super::zoned_timestamp("2025-11-02 06:30:00-05", zone, 0).is_err());
    }
    #[test]
    fn reject_the_entire_batch_before_opening_a_connection() {
        assert_eq!(
            projection_statements("SELECT 'x;''y'; SELECT 42;")
                .unwrap()
                .len(),
            2
        );
        for bad in [
            "SELECT 1; DELETE FROM t",
            "SELECT f()",
            "SELECT 1 FROM t",
            "SELECT 1; -- skip",
            "SELECT 1 + 1",
        ] {
            assert!(projection_statements(bad).is_none());
        }
        assert!(projection_statements(&"SELECT 1;".repeat(33)).is_none());
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;
    #[test]
    fn policy_combines_positive_limits_and_workspace_admin_permission() {
        let workspace = Some(r#"{"maximum_result_rows":"9","allow_admin_data_source":true}"#);
        let project = Some(r#"{"maximumResultRows":4,"allowAdminDataSource":true}"#);
        let effective = query_policy(true, 0, workspace, project).unwrap();
        assert_eq!(effective.limit, 4);
        assert!(effective.allow_admin);
        assert!(!query_policy(true, 0, None, project).unwrap().allow_admin);
        assert_eq!(query_policy(true, 2, workspace, project).unwrap().limit, 2);
        assert_eq!(query_policy(true, -1, project, workspace).unwrap().limit, 4);
        assert_eq!(
            query_policy(true, i32::MAX, Some(r#"{"maximumResultRows":-1}"#), None)
                .unwrap()
                .limit,
            0
        );
        assert!(query_policy(true, 0, Some(r#"{"allowAdminDataSource":"yes"}"#), None).is_err());
        let free = query_policy(false, 12, workspace, project).unwrap();
        assert_eq!(free.limit, 12);
        assert!(free.allow_admin);
    }

    #[test]
    fn select_reader_without_admin_fallback() {
        let sources = [
            json!({"id":"a","type":"ADMIN"}),
            json!({"id":"r","type":"READ_ONLY"}),
            json!({"id":"s","type":"READ_ONLY"}),
        ];
        assert_eq!(resolve_source(&sources[..1], "").unwrap()["id"], "a");
        assert_eq!(resolve_source(&sources[..2], "").unwrap()["id"], "r");
        assert!(resolve_source(&sources, "").is_err());
        assert!(resolve_source(&sources, "other").is_err());
        assert_eq!(resolve_source(&sources, "s").unwrap()["id"], "s");
        assert!(
            resolve_source(
                &[sources[0].clone(), json!({"id":"a","type":"READ_ONLY"})],
                "a"
            )
            .is_err()
        );
    }
}
