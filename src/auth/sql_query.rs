//! Read-only PostgreSQL constant projections from the SQL editor.
use super::{
    database_target::DatabaseTarget,
    instances::{permit_reader, preview},
    project_create::ProjectAudit,
    projections::projection_statements,
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{QueryRequest, QueryResponse},
};
use crate::store::{metadata_json, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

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

impl AuthService {
    pub(super) async fn sql_query(
        &self,
        ctx: RequestContext,
        req: QueryRequest,
    ) -> ServiceResult<QueryResponse> {
        let started = Instant::now();
        use super::projects::resource_ids;
        if resource_ids(&req.name, ["instances", "databases"]).is_err()
            && let Err(e) = resource_ids(&req.name, ["projects", "instances", "databases"])
        {
            let access = self
                .authorize_projects(&ctx, QUERY, "bb.databases.get", &[])
                .await?;
            let error = ConnectError::invalid_argument(format!(
                "failed to parse {:?}: {}",
                req.name,
                e.message.unwrap_or_default()
            ));
            ProjectAudit {
                started,
                method: QUERY,
                parent: format!("workspaces/{}", access.claims.workspace_id),
                resource: req.name.clone(),
                request: json!(req),
            }
            .write::<Value>(self, &ctx, &access.user, access.claims, &Err(error.clone()))
            .await;
            return Err(error);
        }
        let target = self
            .database_target(&ctx, &req.name, QUERY, "bb.databases.get", "")
            .await?;
        let result = self.project_constants(&ctx, &target, &req).await;
        let audit = result
            .as_ref()
            .map(|response| {
                let mut value = json!(response);
                if let Some(results) = value["results"].as_array_mut() {
                    for result in results {
                        if let Some(fields) = result.as_object_mut() {
                            fields.remove("rows");
                        }
                    }
                }
                value
            })
            .map_err(Clone::clone);
        ProjectAudit {
            started,
            method: QUERY,
            parent: format!("projects/{}", target.project),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(
            self,
            &ctx,
            &target.access.user,
            target.access.claims,
            &audit,
        )
        .await;
        result.map(Response::new)
    }

    async fn project_constants(
        &self,
        ctx: &RequestContext,
        target: &DatabaseTarget,
        req: &QueryRequest,
    ) -> Result<QueryResponse, ConnectError> {
        if req.statement.len() > 65536
            || req.container.as_deref().is_some_and(|s| !s.is_empty())
            || !matches!(req.schema.as_deref(), None | Some("" | "public"))
        {
            return Err(unsupported());
        }
        let statements = projection_statements(&req.statement).ok_or_else(unsupported)?;
        let access = &target.access;
        let ws = &access.claims.workspace_id;
        let rows=target.db.query_static(
            "SELECT i.metadata::text, NOT EXISTS(SELECT FROM policy pol WHERE pol.workspace=i.workspace
              AND pol.enforce AND pol.type='QUERY_DATA' AND pol.resource IN ('workspaces/'||i.workspace,'projects/'||p.resource_id))
            FROM instance i JOIN db d ON d.instance=i.resource_id
            JOIN project p ON p.resource_id=d.project AND p.workspace=i.workspace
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
        let explain = if req.explain && meta["engine"] == "POSTGRES" {
            let requested = req
                .query_option
                .as_option()
                .map_or(0, |q| q.explain_format.to_i32());
            Some(match requested {
                0 | 1 => "TEXT",
                2 => "JSON",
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
        if !row.get::<_, bool>(1) || meta["engine"] != "POSTGRES" {
            return Err(unsupported());
        }
        let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await;
        let masking = plan.feature_enabled("FEATURE_DATA_MASKING")
            && (plan.unified_instances() || meta["activation"] == true);
        if sources.iter().any(|s| s["type"] == "READ_ONLY") {
            if source["type"] == "READ_ONLY" {
                permit_reader(&plan, meta["activation"] == true, &target.instance)?;
            } else if plan.feature_enabled("FEATURE_QUERY_POLICY") {
                return Err(ConnectError::permission_denied(format!(
                    "data source {:?} is not queryable",
                    req.data_source_id
                )));
            }
        }
        self.authorize_project_principal(
            ctx,
            QUERY,
            if explain.is_some() {
                "bb.sql.explain"
            } else {
                "bb.sql.select"
            },
            &[format!("projects/{}", target.project)],
            &access.user,
            &access.claims,
        )
        .await?;
        let mut db = preview::source_client(
            source,
            &self.secret,
            Some(&target.database),
            "bytebase-sql-editor",
        )
        .await?;
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            read(&mut db, statements, req.limit, masking, explain),
        )
        .await
        .map_err(|_| ConnectError::deadline_exceeded("query timed out"))
        .and_then(|x| x);
        drop(db);
        let mut payload = json!({"duration":duration(started.elapsed())});
        if let Err(error) = &outcome {
            payload["error"] = json!(error.message.as_deref().unwrap_or_default());
        }
        let history = RequestDb::new(
            self.pool.clone(),
            Some(Instant::now() + Duration::from_secs(10)),
        );
        if history
            .query_static(
                "INSERT INTO query_history(creator,project,database,statement,type,payload)
            VALUES ($1,$2,$3,$4,'QUERY',$5::text::jsonb)",
                vec![
                    Box::new(access.user.email.clone()),
                    Box::new(target.project.clone()),
                    Box::new(req.name.clone()),
                    Box::new(req.statement.clone()),
                    Box::new(payload.to_string()),
                ],
            )
            .await
            .is_err()
        {
            eprintln!("failed to record SQL query history");
        }
        outcome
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
    let mut results = Vec::with_capacity(statements.len());
    for statement in statements {
        let limited;
        let statement = if let Some(format) = explain {
            limited = if format == "TEXT" {
                format!("EXPLAIN {statement}")
            } else {
                format!("EXPLAIN (FORMAT {format}) {statement}")
            };
            limited.as_str()
        } else if limit > 0 {
            let (sql, end) = statement
                .strip_suffix(';')
                .map_or((statement, ""), |sql| (sql, ";"));
            limited = format!("{sql} LIMIT {limit}{end}");
            limited.as_str()
        } else {
            statement
        };
        let start = Instant::now();
        let prepared = tx.prepare(statement).await.map_err(internal)?;
        let mut names = Vec::new();
        let mut types = Vec::new();
        for col in prepared.columns() {
            names.push(col.name());
            types.push(col.type_().name().to_ascii_uppercase());
        }
        let messages = tx.simple_query(statement).await.map_err(internal)?;
        let mut rows = Vec::new();
        for message in &messages {
            let SimpleQueryMessage::Row(row) = message else {
                continue;
            };
            let mut values = Vec::new();
            for (i, column) in prepared.columns().iter().enumerate() {
                let value = match (column.type_(), row.try_get(i).map_err(internal)?) {
                    (_, None) => json!({"nullValue":null}),
                    (&Type::INT4 | &Type::INT8, Some(n)) => json!({"int64Value":n}),
                    (&Type::BOOL, Some(flag)) => json!({"boolValue":flag=="t"}),
                    (&Type::TEXT | &Type::NUMERIC | &Type::XML | &Type::JSON, Some(text)) => {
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

#[cfg(test)]
mod tests {
    use super::projection_statements;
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
