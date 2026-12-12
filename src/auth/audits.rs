mod export;
use super::wire::bytebase::v1::{ExportAuditLogsRequest, ExportAuditLogsResponse};
pub(super) const EXPORT: &str = "/bytebase.v1.AuditLogService/ExportAuditLogs";
use super::projects::ResolvedProjects;
use super::{
    project_create::ProjectAudit,
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{AuditLog, SearchAuditLogsRequest, SearchAuditLogsResponse},
};
use crate::store::{
    audit_filter::{AuditFilter, order},
    metadata_json,
    pagination::Page,
    request::RequestDb,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

pub(super) const SEARCH: &str = "/bytebase.v1.AuditLogService/SearchAuditLogs";

fn internal(error: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(error.to_string())
}

pub(super) const DENIAL: &str = "bytebase.v1.PermissionDeniedDetail";

// Go stores this Any with a bare type name. prost-reflect requires a URL
// and the store descriptor set does not include API messages.
pub(super) fn canonical_payload(mut input: Value) -> serde_json::Result<Value> {
    let mut permissions = Vec::new();
    if let Some(details) = input
        .pointer_mut("/status/details")
        .and_then(Value::as_array_mut)
        && !details.is_empty()
        && details.iter().all(|d| d["@type"] == DENIAL)
    {
        for detail in details.drain(..) {
            let typed: super::wire::bytebase::v1::PermissionDeniedDetail =
                serde_json::from_value(detail)?;
            let mut value = serde_json::to_value(typed)?;
            value["@type"] = json!(DENIAL);
            permissions.push(value);
        }
    }
    let parsed = metadata_json::decode("bytebase.store.AuditLog", &input.to_string())?;
    // The JSON writer retains protobuf float32 precision for typed audit data.
    let mut result: Value = serde_json::from_slice(&serde_json::to_vec(&parsed)?)?;
    if !permissions.is_empty() {
        result["status"]["details"] = Value::Array(permissions);
    }
    Ok(result)
}

fn convert(row: &tokio_postgres::Row) -> Result<AuditLog, ConnectError> {
    let id: &str = row.get(0);
    let created: &str = row.get(1);
    let mut value = serde_json::from_str(row.get(2))
        .and_then(canonical_payload)
        .map_err(|e| ConnectError::internal(format!("failed to unmarshal payload: {e}")))?;
    let parent = value["parent"].as_str().unwrap_or_default();
    let mut response = json!({"name":format!("{parent}/auditLogs/{id}"),"createTime":created});
    for key in [
        "user",
        "method",
        "severity",
        "resource",
        "request",
        "response",
        "status",
        "latency",
        "serviceData",
        "mcpDelegation",
        "federatedIdentity",
    ] {
        if !value[key].is_null() {
            response[if key == "user" { "actor" } else { key }] = value[key].take()
        }
    }
    // Buffa accepts only slash-delimited Any URLs on JSON input. Pack bare
    // names directly so the binary response also retains Go's type URL.
    let mut packed = Vec::new();
    if let Some(details) = response
        .pointer_mut("/status/details")
        .and_then(Value::as_array_mut)
        && details.iter().all(|d| d["@type"] == DENIAL)
    {
        for detail in details.drain(..) {
            let typed: super::wire::bytebase::v1::PermissionDeniedDetail =
                serde_json::from_value(detail).map_err(internal)?;
            packed.push(buffa_types::google::protobuf::Any::pack(&typed, DENIAL));
        }
    }
    let mut entry: AuditLog = serde_json::from_value(response).map_err(internal)?;
    if !packed.is_empty() {
        entry.status.get_or_insert_default().details = packed;
    }
    Ok(entry)
}

impl AuthService {
    async fn audit_access(
        &self,
        ctx: &RequestContext,
        method: &'static str,
        resource: String,
        request: Value,
    ) -> Result<(ResolvedProjects, ProjectAudit), ConnectError> {
        let permission = match method {
            SEARCH => "bb.auditLogs.search",
            EXPORT => "bb.auditLogs.export",
            _ => return Err(ConnectError::internal("invalid audit method")),
        };
        let started = Instant::now();
        let resolved = self
            .authorize_projects(ctx, method, permission, std::slice::from_ref(&resource))
            .await?;
        let ws = &resolved.claims.workspace_id;
        let parent = if resource.is_empty() || resource == "projects/-" {
            format!("workspaces/{ws}")
        } else {
            resource.to_owned()
        };
        let audit = ProjectAudit {
            started,
            method,
            parent,
            resource,
            request,
        };
        Ok((resolved, audit))
    }

    pub(super) async fn search_audits(
        &self,
        ctx: RequestContext,
        req: SearchAuditLogsRequest,
    ) -> ServiceResult<SearchAuditLogsResponse> {
        let (resolved, audit) = self
            .audit_access(&ctx, SEARCH, req.parent.clone(), json!(req))
            .await?;
        let ws = &resolved.claims.workspace_id;
        let result = self.audit_page(&ctx, ws, req, false).await;
        let summary = result
            .as_ref()
            .map(|page| {
                if page.next_page_token.is_empty() {
                    json!({})
                } else {
                    json!({"nextPageToken":page.next_page_token})
                }
            })
            .map_err(Clone::clone);
        audit
            .write(self, &ctx, &resolved.user, resolved.claims, &summary)
            .await;
        result.map(Response::new)
    }

    pub(super) async fn export_audits(
        &self,
        ctx: RequestContext,
        req: ExportAuditLogsRequest,
    ) -> ServiceResult<ExportAuditLogsResponse> {
        let (resolved, audit) = self
            .audit_access(&ctx, EXPORT, req.parent.clone(), json!(req))
            .await?;
        let ws = &resolved.claims.workspace_id;
        let result = async {
            let format = req.format.to_string();
            let query = SearchAuditLogsRequest {
                parent: req.parent,
                filter: req.filter,
                order_by: req.order_by,
                page_size: req.page_size,
                page_token: req.page_token,
                ..Default::default()
            };
            let page = self.audit_page(&ctx, ws, query, true).await?;
            let content =
                tokio::task::spawn_blocking(move || export::render(page.audit_logs, format))
                    .await
                    .map_err(internal)??;
            Ok::<_, ConnectError>(ExportAuditLogsResponse {
                content,
                next_page_token: page.next_page_token,
                ..Default::default()
            })
        }
        .await;
        let summary = result
            .as_ref()
            .map(|page| {
                if page.next_page_token.is_empty() {
                    json!({})
                } else {
                    json!({"nextPageToken":page.next_page_token})
                }
            })
            .map_err(Clone::clone);
        audit
            .write(self, &ctx, &resolved.user, resolved.claims, &summary)
            .await;
        result.map(Response::new)
    }

    async fn audit_page(
        &self,
        ctx: &RequestContext,
        ws: &str,
        req: SearchAuditLogsRequest,
        exporting: bool,
    ) -> Result<SearchAuditLogsResponse, ConnectError> {
        let subscription = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await;
        if !subscription.feature_enabled("FEATURE_AUDIT_LOG") {
            return Err(ConnectError::permission_denied(
                "feature FEATURE_AUDIT_LOG is a TEAM feature, please upgrade to access it",
            ));
        }
        if exporting && req.filter.is_empty() {
            return Err(ConnectError::invalid_argument(
                "filter is required to export audit logs",
            ));
        }
        let mut filter = tokio::task::spawn_blocking(move || AuditFilter::parse(&req.filter))
            .await
            .map_err(internal)?
            .map_err(ConnectError::invalid_argument)?;
        let direction = order(&req.order_by).map_err(ConnectError::invalid_argument)?;
        let mut page = Page::parse(req.page_size, &req.page_token, 5000)
            .map_err(ConnectError::invalid_argument)?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        // This RPC appends its own audit row. Pin the first page to PostgreSQL time.
        if page.upper_bound.is_none() {
            let rows = db
                .query(
                    r#"SELECT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#
                        .into(),
                    vec![],
                )
                .await
                .map_err(internal)?;
            let now: &str = rows[0].get(0);
            page.upper_bound = Some(
                metadata_json::decode("google.protobuf.Timestamp", &json!(now).to_string())
                    .map_err(internal)?,
            );
        }
        let bound = serde_json::to_value(&page.upper_bound).map_err(internal)?;
        let upper = filter.bind(
            bound
                .as_str()
                .ok_or_else(|| ConnectError::invalid_argument("invalid page token"))?
                .to_owned(),
        );
        let workspace = filter.bind(ws.to_owned());
        let mut sql = format!(
            r#"SELECT resource_id,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),payload::text
 FROM audit_log WHERE workspace={workspace} AND created_at<={upper}::text::timestamptz AND ({})"#,
            filter.predicate
        );
        if subscription.plan == "TEAM" {
            sql.push_str(" AND created_at>=now()-interval '7 days'")
        }
        if !req.parent.is_empty() && req.parent != "projects/-" {
            sql.push_str(&format!(
                " AND payload->>'parent'={}",
                filter.bind(req.parent)
            ))
        }
        sql.push_str(&format!(
            " ORDER BY created_at {direction}, resource_id DESC LIMIT {} OFFSET {}",
            filter.bind(i64::from(page.limit) + 1),
            filter.bind(i64::from(page.offset))
        ));
        let rows = db.query(sql, filter.args).await.map_err(internal)?;
        let limit = page.limit as usize;
        let next_page_token = if rows.len() > limit {
            page.next_token()
        } else {
            String::new()
        };
        let audit_logs = rows
            .iter()
            .take(limit)
            .map(convert)
            .collect::<Result<_, _>>()?;
        Ok(SearchAuditLogsResponse {
            audit_logs,
            next_page_token,
            ..Default::default()
        })
    }
}
