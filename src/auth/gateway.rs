//! REST bindings from the v1 authentication and actuator HTTP annotations.
use super::{
    gateway_json,
    service::AuthService,
    wire::bytebase::v1::{
        ExchangeTokenRequest, LoginRequest, RequestPasswordResetRequest, ResetPasswordRequest,
        SendEmailLoginCodeRequest, SignupRequest, SwitchWorkspaceRequest,
    },
};
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::any,
};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, ServiceResult};
use serde_json::json;

pub(super) fn routes(service: AuthService) -> Router {
    Router::new()
        .route("/v1/projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks:batchRun",any(batch_run_tasks))
        .route("/v1/projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks:batchSkip",any(batch_skip_tasks))
        .route("/v1/projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns:batchCancel",any(batch_cancel_task_runs))
        .route("/v1/projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{run}/log",any(task_run_log_resource))
        .route("/v1/projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{run}/session",any(task_run_session_resource))
        .route("/v1/projects/{project}/plans",any(plan_collection))
        .route("/v1/projects/{project}/plans/{plan}/planCheckRun:cancel",any(cancel_plan_check))
        .route("/v1/projects/{project}/plans/{plan}/planCheckRun",any(plan_check_resource))
        .route("/v1/projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{run}",any(task_run_resource))
        .route("/v1/projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns",any(task_run_collection))
        .route("/v1/projects/{project}/plans/{plan}/rollout",any(rollout_resource))
        .route("/v1/projects/{project}/rollouts",any(rollout_collection))
        .route("/v1/projects/{project}/plans/{plan}",any(plan_resource))
        .route("/v1/projects/{project}/issues",any(issue_collection))
        .route("/v1/projects/{project}/issues:batchUpdateStatus",any(issue_collection))
        .route("/v1/projects/{project}/issues:search",any(issue_collection))
        .route("/v1/projects/{project}/issues/{action}",any(comment_action))
        .route("/v1/projects/{project}/issues/{issue}/reviewRun",any(review_run))
        .route("/v1/projects/{project}/issues/{issue}/reviewRun:run",any(run_review))
        .route("/v1/projects/{project}/issues/{issue}/issueComments",any(issue_comments))
        .route("/v1/projects/{project}/issues/{issue}/issueComments/{comment}",any(issue_comments))
        .route("/v1/workspaces/{workspace}/settings/EMAIL:test",any(test_email_setting))
        .route("/v1/settings",any(list_settings))
        .route("/v1/ai/chat",any(ai_chat))
        .route("/v1/settings/{setting}",any(get_setting))
        .route("/v1/subscription",any(subscription))
        .route("/v1/subscription/license",any(subscription))
        .route("/v1/subscription:vcsProviderUsersExport",any(subscription))
        .route("/v1/projects/{project}/accessGrants",any(access_grants))
        .route("/v1/projects/{project}/accessGrants/{entry}",any(access_grants))
        .route("/v1/projects/{project}/accessGrants:searchMy",any(access_grants))
        .route("/v1/projects/{project}/releases:check",any(releases))
        .route("/v1/projects/{project}/releases",any(releases))
        .route("/v1/projects/{project}/releases/{entry}",any(releases))
        .route("/v1/projects/{project}/releases:listCategories",any(releases))
        .route("/v1/instances/{instance}/databases/{database}/revisions",any(revisions))
        .route("/v1/instances/{instance}/databases/{database}/revisions/{entry}",any(revisions))
        .route("/v1/instances/{instance}/databases/{database}/revisions:batchCreate",any(revisions))
        .route("/v1/projects/{project}/instances/{instance}/databases/{database}/revisions",any(revisions))
        .route("/v1/projects/{project}/instances/{instance}/databases/{database}/revisions/{entry}",any(revisions))
        .route("/v1/projects/{project}/instances/{instance}/databases/{database}/revisions:batchCreate",any(revisions))
        .route(
            "/v1/instances/{instance}/databases/{database}/changelogs",
            any(changelog),
        )
        .route(
            "/v1/instances/{instance}/databases/{database}/changelogs/{entry}",
            any(changelog),
        )
        .route(
            "/v1/projects/{project}/instances/{instance}/databases/{database}/changelogs",
            any(changelog),
        )
        .route(
            "/v1/projects/{project}/instances/{instance}/databases/{database}/changelogs/{entry}",
            any(changelog),
        )
        .route("/v1/instances/{instance}/roles", any(instance_roles))
        .route(
            "/v1/projects/{project}/instances/{instance}/roles",
            any(instance_roles),
        )
        .route(
            "/v1/instances/{instance}/databases/{database}",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases/{database}",any(database_resource))
        .route("/v1/instances/{instance}/databases:batchGet",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases:batchGet",any(database_resource))
        .route("/v1/projects/{project}/databases:batchGet",any(database_resource))
        .route(
            "/v1/instances/{instance}/databases/{database}/catalog",
            any(database_catalog),
        )
        .route(
            "/v1/projects/{project}/instances/{instance}/databases/{database}/catalog",
            any(database_catalog),
        )
        .route(
            "/v1/projects/{project}/databaseGroups",
            any(database_group_request),
        )
        .route(
            "/v1/projects/{project}/databaseGroups/{group}",
            any(database_group_request),
        )
        .route("/v1/workspaces/{workspace}/policies", any(org_policies))
        .route(
            "/v1/workspaces/{workspace}/policies/{policy}",
            any(org_policy),
        )
        .route("/v1/projects/{project}/policies", any(org_policies))
        .route("/v1/projects/{project}/policies/{policy}", any(org_policy))
        .route("/v1/environments/{environment}/policies", any(org_policies))
        .route(
            "/v1/environments/{environment}/policies/{policy}",
            any(org_policy),
        )
        .route("/v1/idps", any(providers))
        .route("/v1/idps/{id}", any(provider))
        .route("/v1/workspaces/{workspace}/idps", any(workspace_providers))
        .route("/v1/groups", any(groups))
        .route("/v1/groups/{id}", any(group))
        .route("/v1/groups:batchGet", any(batch_groups))
        .route("/v1/users", any(list_users))
        .route("/v1/users/{email}", any(get_user))
        .route("/v1/users:batchGet", any(batch_users))
        .route(
            "/v1/projects/{project}/serviceAccounts",
            any(service_accounts),
        )
        .route(
            "/v1/workspaces/{workspace}/serviceAccounts",
            any(service_accounts),
        )
        .route("/v1/serviceAccounts/{email}", any(service_account))
        .route(
            "/v1/projects/{project}/workloadIdentities",
            any(workload_identities),
        )
        .route(
            "/v1/workspaces/{workspace}/workloadIdentities",
            any(workload_identities),
        )
        .route("/v1/workloadIdentities/{email}", any(workload_identity))
        .route("/v1/roles", any(roles))
        .route("/v1/roles/{id}", any(role))
        .route("/v1/auth:switchWorkspace", any(session))
        .route("/v1/auth:requestPasswordReset", any(session))
        .route("/v1/auth:sendEmailLoginCode", any(session))
        .route("/v1/auth:resetPassword", any(session))
        .route("/v1/auth:exchangeToken", any(session))
        .route("/v1/auth/signup", any(session))
        .route("/v1/auth/login", any(session))
        .route("/v1/auth/refresh", any(session))
        .route("/v1/auth/logout", any(session))
        .route("/v1/actuator/info", any(actuator))
        .route("/v1/projects", any(projects))
        .route("/v1/projects/{project}/sheets", any(create_sheet))
        .route(
            "/v1/projects/{project}/sheets:batchCreate",
            any(create_sheet),
        )
        .route("/v1/projects/{project}/sheets/{hash}", any(get_sheet))
        .route("/v1/projects/{project}/queryHistories", any(histories))
        .route(
            "/v1/projects/{project}/queryHistories:search",
            any(histories),
        )
        .route(
            "/v1/projects/{project}/queryHistories/{history}",
            any(history),
        )
        .route("/v1/projects/{project}/auditLogs:search", any(audit_search))
        .route("/v1/auditLogs:search", any(audit_search))
        .route("/v1/auditLogs:export", any(audit_export))
        .route("/v1/projects/{project}/auditLogs:export", any(audit_export))
        .route(
            "/v1/projects/{project}/savedQueries/{key}",
            any(saved_query),
        )
        .route(
            "/v1/projects/{project}/savedQueries:moveMy",
            any(move_saved_queries),
        )
        .route(
            "/v1/projects/{project}/savedQueries",
            any(list_saved_queries),
        )
        .route(
            "/v1/projects/{project}/savedQueries:search",
            any(search_saved_queries),
        )
        .route(
            "/v1/projects/{project}/savedQueries:searchFolders",
            any(search_saved_folders),
        )
        .route("/v1/cel/batchParse", any(batch_parse))
        .route("/v1/cel/batchDeparse", any(batch_deparse))
        .route("/v1/reviewConfigs", any(review_configs))
        .route("/v1/reviewConfigs/{id}", any(review_config))
        .route("/v1/projects/{project}", any(get_project))
        .route(
            "/v1/projects/{project}/webhooks/{action}",
            any(webhook_request),
        )
        .route("/v1/projects:batchDelete", any(session))
        .route("/v1/projects:batchGet", any(batch_get_projects))
        .route("/v1/instances/{instance}/databases:batchSync",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases:batchSync",any(database_resource))
        .route("/v1/instances/{instance}/databases:batchUpdate",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases:batchUpdate",any(database_resource))
        .route("/v1/instances/{instance}/databases/{schema_database}/schema",any(database_resource))
        .route("/v1/instances/{instance}/databases/{sdl_database}/sdlSchema",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases/{sdl_database}/sdlSchema",any(database_resource))
        .route("/v1/instances/{instance}/databases/{definition_database}/schemaString",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases/{definition_database}/schemaString",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases/{schema_database}/schema",any(database_resource))
        .route("/v1/instances/{instance}/databases/{metadata_database}/metadata",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases/{metadata_database}/metadata",any(database_resource))
        .route("/v1/instances:batchUpdate",any(instance_resource))
        .route("/v1/instances:batchSync",any(instance_resource))
        .route("/v1/projects/{project}/instances:batchUpdate",any(instance_resource))
        .route("/v1/projects/{project}/instances:prepareSampleProjectInstance",any(instance_resource))
        .route("/v1/instances:import",any(instance_resource))
        .route("/v1/projects/{project}/instances:import",any(instance_resource))
        .route("/v1/instances:discoverNeonBranches",any(instance_resource))
        .route("/v1/projects/{project}/instances:discoverNeonBranches",any(instance_resource))
        .route("/v1/projects/{project}/instances:batchSync",any(instance_resource))
        .route("/v1/instances",any(instance_resource))
        .route("/v1/instances/{instance}",any(instance_resource))
        .route("/v1/projects/{project}/instances",any(instance_resource))
        .route("/v1/projects/{project}/instances/{instance}",any(instance_resource))
        .route("/v1/databases:search",any(session))
        .route("/v1/projects/{project}/databases",any(database_resource))
        .route("/v1/workspaces/{workspace}/databases",any(database_resource))
        .route("/v1/instances/{instance}/databases",any(database_resource))
        .route("/v1/projects/{project}/instances/{instance}/databases",any(database_resource))
        .route("/v1/projects:search", any(session))
        .route("/v1/auth/info", any(info))
        .route("/v1/workspaces", any(list_workspaces))
        .route("/v1/workspaces/{workspace}", any(get_workspace))
        .route("/v1/workspaces/{workspace}/auth/info", any(scoped_info))
        .with_state(service)
}

fn gateway_error(error: ConnectError) -> Response {
    let mut body = json!({"code":error.code.grpc_code(),"message":error.message});
    if !error.details.is_empty() {
        let mut details = Vec::new();
        for detail in error.details {
            if let Some(mut value) = detail.debug {
                value["@type"] = json!(format!("type.googleapis.com/{}", detail.type_url));
                details.push(value);
            }
        }
        if !details.is_empty() {
            body["details"] = json!(details);
        }
    }
    (error.code.http_status(), Json(body)).into_response()
}

fn gateway_response<T: serde::Serialize>(result: ServiceResult<T>) -> Response {
    match result {
        Err(error) => gateway_error(error),
        Ok(data) => {
            let mut response = Json(data.body).into_response();
            for cookie in data.headers.get_all("set-cookie") {
                response.headers_mut().append("set-cookie", cookie.clone());
            }
            response
        }
    }
}

async fn session(State(service): State<AuthService>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(body) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    match parts.uri.path() {
        "/v1/projects:batchDelete" => {
            match gateway_json::decode("bytebase.v1.BatchDeleteProjectsRequest", &body) {
                Ok(req) => gateway_response(service.batch_delete_projects(ctx, req).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/databases:search" => {
            match gateway_json::decode("bytebase.v1.SearchDatabasesRequest", &body) {
                Ok(req) => gateway_response(service.search_databases(ctx, req).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/projects:search" => {
            match gateway_json::decode("bytebase.v1.SearchProjectsRequest", &body) {
                Ok(req) => gateway_response(service.search_projects(ctx, req).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:switchWorkspace" => {
            match gateway_json::decode::<SwitchWorkspaceRequest>(
                "bytebase.v1.SwitchWorkspaceRequest",
                &body,
            ) {
                Ok(input) => gateway_response(service.switch_workspace(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:requestPasswordReset" => {
            match gateway_json::decode::<RequestPasswordResetRequest>(
                "bytebase.v1.RequestPasswordResetRequest",
                &body,
            ) {
                Ok(input) => gateway_response(
                    service
                        .send_code(
                            ctx,
                            input.email,
                            input.workspace,
                            super::send_code::Purpose::Reset,
                        )
                        .await,
                ),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:sendEmailLoginCode" => {
            match gateway_json::decode::<SendEmailLoginCodeRequest>(
                "bytebase.v1.SendEmailLoginCodeRequest",
                &body,
            ) {
                Ok(input) => gateway_response(
                    service
                        .send_code(
                            ctx,
                            input.email,
                            input.workspace,
                            super::send_code::Purpose::Login,
                        )
                        .await,
                ),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:resetPassword" => {
            match gateway_json::decode::<ResetPasswordRequest>(
                "bytebase.v1.ResetPasswordRequest",
                &body,
            ) {
                Ok(input) => gateway_response(service.reset_password(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth:exchangeToken" => {
            match gateway_json::decode::<ExchangeTokenRequest>(
                "bytebase.v1.ExchangeTokenRequest",
                &body,
            ) {
                Ok(input) => gateway_response(service.exchange(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/signup" => {
            match gateway_json::decode::<SignupRequest>("bytebase.v1.SignupRequest", &body) {
                Ok(input) => gateway_response(service.signup(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/login" => {
            match gateway_json::decode::<LoginRequest>("bytebase.v1.LoginRequest", &body) {
                Ok(input) => gateway_response(service.login(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/logout" => {
            match gateway_json::decode::<Empty>("bytebase.v1.LogoutRequest", &body) {
                Ok(input) => gateway_response(service.logout(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        "/v1/auth/refresh" => {
            match gateway_json::decode::<Empty>("bytebase.v1.RefreshRequest", &body) {
                Ok(input) => gateway_response(service.refresh(ctx, input).await),
                Err(error) => gateway_error(error),
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn method_error(method: Method, uri: Uri) -> Response {
    let message =
        format!("not_found: gateway routing error 405: request method {method}, URI {uri}");
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({"code":2,"message":message})),
    )
        .into_response()
}

// net/url rejects malformed escapes even in ignored parameters.
fn validate_query(query: &str) -> Result<(), String> {
    for pair in query.split('&') {
        if pair.contains(';') {
            return Err("invalid semicolon separator in query".into());
        }
        for component in pair.splitn(2, '=') {
            for (i, _) in component.match_indices('%') {
                let escape = &component.as_bytes()[i..];
                if escape.len() < 3 || !escape[1..3].iter().all(u8::is_ascii_hexdigit) {
                    let invalid = String::from_utf8_lossy(&escape[..3.min(escape.len())]);
                    return Err(format!("invalid URL escape {invalid:?}"));
                }
            }
        }
    }
    Ok(())
}

fn query_workspace(query: &str) -> Result<String, String> {
    validate_query(query)?;
    let mut names: Vec<_> = form_urlencoded::parse(query.as_bytes())
        .filter_map(|(k, v)| (k == "workspace").then_some(v))
        .collect();
    if names.len() > 1 {
        return Err(format!(
            "too many values for field \"workspace\": {}",
            names.join(", ")
        ));
    }
    Ok(names.pop().unwrap_or_default().into_owned())
}

async fn actuator(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    gateway_response(service.actuator_info(&headers).await)
}

async fn info(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    match query_workspace(uri.query().unwrap_or_default()) {
        Ok(name) => render(service, &headers, &name).await,
        Err(message) => gateway_error(ConnectError::invalid_argument(message)),
    }
}

async fn scoped_info(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    render(service, &headers, &format!("workspaces/{id}")).await
}

async fn render(service: AuthService, headers: &HeaderMap, name: &str) -> Response {
    if let Err(error) = service.optional_caller(headers).await {
        return gateway_error(error);
    }
    match service.authentication_info(name).await {
        Ok(response) => Json(response).into_response(),
        Err(error) => gateway_error(error),
    }
}

fn list_query(
    query: &str,
    allow_order: bool,
) -> Result<super::wire::bytebase::v1::ListProjectsRequest, String> {
    validate_query(query)?;
    let mut req = super::wire::bytebase::v1::ListProjectsRequest::default();
    let mut fields = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        fields.entry(name).or_default().push(value);
    }
    for (key, values) in fields {
        let field = match key.as_ref() {
            "pageSize" | "page_size" => "page_size",
            "pageToken" | "page_token" => "page_token",
            "showDeleted" | "show_deleted" => "show_deleted",
            "filter" => "filter",
            "orderBy" | "order_by" if allow_order => "order_by",
            _ => continue,
        };
        if values.len() > 1 {
            return Err(format!(
                "too many values for field {field:?}: {}",
                values.join(", ")
            ));
        }
        let value = values[0].as_ref();
        match field {
            "page_size" => {
                req.page_size = parse_page_size(value)?;
            }
            "show_deleted" => req.show_deleted = parse_bool(field, value)?,
            "page_token" => req.page_token = value.into(),
            "filter" => req.filter = value.into(),
            "order_by" => req.order_by = value.into(),
            _ => unreachable!(),
        }
    }
    Ok(req)
}

async fn projects(State(service): State<AuthService>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let method = parts.method;
    let uri = parts.uri;
    let headers = parts.headers;
    if method == Method::POST {
        let query = uri.query().unwrap_or_default();
        if let Err(message) = validate_query(query) {
            return gateway_error(ConnectError::invalid_argument(message));
        }
        let mut ids: Vec<_> = form_urlencoded::parse(query.as_bytes())
            .filter(|(key, _)| matches!(key.as_ref(), "projectId" | "project_id"))
            .map(|(_, value)| value.into_owned())
            .collect();
        if ids.len() > 1 {
            return gateway_error(ConnectError::invalid_argument(format!(
                "too many values for field \"project_id\": {}",
                ids.join(", ")
            )));
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let project = match gateway_json::project(&bytes) {
            Ok(project) => project,
            Err(error) => return gateway_error(error),
        };
        let req = super::wire::bytebase::v1::CreateProjectRequest {
            project: project.into(),
            project_id: ids.pop().unwrap_or_default(),
            ..Default::default()
        };
        return gateway_response(
            service
                .create_project(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method != Method::GET {
        return method_error(method, uri);
    }
    match list_query(uri.query().unwrap_or_default(), true) {
        Ok(req) => gateway_response(
            service
                .list_projects(RequestContext::new(headers), req)
                .await,
        ),
        Err(message) => gateway_error(ConnectError::invalid_argument(message)),
    }
}

async fn get_project(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let method = parts.method;
    let uri = parts.uri;
    let headers = parts.headers;
    if method == Method::POST
        && let Some(id) = id.strip_suffix(":testWebhook")
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::TestWebhookRequest =
            match gateway_json::typed_body("bytebase.v1.TestWebhookRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.project = format!("projects/{id}");
        return gateway_response(
            service
                .test_webhook(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method == Method::POST
        && let Some(id) = id.strip_suffix(":addWebhook")
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::AddWebhookRequest =
            match gateway_json::typed_body("bytebase.v1.AddWebhookRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.project = format!("projects/{id}");
        return gateway_response(
            service
                .add_webhook(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method == Method::POST
        && let Some(id) = id.strip_suffix(":setIamPolicy")
    {
        return set_policy(service, id, headers, parts.extensions, body, false).await;
    }
    if method == Method::DELETE {
        let query = uri.query().unwrap_or_default();
        if let Err(error) = validate_query(query) {
            return gateway_error(ConnectError::invalid_argument(error));
        }
        let mut purge = false;
        for (_, value) in form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key == "purge")
        {
            purge = match parse_bool("purge", &value) {
                Ok(v) => v,
                Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
            };
        }
        let req = super::wire::bytebase::v1::DeleteProjectRequest {
            name: format!("projects/{id}"),
            purge,
            ..Default::default()
        };
        return gateway_response(
            service
                .delete_project(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method == Method::PATCH {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let input = match update_request(&id, uri.query().unwrap_or_default(), &bytes) {
            Ok(input) => input,
            Err(err) => return gateway_error(err),
        };
        return gateway_response(
            service
                .update_project(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    input,
                )
                .await,
        );
    }
    if method == Method::POST
        && let Some(id) = id.strip_suffix(":undelete")
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req = match gateway_json::decode::<super::wire::bytebase::v1::UndeleteProjectRequest>(
            "bytebase.v1.UndeleteProjectRequest",
            &bytes,
        ) {
            Ok(req) => req,
            Err(error) => return gateway_error(error),
        };
        req.name = format!("projects/{id}");
        return gateway_response(
            service
                .undelete_project(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method != Method::GET {
        return method_error(method, uri);
    }
    if let Some(id) = id.strip_suffix(":getIamPolicy") {
        let req = super::wire::bytebase::v1::GetIamPolicyRequest {
            resource: format!("projects/{id}"),
            ..Default::default()
        };
        return gateway_response(
            service
                .get_project_iam(RequestContext::new(headers), req)
                .await,
        );
    }
    let req = super::wire::bytebase::v1::GetProjectRequest {
        name: format!("projects/{id}"),
        ..Default::default()
    };
    gateway_response(service.get_project(RequestContext::new(headers), req).await)
}

async fn batch_get_projects(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    let query = uri.query().unwrap_or_default();
    if let Err(error) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(error));
    }
    let names = form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| key == "names")
        .map(|(_, value)| value.into_owned())
        .collect();
    let req = super::wire::bytebase::v1::BatchGetProjectsRequest {
        names,
        ..Default::default()
    };
    gateway_response(
        service
            .batch_get_projects(RequestContext::new(headers), req)
            .await,
    )
}

fn update_request(
    id: &str,
    query: &str,
    body: &[u8],
) -> Result<super::wire::bytebase::v1::UpdateProjectRequest, ConnectError> {
    let mut project = gateway_json::project(body)?;
    project.name = format!("projects/{id}");
    let (allow_missing, paths) = patch_options("bytebase.v1.Project", query, body)?;
    Ok(super::wire::bytebase::v1::UpdateProjectRequest {
        project: project.into(),
        allow_missing,
        update_mask: buffa_types::google::protobuf::FieldMask {
            paths,
            ..Default::default()
        }
        .into(),
        ..Default::default()
    })
}
fn parse_bool(field: &str, value: &str) -> Result<bool, String> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!(
            "parsing field {field:?}: strconv.ParseBool: parsing {value:?}: invalid syntax"
        )),
    }
}

fn patch_options(
    name: &str,
    query: &str,
    body: &[u8],
) -> Result<(bool, Vec<String>), ConnectError> {
    validate_query(query).map_err(ConnectError::invalid_argument)?;
    let mut allow_missing = false;
    let mut paths = None;
    let mut fields = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        let name = match key.as_ref() {
            "allowMissing" | "allow_missing" => "allow_missing",
            "updateMask" | "update_mask" => "update_mask",
            _ => continue,
        };
        fields.entry(name).or_default().push(value);
    }
    for (key, values) in fields {
        if values.len() > 1 {
            return Err(ConnectError::invalid_argument(format!(
                "too many values for field {key:?}: {}",
                values.join(", ")
            )));
        }
        let value = values[0].as_ref();
        if key == "update_mask" {
            paths = Some(value.split(',').map(str::to_owned).collect());
        } else {
            allow_missing = parse_bool(key, value).map_err(ConnectError::invalid_argument)?;
        }
    }
    let paths = match paths {
        Some(paths) => paths,
        None => gateway_json::inferred_mask(name, body)?,
    };
    Ok((allow_missing, paths))
}

async fn webhook_request(
    State(service): State<AuthService>,
    Path((id, action)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{RemoveWebhookRequest, UpdateWebhookRequest, Webhook};
    let (parts, body) = request.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.method == Method::PATCH
        && let Some(hook) = action.strip_suffix(":updateWebhook")
    {
        let mut webhook: Webhook = match gateway_json::typed_body("bytebase.v1.Webhook", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        webhook.name = format!("projects/{id}/webhooks/{hook}");
        let (allow_missing, paths) = match patch_options(
            "bytebase.v1.Webhook",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let req = UpdateWebhookRequest {
            webhook: webhook.into(),
            allow_missing,
            update_mask: buffa_types::google::protobuf::FieldMask {
                paths,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        };
        return gateway_response(service.update_webhook(ctx, req).await);
    }
    if parts.method == Method::POST
        && let Some(hook) = action.strip_suffix(":removeWebhook")
    {
        let mut req: RemoveWebhookRequest =
            match gateway_json::typed_body("bytebase.v1.RemoveWebhookRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        let mut webhook = req.webhook.as_option().cloned().unwrap_or_default();
        webhook.name = format!("projects/{id}/webhooks/{hook}");
        req.webhook = webhook.into();
        return gateway_response(service.remove_webhook(ctx, req).await);
    }
    method_error(parts.method, parts.uri)
}

async fn list_workspaces(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    gateway_response(
        service
            .list_workspaces(RequestContext::new(headers), Default::default())
            .await,
    )
}
async fn set_policy(
    service: AuthService,
    id: &str,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    body: axum::body::Body,
    workspace: bool,
) -> Response {
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req = match gateway_json::decode::<super::wire::bytebase::v1::SetIamPolicyRequest>(
        "bytebase.v1.SetIamPolicyRequest",
        &bytes,
    ) {
        Ok(req) => req,
        Err(e) => return gateway_error(e),
    };
    let parent = if workspace { "workspaces" } else { "projects" };
    req.resource = format!("{parent}/{id}");
    gateway_response(
        service
            .set_iam(
                RequestContext::new(headers).with_extensions(extensions),
                req,
                workspace,
            )
            .await,
    )
}
async fn get_workspace(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let method = parts.method;
    let headers = parts.headers;
    if method == Method::DELETE {
        let req = super::wire::bytebase::v1::DeleteWorkspaceRequest {
            name: format!("workspaces/{id}"),
            ..Default::default()
        };
        return gateway_response(
            service
                .delete_workspace(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method == Method::POST
        && let Some(id) = id.strip_suffix(":setIamPolicy")
    {
        return set_policy(service, id, headers, parts.extensions, body, true).await;
    }
    if method == Method::POST
        && let Some(id) = id.strip_suffix(":leave")
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::LeaveWorkspaceRequest =
            match gateway_json::decode("bytebase.v1.LeaveWorkspaceRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.name = format!("workspaces/{id}");
        return gateway_response(
            service
                .leave(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method == Method::POST
        && let Some(id) = id.strip_suffix(":rotateDirectorySyncToken")
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::RotateDirectorySyncTokenRequest =
            match gateway_json::decode("bytebase.v1.RotateDirectorySyncTokenRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.name = format!("workspaces/{id}");
        return gateway_response(
            service
                .rotate(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method == Method::PATCH {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::UpdateWorkspaceRequest =
            match gateway_json::typed_body("bytebase.v1.UpdateWorkspaceRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        let mut workspace = req.workspace.as_option().cloned().unwrap_or_default();
        workspace.name = format!("workspaces/{id}");
        req.workspace = workspace.into();
        return gateway_response(
            service
                .update_workspace(
                    RequestContext::new(headers).with_extensions(parts.extensions),
                    req,
                )
                .await,
        );
    }
    if method != Method::GET {
        return method_error(method, parts.uri);
    }
    if let Some(id) = id.strip_suffix(":getIamPolicy") {
        let req = super::wire::bytebase::v1::GetIamPolicyRequest {
            resource: format!("workspaces/{id}"),
            ..Default::default()
        };
        return gateway_response(
            service
                .workspace_iam(RequestContext::new(headers), req)
                .await,
        );
    }
    let req = super::wire::bytebase::v1::GetWorkspaceRequest {
        name: format!("workspaces/{id}"),
        ..Default::default()
    };
    gateway_response(
        service
            .get_workspace(RequestContext::new(headers), req)
            .await,
    )
}

async fn service_accounts(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        CreateServiceAccountRequest, ListServiceAccountsRequest, ServiceAccount,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let group = if parts.uri.path().starts_with("/v1/projects/") {
        "projects"
    } else {
        "workspaces"
    };
    let parent = format!("{group}/{id}");
    if parts.method == Method::GET {
        let q = match list_query(parts.uri.query().unwrap_or_default(), false) {
            Ok(q) => q,
            Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
        };
        return gateway_response(
            service
                .list_service_accounts(
                    ctx,
                    ListServiceAccountsRequest {
                        parent,
                        page_size: q.page_size,
                        page_token: q.page_token,
                        show_deleted: q.show_deleted,
                        filter: q.filter,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let mut ids: Vec<_> = form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| matches!(k.as_ref(), "serviceAccountId" | "service_account_id"))
        .map(|(_, v)| v.into_owned())
        .collect();
    if ids.len() > 1 {
        return gateway_error(ConnectError::invalid_argument(format!(
            "too many values for field \"service_account_id\": {}",
            ids.join(", ")
        )));
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let service_account: ServiceAccount =
        match gateway_json::typed_body("bytebase.v1.ServiceAccount", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
    gateway_response(
        service
            .create_service_account(
                ctx,
                CreateServiceAccountRequest {
                    parent,
                    service_account: service_account.into(),
                    service_account_id: ids.pop().unwrap_or_default(),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn service_account(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        DeleteServiceAccountRequest, GetServiceAccountRequest, ServiceAccount,
        UpdateServiceAccountRequest,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let name = format!("serviceAccounts/{id}");
    if parts.method == Method::POST
        && let Some(name) = name.strip_suffix(":undelete")
    {
        use super::wire::bytebase::v1::UndeleteServiceAccountRequest;
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: UndeleteServiceAccountRequest =
            match gateway_json::typed_body("bytebase.v1.UndeleteServiceAccountRequest", &bytes) {
                Ok(req) => req,
                Err(e) => return gateway_error(e),
            };
        req.name = name.to_owned();
        return gateway_response(service.undelete_service_account(ctx, req).await);
    }
    match parts.method {
        Method::GET => gateway_response(
            service
                .get_service_account(
                    ctx,
                    GetServiceAccountRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::DELETE => gateway_response(
            service
                .delete_service_account(
                    ctx,
                    DeleteServiceAccountRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::PATCH => {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut service_account: ServiceAccount =
                match gateway_json::typed_body("bytebase.v1.ServiceAccount", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            service_account.name = name;
            let (_, paths) = match patch_options(
                "bytebase.v1.ServiceAccount",
                parts.uri.query().unwrap_or_default(),
                &bytes,
            ) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            let mask = buffa_types::google::protobuf::FieldMask {
                paths,
                ..Default::default()
            };
            gateway_response(
                service
                    .update_service_account(
                        ctx,
                        UpdateServiceAccountRequest {
                            service_account: service_account.into(),

                            update_mask: mask.into(),
                            ..Default::default()
                        },
                    )
                    .await,
            )
        }
        _ => method_error(parts.method, parts.uri),
    }
}

async fn workload_identities(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        CreateWorkloadIdentityRequest, ListWorkloadIdentitiesRequest, WorkloadIdentity,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let group = if parts.uri.path().starts_with("/v1/projects/") {
        "projects"
    } else {
        "workspaces"
    };
    let parent = format!("{group}/{id}");
    if parts.method == Method::GET {
        let q = match list_query(parts.uri.query().unwrap_or_default(), false) {
            Ok(q) => q,
            Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
        };
        return gateway_response(
            service
                .list_workload_identities(
                    ctx,
                    ListWorkloadIdentitiesRequest {
                        parent,
                        page_size: q.page_size,
                        page_token: q.page_token,
                        show_deleted: q.show_deleted,
                        filter: q.filter,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let mut ids: Vec<_> = form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| matches!(k.as_ref(), "workloadIdentityId" | "workload_identity_id"))
        .map(|(_, v)| v.into_owned())
        .collect();
    if ids.len() > 1 {
        return gateway_error(ConnectError::invalid_argument(format!(
            "too many values for field \"workload_identity_id\": {}",
            ids.join(", ")
        )));
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let workload_identity: WorkloadIdentity =
        match gateway_json::typed_body("bytebase.v1.WorkloadIdentity", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
    gateway_response(
        service
            .create_workload_identity(
                ctx,
                CreateWorkloadIdentityRequest {
                    parent,
                    workload_identity: workload_identity.into(),
                    workload_identity_id: ids.pop().unwrap_or_default(),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn workload_identity(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        DeleteWorkloadIdentityRequest, GetWorkloadIdentityRequest, UpdateWorkloadIdentityRequest,
        WorkloadIdentity,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let name = format!("workloadIdentities/{id}");
    if parts.method == Method::POST
        && let Some(name) = name.strip_suffix(":undelete")
    {
        use super::wire::bytebase::v1::UndeleteWorkloadIdentityRequest;
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: UndeleteWorkloadIdentityRequest =
            match gateway_json::typed_body("bytebase.v1.UndeleteWorkloadIdentityRequest", &bytes) {
                Ok(req) => req,
                Err(e) => return gateway_error(e),
            };
        req.name = name.to_owned();
        return gateway_response(service.undelete_workload_identity(ctx, req).await);
    }
    match parts.method {
        Method::GET => gateway_response(
            service
                .get_workload_identity(
                    ctx,
                    GetWorkloadIdentityRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::DELETE => gateway_response(
            service
                .delete_workload_identity(
                    ctx,
                    DeleteWorkloadIdentityRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::PATCH => {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut workload_identity: WorkloadIdentity =
                match gateway_json::typed_body("bytebase.v1.WorkloadIdentity", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            workload_identity.name = name;
            let (_, paths) = match patch_options(
                "bytebase.v1.WorkloadIdentity",
                parts.uri.query().unwrap_or_default(),
                &bytes,
            ) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            let mask = buffa_types::google::protobuf::FieldMask {
                paths,
                ..Default::default()
            };
            gateway_response(
                service
                    .update_workload_identity(
                        ctx,
                        UpdateWorkloadIdentityRequest {
                            workload_identity: workload_identity.into(),

                            update_mask: mask.into(),
                            ..Default::default()
                        },
                    )
                    .await,
            )
        }
        _ => method_error(parts.method, parts.uri),
    }
}

async fn roles(State(service): State<AuthService>, request: Request) -> Response {
    use super::wire::bytebase::v1::{CreateRoleRequest, Role};
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.method == Method::GET {
        return gateway_response(service.list_roles(ctx, Default::default()).await);
    }
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let mut ids: Vec<_> = form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| matches!(k.as_ref(), "roleId" | "role_id"))
        .map(|(_, v)| v.into_owned())
        .collect();
    if ids.len() > 1 {
        return gateway_error(ConnectError::invalid_argument(format!(
            "too many values for field \"role_id\": {}",
            ids.join(", ")
        )));
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let role: Role = match gateway_json::typed_body("bytebase.v1.Role", &bytes) {
        Ok(v) => v,
        Err(e) => return gateway_error(e),
    };
    gateway_response(
        service
            .create_role(
                ctx,
                CreateRoleRequest {
                    role: role.into(),
                    role_id: ids.pop().unwrap_or_default(),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn role(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{DeleteRoleRequest, GetRoleRequest, Role, UpdateRoleRequest};
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let name = format!("roles/{id}");
    match parts.method {
        Method::GET => gateway_response(
            service
                .get_role(
                    ctx,
                    GetRoleRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::DELETE => gateway_response(
            service
                .delete_role(
                    ctx,
                    DeleteRoleRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::PATCH => {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut role: Role = match gateway_json::typed_body("bytebase.v1.Role", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            role.name = name;
            let (allow_missing, paths) = match patch_options(
                "bytebase.v1.Role",
                parts.uri.query().unwrap_or_default(),
                &bytes,
            ) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            let mask = buffa_types::google::protobuf::FieldMask {
                paths,
                ..Default::default()
            };
            gateway_response(
                service
                    .update_role(
                        ctx,
                        UpdateRoleRequest {
                            role: role.into(),
                            allow_missing,
                            update_mask: mask.into(),
                            ..Default::default()
                        },
                    )
                    .await,
            )
        }
        _ => method_error(parts.method, parts.uri),
    }
}

async fn get_user(
    State(service): State<AuthService>,
    Path(email): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.method == Method::PATCH {
        use super::wire::bytebase::v1::{UpdateUserRequest, User};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut user: User = match gateway_json::typed_body("bytebase.v1.User", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        user.name = format!("users/{email}");
        let (allow_missing, paths) = match patch_options(
            "bytebase.v1.User",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let mask = buffa_types::google::protobuf::FieldMask {
            paths,
            ..Default::default()
        };
        return gateway_response(
            service
                .update_user(
                    ctx,
                    UpdateUserRequest {
                        user: user.into(),
                        allow_missing,
                        update_mask: mask.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::DELETE {
        return gateway_response(
            service
                .delete_user(
                    ctx,
                    super::wire::bytebase::v1::DeleteUserRequest {
                        name: format!("users/{email}"),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::POST
        && let Some((address, action)) = email.rsplit_once(':')
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        macro_rules! user_action {
            ($request:ident,$method:ident) => {{
                let mut req = match gateway_json::decode::<super::wire::bytebase::v1::$request>(
                    concat!("bytebase.v1.", stringify!($request)),
                    &bytes,
                ) {
                    Ok(req) => req,
                    Err(error) => return gateway_error(error),
                };
                req.name = format!("users/{address}");
                gateway_response(service.$method(ctx, req).await)
            }};
        }
        return match action {
            "changePassword" => user_action!(ChangePasswordRequest, change_password),
            "requestReauthCode" => user_action!(RequestReauthCodeRequest, request_reauth),
            "updateEmail" => user_action!(UpdateEmailRequest, update_email),
            "undelete" => user_action!(UndeleteUserRequest, undelete_user),
            "startMFAEnrollment" => user_action!(StartMFAEnrollmentRequest, start_mfa),
            "enableMFA" => user_action!(EnableMFARequest, enable_mfa),
            "disableMFA" => user_action!(DisableMFARequest, disable_mfa),
            "regenerateRecoveryCodes" => {
                user_action!(RegenerateRecoveryCodesRequest, regenerate_codes)
            }
            "confirmRecoveryCodes" => user_action!(ConfirmRecoveryCodesRequest, confirm_codes),
            _ => method_error(parts.method, parts.uri),
        };
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    if email == "me" {
        return gateway_response(service.current_user(ctx, Empty::default()).await);
    }
    let req = super::wire::bytebase::v1::GetUserRequest {
        name: format!("users/{email}"),
        ..Default::default()
    };
    gateway_response(service.get_user(ctx, req).await)
}

async fn batch_groups(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    let query = uri.query().unwrap_or_default();
    if let Err(error) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(error));
    }
    let names = form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| key == "names")
        .map(|(_, value)| value.into_owned())
        .collect();
    let req = super::wire::bytebase::v1::BatchGetGroupsRequest {
        names,
        ..Default::default()
    };
    gateway_response(
        service
            .batch_groups(RequestContext::new(headers), req)
            .await,
    )
}

async fn provider(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        DeleteIdentityProviderRequest, GetIdentityProviderRequest, IdentityProvider,
        UpdateIdentityProviderRequest,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let name = format!("idps/{id}");
    if parts.method == Method::POST && id.ends_with(":test") {
        use super::wire::bytebase::v1::TestIdentityProviderRequest;
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let req: TestIdentityProviderRequest =
            match gateway_json::typed_body("bytebase.v1.TestIdentityProviderRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        return gateway_response(service.test_provider(ctx, req).await);
    }
    match parts.method {
        Method::GET => gateway_response(
            service
                .get_provider(
                    ctx,
                    GetIdentityProviderRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::DELETE => gateway_response(
            service
                .delete_provider(
                    ctx,
                    DeleteIdentityProviderRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::PATCH => {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut identity_provider: IdentityProvider =
                match gateway_json::typed_body("bytebase.v1.IdentityProvider", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            identity_provider.name = name;
            let (allow_missing, paths) = match patch_options(
                "bytebase.v1.IdentityProvider",
                parts.uri.query().unwrap_or_default(),
                &bytes,
            ) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            let mask = buffa_types::google::protobuf::FieldMask {
                paths,
                ..Default::default()
            };
            gateway_response(
                service
                    .update_provider(
                        ctx,
                        UpdateIdentityProviderRequest {
                            identity_provider: identity_provider.into(),
                            allow_missing,
                            update_mask: mask.into(),
                            ..Default::default()
                        },
                    )
                    .await,
            )
        }
        _ => method_error(parts.method, parts.uri),
    }
}

async fn providers(State(service): State<AuthService>, request: Request) -> Response {
    if request.method() != Method::POST {
        return provider_list(service, None, request).await;
    }
    use super::wire::bytebase::v1::{CreateIdentityProviderRequest, IdentityProvider};
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let mut fields = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        let name = match key.as_ref() {
            "identityProviderId" | "identity_provider_id" => "identity_provider_id",
            "validateOnly" | "validate_only" => "validate_only",
            _ => continue,
        };
        fields.entry(name).or_default().push(value);
    }
    let mut req = CreateIdentityProviderRequest::default();
    for (key, values) in fields {
        if values.len() > 1 {
            return gateway_error(ConnectError::invalid_argument(format!(
                "too many values for field {key:?}: {}",
                values.join(", ")
            )));
        }
        if key == "identity_provider_id" {
            req.identity_provider_id = values[0].to_string();
        } else {
            req.validate_only = match parse_bool(key, &values[0]) {
                Ok(v) => v,
                Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
            };
        }
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let input: IdentityProvider =
        match gateway_json::typed_body("bytebase.v1.IdentityProvider", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
    req.identity_provider = input.into();
    gateway_response(service.create_provider(ctx, req).await)
}

async fn workspace_providers(
    State(service): State<AuthService>,
    Path(workspace): Path<String>,
    request: Request,
) -> Response {
    provider_list(service, Some(format!("workspaces/{workspace}")), request).await
}

async fn provider_list(service: AuthService, parent: Option<String>, request: Request) -> Response {
    use super::wire::bytebase::v1::ListIdentityProvidersRequest;
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let parent = match parent {
        Some(name) => name,
        None => {
            let mut values: Vec<_> = form_urlencoded::parse(query.as_bytes())
                .filter(|(k, _)| k == "parent")
                .map(|(_, v)| v.into_owned())
                .collect();
            if values.len() > 1 {
                return gateway_error(ConnectError::invalid_argument(format!(
                    "too many values for field \"parent\": {}",
                    values.join(", ")
                )));
            }
            values.pop().unwrap_or_default()
        }
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .list_providers(
                ctx,
                ListIdentityProvidersRequest {
                    parent,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn groups(State(service): State<AuthService>, request: Request) -> Response {
    use super::wire::bytebase::v1::{CreateGroupRequest, Group, ListGroupsRequest};
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.method == Method::GET {
        let q = match list_query(parts.uri.query().unwrap_or_default(), false) {
            Ok(q) => q,
            Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
        };
        return gateway_response(
            service
                .list_groups(
                    ctx,
                    ListGroupsRequest {
                        page_size: q.page_size,
                        page_token: q.page_token,
                        filter: q.filter,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let mut ids: Vec<_> = form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| matches!(k.as_ref(), "groupEmail" | "group_email"))
        .map(|(_, v)| v.into_owned())
        .collect();
    if ids.len() > 1 {
        return gateway_error(ConnectError::invalid_argument(format!(
            "too many values for field \"group_email\": {}",
            ids.join(", ")
        )));
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let group: Group = match gateway_json::typed_body("bytebase.v1.Group", &bytes) {
        Ok(v) => v,
        Err(e) => return gateway_error(e),
    };
    gateway_response(
        service
            .create_group(
                ctx,
                CreateGroupRequest {
                    group: group.into(),
                    group_email: ids.pop().unwrap_or_default(),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn group(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        DeleteGroupRequest, GetGroupRequest, Group, UpdateGroupRequest,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let name = format!("groups/{id}");
    match parts.method {
        Method::GET => gateway_response(
            service
                .get_group(
                    ctx,
                    GetGroupRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::DELETE => gateway_response(
            service
                .delete_group(
                    ctx,
                    DeleteGroupRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::PATCH => {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut group: Group = match gateway_json::typed_body("bytebase.v1.Group", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            group.name = name;
            let (allow_missing, paths) = match patch_options(
                "bytebase.v1.Group",
                parts.uri.query().unwrap_or_default(),
                &bytes,
            ) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            let mask = buffa_types::google::protobuf::FieldMask {
                paths,
                ..Default::default()
            };
            gateway_response(
                service
                    .update_group(
                        ctx,
                        UpdateGroupRequest {
                            group: group.into(),
                            allow_missing,
                            update_mask: mask.into(),
                            ..Default::default()
                        },
                    )
                    .await,
            )
        }
        _ => method_error(parts.method, parts.uri),
    }
}

async fn batch_users(
    State(service): State<AuthService>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return method_error(method, uri);
    }
    let query = uri.query().unwrap_or_default();
    if let Err(error) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(error));
    }
    let names = form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| key == "names")
        .map(|(_, value)| value.into_owned())
        .collect();
    let req = super::wire::bytebase::v1::BatchGetUsersRequest {
        names,
        ..Default::default()
    };
    gateway_response(service.batch_users(RequestContext::new(headers), req).await)
}

async fn list_users(State(service): State<AuthService>, request: Request) -> Response {
    use super::wire::bytebase::v1::{CreateUserRequest, User};
    let (parts, body) = request.into_parts();
    let method = parts.method;
    let uri = parts.uri;
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if method == Method::POST {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let user: User = match gateway_json::typed_body("bytebase.v1.User", &bytes) {
            Ok(user) => user,
            Err(e) => return gateway_error(e),
        };
        return gateway_response(
            service
                .create_user(
                    ctx,
                    CreateUserRequest {
                        user: user.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if method != Method::GET {
        return method_error(method, uri);
    }
    match list_query(uri.query().unwrap_or_default(), false) {
        Ok(q) => gateway_response(
            service
                .list_users(
                    ctx,
                    super::wire::bytebase::v1::ListUsersRequest {
                        page_size: q.page_size,
                        page_token: q.page_token,
                        filter: q.filter,
                        show_deleted: q.show_deleted,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Err(message) => gateway_error(ConnectError::invalid_argument(message)),
    }
}

async fn create_sheet(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{BatchCreateSheetsRequest, CreateSheetRequest};
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let parent = format!("projects/{id}");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.uri.path().ends_with(":batchCreate") {
        let mut req: BatchCreateSheetsRequest =
            match gateway_json::typed_body("bytebase.v1.BatchCreateSheetsRequest", &bytes) {
                Ok(r) => r,
                Err(e) => return gateway_error(e),
            };
        req.parent = parent;
        gateway_response(service.batch_create_sheets(ctx, req).await)
    } else {
        let sheet = match gateway_json::typed_body("bytebase.v1.Sheet", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        gateway_response(
            service
                .create_sheet(
                    ctx,
                    CreateSheetRequest {
                        parent,
                        sheet: Some(sheet).into(),
                        ..Default::default()
                    },
                )
                .await,
        )
    }
}

async fn get_sheet(
    State(service): State<AuthService>,
    Path((id, hash)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::GetSheetRequest;
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let values = form_urlencoded::parse(query.as_bytes())
        .filter_map(|(k, v)| (k == "raw").then_some(v))
        .collect::<Vec<_>>();
    let raw = match values.as_slice() {
        [] => false,
        [value] => match parse_bool("raw", value) {
            Ok(raw) => raw,
            Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
        },
        _ => {
            return gateway_error(ConnectError::invalid_argument(format!(
                "too many values for field \"raw\": {}",
                values.join(", ")
            )));
        }
    };
    gateway_response(
        service
            .get_sheet(
                RequestContext::new(parts.headers),
                GetSheetRequest {
                    name: format!("projects/{id}/sheets/{hash}"),
                    raw,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn histories(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{ListQueryHistoriesRequest, SearchQueryHistoriesRequest};
    let (parts, body) = request.into_parts();
    let parent = format!("projects/{id}");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.uri.path().ends_with(":search") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: SearchQueryHistoriesRequest =
            match gateway_json::typed_body("bytebase.v1.SearchQueryHistoriesRequest", &bytes) {
                Ok(r) => r,
                Err(e) => return gateway_error(e),
            };
        req.parent = parent;
        gateway_response(service.search_histories(ctx, req).await)
    } else {
        if parts.method != Method::GET {
            return method_error(parts.method, parts.uri);
        }
        let q = match list_query(parts.uri.query().unwrap_or_default(), false) {
            Ok(q) => q,
            Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
        };
        gateway_response(
            service
                .list_histories(
                    ctx,
                    ListQueryHistoriesRequest {
                        parent,
                        page_size: q.page_size,
                        page_token: q.page_token,
                        filter: q.filter,
                        ..Default::default()
                    },
                )
                .await,
        )
    }
}

async fn history(
    State(service): State<AuthService>,
    Path((id, key)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::GetQueryHistoryRequest;
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    gateway_response(
        service
            .get_history(
                RequestContext::new(parts.headers),
                GetQueryHistoryRequest {
                    name: format!("projects/{id}/queryHistories/{key}"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn audit_search(
    State(service): State<AuthService>,
    project: Option<Path<String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::SearchAuditLogsRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: SearchAuditLogsRequest =
        match gateway_json::typed_body("bytebase.v1.SearchAuditLogsRequest", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
    if let Some(Path(id)) = project {
        req.parent = format!("projects/{id}")
    }
    gateway_response(
        service
            .search_audits(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}
async fn audit_export(
    State(service): State<AuthService>,
    project: Option<Path<String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::ExportAuditLogsRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: ExportAuditLogsRequest =
        match gateway_json::typed_body("bytebase.v1.ExportAuditLogsRequest", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
    if let Some(Path(id)) = project {
        req.parent = format!("projects/{id}")
    }
    gateway_response(
        service
            .export_audits(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}

async fn saved_query(
    State(service): State<AuthService>,
    Path((project, key)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        GetSavedQueryPolicyRequest, GetSavedQueryRequest, UpdateSavedQueryStarRequest,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let name = |id: &str| format!("projects/{project}/savedQueries/{id}");

    if parts.method == Method::PATCH {
        use super::wire::bytebase::v1::{SavedQuery, UpdateSavedQueryRequest};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut query: SavedQuery = match gateway_json::typed_body("bytebase.v1.SavedQuery", &bytes)
        {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        let (_, paths) = match patch_options(
            "bytebase.v1.SavedQuery",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        query.name = name(&key);
        let mask = buffa_types::google::protobuf::FieldMask {
            paths,
            ..Default::default()
        };
        return gateway_response(
            service
                .update_saved_query(
                    ctx,
                    UpdateSavedQueryRequest {
                        saved_query: query.into(),
                        update_mask: mask.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::DELETE {
        return gateway_response(
            service
                .delete_saved_query(
                    ctx,
                    super::wire::bytebase::v1::DeleteSavedQueryRequest {
                        name: name(&key),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    use super::wire::bytebase::v1::SetSavedQueryPolicyRequest;
    if let Some(id) = key.strip_suffix(":setPolicy") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: SetSavedQueryPolicyRequest =
            match gateway_json::typed_body("bytebase.v1.SetSavedQueryPolicyRequest", &bytes) {
                Ok(r) => r,
                Err(e) => return gateway_error(e),
            };
        req.resource = name(id);
        return gateway_response(service.set_saved_policy(ctx, req).await);
    }
    if let Some(id) = key.strip_suffix(":updateStar") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: UpdateSavedQueryStarRequest =
            match gateway_json::typed_body("bytebase.v1.UpdateSavedQueryStarRequest", &bytes) {
                Ok(r) => r,
                Err(e) => return gateway_error(e),
            };
        req.name = name(id);
        return gateway_response(service.star_saved_query(ctx, req).await);
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    if let Some(id) = key.strip_suffix(":getPolicy") {
        return gateway_response(
            service
                .get_saved_policy(
                    ctx,
                    GetSavedQueryPolicyRequest {
                        resource: name(id),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    gateway_response(
        service
            .get_saved_query(
                ctx,
                GetSavedQueryRequest {
                    name: name(&key),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn move_saved_queries(
    State(service): State<AuthService>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::MoveMySavedQueriesRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: MoveMySavedQueriesRequest =
        match gateway_json::typed_body("bytebase.v1.MoveMySavedQueriesRequest", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
    req.parent = format!("projects/{project}");
    gateway_response(
        service
            .move_saved_queries(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}

async fn list_saved_queries(
    State(service): State<AuthService>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::ListSavedQueriesRequest;

    let (parts, body) = request.into_parts();
    if parts.method == Method::POST {
        use super::wire::bytebase::v1::{CreateSavedQueryRequest, SavedQuery};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let query: SavedQuery = match gateway_json::typed_body("bytebase.v1.SavedQuery", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(
            service
                .create_saved_query(
                    ctx,
                    CreateSavedQueryRequest {
                        parent: format!("projects/{project}"),
                        saved_query: query.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let q = match list_query(parts.uri.query().unwrap_or_default(), true) {
        Ok(q) => q,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    let req = ListSavedQueriesRequest {
        parent: format!("projects/{project}"),
        page_size: q.page_size,
        page_token: q.page_token,
        order_by: q.order_by,
        filter: q.filter,
        ..Default::default()
    };
    gateway_response(
        service
            .list_saved_queries(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}

async fn search_saved_queries(
    State(service): State<AuthService>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::SearchSavedQueriesRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: SearchSavedQueriesRequest =
        match gateway_json::typed_body("bytebase.v1.SearchSavedQueriesRequest", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
    req.parent = format!("projects/{project}");
    gateway_response(
        service
            .search_saved_queries(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}

async fn search_saved_folders(
    State(service): State<AuthService>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::SearchSavedQueryFoldersRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: SearchSavedQueryFoldersRequest =
        match gateway_json::typed_body("bytebase.v1.SearchSavedQueryFoldersRequest", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
    req.parent = format!("projects/{project}");
    gateway_response(
        service
            .search_saved_folders(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}

async fn batch_parse(State(service): State<AuthService>, request: Request) -> Response {
    use super::wire::bytebase::v1::BatchParseRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let req: BatchParseRequest =
        match gateway_json::typed_body("bytebase.v1.BatchParseRequest", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
    gateway_response(
        service
            .batch_parse(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}

async fn batch_deparse(State(service): State<AuthService>, request: Request) -> Response {
    use super::wire::bytebase::v1::BatchDeparseRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let req: BatchDeparseRequest =
        match gateway_json::typed_body("bytebase.v1.BatchDeparseRequest", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
    gateway_response(
        service
            .batch_deparse(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}

async fn review_configs(State(service): State<AuthService>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);

    if parts.method == Method::POST {
        use super::wire::bytebase::v1::{CreateReviewConfigRequest, ReviewConfig};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let config: ReviewConfig =
            match gateway_json::typed_body("bytebase.v1.ReviewConfig", &bytes) {
                Ok(r) => r,
                Err(e) => return gateway_error(e),
            };
        return gateway_response(
            service
                .create_review_config(
                    ctx,
                    CreateReviewConfigRequest {
                        review_config: config.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    gateway_response(service.list_review_configs(ctx, Default::default()).await)
}
async fn review_config(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::GetReviewConfigRequest;
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let name = format!("reviewConfigs/{id}");

    if parts.method == Method::DELETE {
        use super::wire::bytebase::v1::DeleteReviewConfigRequest;
        return gateway_response(
            service
                .delete_review_config(
                    ctx,
                    DeleteReviewConfigRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::PATCH {
        use super::wire::bytebase::v1::{ReviewConfig, UpdateReviewConfigRequest};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut config: ReviewConfig =
            match gateway_json::typed_body("bytebase.v1.ReviewConfig", &bytes) {
                Ok(r) => r,
                Err(e) => return gateway_error(e),
            };
        let (allow_missing, paths) = match patch_options(
            "bytebase.v1.ReviewConfig",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        config.name = name;
        let mask = buffa_types::google::protobuf::FieldMask {
            paths,
            ..Default::default()
        };
        return gateway_response(
            service
                .update_review_config(
                    ctx,
                    UpdateReviewConfigRequest {
                        review_config: config.into(),
                        update_mask: mask.into(),
                        allow_missing,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    gateway_response(
        service
            .get_review_config(
                ctx,
                GetReviewConfigRequest {
                    name,
                    ..Default::default()
                },
            )
            .await,
    )
}

fn org_parent(uri: &Uri, id: &str) -> String {
    let scope = uri.path().split('/').nth(2).unwrap_or_default();
    format!("{scope}/{id}")
}
async fn org_policies(
    State(service): State<AuthService>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::ListPoliciesRequest;
    let (parts, body) = request.into_parts();
    if parts.method == Method::POST {
        use super::wire::bytebase::v1::{CreatePolicyRequest, Policy};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let policy: Policy = match gateway_json::typed_body("bytebase.v1.Policy", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        let parent = org_parent(&parts.uri, &id);
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(
            service
                .create_policy(
                    ctx,
                    CreatePolicyRequest {
                        parent,
                        policy: policy.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let parent = org_parent(&parts.uri, &id);
    let mut req = ListPoliciesRequest {
        parent,
        ..Default::default()
    };
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "showDeleted" | "show_deleted" => match parse_bool("show_deleted", &value) {
                Ok(v) => req.show_deleted = v,
                Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
            },
            "policyType" | "policy_type" => {
                use super::wire::bytebase::v1::PolicyType;
                use buffa::Enumeration;
                let parsed = PolicyType::from_proto_name(&value)
                    .or_else(|| value.parse::<i32>().ok().and_then(PolicyType::from_i32));
                let Some(t) = parsed else {
                    return gateway_error(ConnectError::invalid_argument(format!(
                        "parsing field \"policy_type\": {value:?} is not a valid value"
                    )));
                };
                req.policy_type = Some(t.into());
            }
            _ => {}
        }
    }
    gateway_response(
        service
            .list_policies(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                req,
            )
            .await,
    )
}
async fn org_policy(
    State(service): State<AuthService>,
    Path((id, key)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::GetPolicyRequest;
    let (parts, body) = request.into_parts();
    let name = format!("{}/policies/{key}", org_parent(&parts.uri, &id));
    if parts.method == Method::PATCH {
        use super::wire::bytebase::v1::{Policy, UpdatePolicyRequest};
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut policy: Policy = match gateway_json::typed_body("bytebase.v1.Policy", &bytes) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        let (allow_missing, paths) = match patch_options(
            "bytebase.v1.Policy",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(r) => r,
            Err(e) => return gateway_error(e),
        };
        policy.name = name;
        let mask = buffa_types::google::protobuf::FieldMask {
            paths,
            ..Default::default()
        };
        return gateway_response(
            service
                .update_policy(
                    ctx,
                    UpdatePolicyRequest {
                        policy: policy.into(),
                        update_mask: mask.into(),
                        allow_missing,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::DELETE {
        use super::wire::bytebase::v1::DeletePolicyRequest;
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(
            service
                .delete_policy(
                    ctx,
                    DeletePolicyRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    gateway_response(
        service
            .get_policy(
                RequestContext::new(parts.headers).with_extensions(parts.extensions),
                GetPolicyRequest {
                    name,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn database_group_request(
    State(service): State<AuthService>,
    Path(parts): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        CreateDatabaseGroupRequest, DatabaseGroup, DeleteDatabaseGroupRequest,
        GetDatabaseGroupRequest, ListDatabaseGroupsRequest, UpdateDatabaseGroupRequest,
    };
    let parent = format!("projects/{}", parts["project"]);
    let name = parts
        .get("group")
        .map(|id| format!("{parent}/databaseGroups/{id}"));
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    if parts.method == Method::GET {
        let mut view = Default::default();
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            if key == "view" {
                let raw = value
                    .parse::<i32>()
                    .map_or_else(|_| json!(value), |n| json!(n));
                view = match serde_json::from_value(raw) {
                    Ok(v) => v,
                    Err(_) => {
                        return gateway_error(ConnectError::invalid_argument(format!(
                            r#"parsing field "view": {value:?} is not a valid value"#
                        )));
                    }
                };
            }
        }
        return if let Some(name) = name {
            gateway_response(
                service
                    .get_database_group(
                        ctx,
                        GetDatabaseGroupRequest {
                            name,
                            view,
                            ..Default::default()
                        },
                    )
                    .await,
            )
        } else {
            gateway_response(
                service
                    .list_database_groups(
                        ctx,
                        ListDatabaseGroupsRequest {
                            parent,
                            view,
                            ..Default::default()
                        },
                    )
                    .await,
            )
        };
    }
    if parts.method == Method::DELETE
        && let Some(name) = name.as_ref()
    {
        return gateway_response(
            service
                .delete_database_group(
                    ctx,
                    DeleteDatabaseGroupRequest {
                        name: name.clone(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if !matches!(
        (&parts.method, &name),
        (&Method::PATCH, Some(_)) | (&Method::POST, None)
    ) {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut group: DatabaseGroup =
        match gateway_json::typed_body("bytebase.v1.DatabaseGroup", &bytes) {
            Ok(g) => g,
            Err(e) => return gateway_error(e),
        };
    if let Some(name) = name {
        group.name = name;
        let (allow_missing, paths) = match patch_options("bytebase.v1.DatabaseGroup", query, &bytes)
        {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let mask = buffa_types::google::protobuf::FieldMask {
            paths,
            ..Default::default()
        };
        return gateway_response(
            service
                .update_database_group(
                    ctx,
                    UpdateDatabaseGroupRequest {
                        database_group: group.into(),
                        allow_missing,
                        update_mask: mask.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    let mut req = CreateDatabaseGroupRequest {
        parent,
        database_group: group.into(),
        ..Default::default()
    };
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "databaseGroupId" | "database_group_id" => req.database_group_id = value.into_owned(),
            "validateOnly" | "validate_only" => match parse_bool("validate_only", &value) {
                Ok(v) => req.validate_only = v,
                Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
            },
            _ => {}
        }
    }
    gateway_response(service.create_database_group(ctx, req).await)
}

async fn database_catalog(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        DatabaseCatalog, GetDatabaseCatalogRequest, UpdateDatabaseCatalogRequest,
    };
    let prefix = ids
        .get("project")
        .map(|id| format!("projects/{id}/"))
        .unwrap_or_default();
    let name = format!(
        "{prefix}instances/{}/databases/{}/catalog",
        ids["instance"], ids["database"]
    );
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    match parts.method {
        Method::GET => gateway_response(
            service
                .get_database_catalog(
                    ctx,
                    GetDatabaseCatalogRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        ),
        Method::PATCH => {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut catalog: DatabaseCatalog =
                match gateway_json::typed_body("bytebase.v1.DatabaseCatalog", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            catalog.name = name;
            gateway_response(
                service
                    .update_database_catalog(
                        ctx,
                        UpdateDatabaseCatalogRequest {
                            catalog: catalog.into(),
                            ..Default::default()
                        },
                    )
                    .await,
            )
        }
        _ => method_error(parts.method, parts.uri),
    }
}

async fn instance_roles(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::ListInstanceRolesRequest;
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let prefix = ids
        .get("project")
        .map(|id| format!("projects/{id}/"))
        .unwrap_or_default();
    let parent = format!("{prefix}instances/{}", ids["instance"]);
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let mut req = ListInstanceRolesRequest {
        parent,
        ..Default::default()
    };
    let mut fields = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        let field = match key.as_ref() {
            "pageSize" | "page_size" => "page_size",
            "pageToken" | "page_token" => "page_token",
            "refresh" => "refresh",
            _ => continue,
        };
        fields.entry(field).or_default().push(value);
    }
    for (field, values) in fields {
        if values.len() > 1 {
            return gateway_error(ConnectError::invalid_argument(format!(
                "too many values for field {field:?}: {}",
                values.join(", ")
            )));
        }
        let value = values[0].as_ref();
        match field {
            "refresh" => match parse_bool(field, value) {
                Ok(v) => req.refresh = v,
                Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
            },
            "page_size" => match parse_page_size(value) {
                Ok(v) => req.page_size = v,
                Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
            },
            "page_token" => req.page_token = value.into(),
            _ => unreachable!(),
        }
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.list_instance_roles(ctx, req).await)
}

fn parse_page_size(value: &str) -> Result<i32, String> {
    let field = "page_size";
    value.parse::<i32>().map_err(|e| {
        use std::num::IntErrorKind;
        let reason = if matches!(
            e.kind(),
            IntErrorKind::PosOverflow | IntErrorKind::NegOverflow
        ) {
            "value out of range"
        } else {
            "invalid syntax"
        };
        format!("parsing field {field:?}: strconv.ParseInt: parsing {value:?}: {reason}")
    })
}

async fn schema_diff_request(
    service: AuthService,
    ctx: RequestContext,
    body: axum::body::Body,
    name: String,
) -> Response {
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: super::wire::bytebase::v1::DiffSchemaRequest =
        match gateway_json::typed_body("bytebase.v1.DiffSchemaRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
    req.name = name;
    gateway_response(service.diff_schema(ctx, req).await)
}

async fn changelog(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{GetChangelogRequest, ListChangelogsRequest};
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let prefix = ids
        .get("project")
        .map(|id| format!("projects/{id}/"))
        .unwrap_or_default();
    let parent = format!(
        "{prefix}instances/{}/databases/{}",
        ids["instance"], ids["database"]
    );
    if parts.method == Method::POST
        && let Some(id) = ids.get("entry").and_then(|v| v.strip_suffix(":diffSchema"))
    {
        return schema_diff_request(service, ctx, body, format!("{parent}/changelogs/{id}")).await;
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let query = parts.uri.query().unwrap_or_default();
    if let Err(e) = validate_query(query) {
        return gateway_error(ConnectError::invalid_argument(e));
    }
    let mut req = ListChangelogsRequest {
        parent,
        ..Default::default()
    };
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "view" => {
                let raw = value
                    .parse::<i32>()
                    .map_or_else(|_| json!(value), |n| json!(n));
                req.view = match serde_json::from_value(raw) {
                    Ok(v) => v,
                    Err(_) => {
                        return gateway_error(ConnectError::invalid_argument(format!(
                            r#"parsing field "view": {value:?} is not a valid value"#
                        )));
                    }
                };
            }
            _ if ids.contains_key("entry") => {}
            "pageSize" | "page_size" => match parse_page_size(&value) {
                Ok(v) => req.page_size = v,
                Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
            },
            "pageToken" | "page_token" => req.page_token = value.into_owned(),
            "filter" => req.filter = value.into_owned(),
            _ => {}
        }
    }
    if let Some(id) = ids.get("entry") {
        let name = format!("{}/changelogs/{id}", req.parent);
        return gateway_response(
            service
                .get_changelog(
                    ctx,
                    GetChangelogRequest {
                        name,
                        view: req.view,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    gateway_response(service.list_changelogs(ctx, req).await)
}

async fn revisions(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        BatchCreateRevisionsRequest, DeleteRevisionRequest, GetRevisionRequest,
        ListRevisionsRequest,
    };
    let (parts, body) = request.into_parts();
    let prefix = ids
        .get("project")
        .map(|id| format!("projects/{id}/"))
        .unwrap_or_default();
    let parent = format!(
        "{prefix}instances/{}/databases/{}",
        ids["instance"], ids["database"]
    );
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if let Some(key) = ids.get("entry") {
        let name = format!("{parent}/revisions/{key}");
        return match parts.method {
            Method::GET => gateway_response(
                service
                    .get_revision(
                        ctx,
                        GetRevisionRequest {
                            name,
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            Method::DELETE => gateway_response(
                service
                    .delete_revision(
                        ctx,
                        DeleteRevisionRequest {
                            name,
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            _ => method_error(parts.method, parts.uri),
        };
    }
    if parts.uri.path().ends_with(":batchCreate") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: BatchCreateRevisionsRequest =
            match gateway_json::typed_body("bytebase.v1.BatchCreateRevisionsRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.parent = parent;
        return gateway_response(service.batch_create_revisions(ctx, req).await);
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let options = match list_query(parts.uri.query().unwrap_or_default(), false) {
        Ok(v) => v,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    gateway_response(
        service
            .list_revisions(
                ctx,
                ListRevisionsRequest {
                    parent,
                    page_size: options.page_size,
                    page_token: options.page_token,
                    show_deleted: options.show_deleted,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn releases(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        DeleteReleaseRequest, GetReleaseRequest, ListReleaseCategoriesRequest, ListReleasesRequest,
        Release, UndeleteReleaseRequest, UpdateReleaseRequest,
    };
    let (parts, body) = request.into_parts();
    let parent = format!("projects/{}", ids["project"]);
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let query = parts.uri.query().unwrap_or_default();
    if let Some(key) = ids.get("entry") {
        let name = format!("{parent}/releases/{key}");
        return match parts.method {
            Method::GET => gateway_response(
                service
                    .get_release(
                        ctx,
                        GetReleaseRequest {
                            name,
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            Method::DELETE => gateway_response(
                service
                    .delete_release(
                        ctx,
                        DeleteReleaseRequest {
                            name,
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            Method::POST if key.ends_with(":undelete") => gateway_response(
                service
                    .undelete_release(
                        ctx,
                        UndeleteReleaseRequest {
                            name: name.strip_suffix(":undelete").unwrap().to_owned(),
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            Method::PATCH => {
                let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                    return StatusCode::PAYLOAD_TOO_LARGE.into_response();
                };
                let mut release: Release =
                    match gateway_json::typed_body("bytebase.v1.Release", &bytes) {
                        Ok(v) => v,
                        Err(e) => return gateway_error(e),
                    };
                release.name = name;
                let (_, paths) = match patch_options("bytebase.v1.Release", query, &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
                let mask = buffa_types::google::protobuf::FieldMask {
                    paths,
                    ..Default::default()
                };
                gateway_response(
                    service
                        .update_release(
                            ctx,
                            UpdateReleaseRequest {
                                release: release.into(),
                                update_mask: mask.into(),
                                ..Default::default()
                            },
                        )
                        .await,
                )
            }
            _ => method_error(parts.method, parts.uri),
        };
    }
    if parts.uri.path().ends_with("/releases:check") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::CheckReleaseRequest =
            match gateway_json::typed_body("bytebase.v1.CheckReleaseRequest", &bytes) {
                Ok(req) => req,
                Err(e) => return gateway_error(e),
            };
        req.parent = parent;
        return gateway_response(service.check_release(ctx, req).await);
    }
    if parts.method == Method::POST && parts.uri.path().ends_with("/releases") {
        use super::wire::bytebase::v1::CreateReleaseRequest;
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let release: Release = match gateway_json::typed_body("bytebase.v1.Release", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let mut req = CreateReleaseRequest {
            parent,
            release: release.into(),
            ..Default::default()
        };
        if let Err(e) = validate_query(query) {
            return gateway_error(ConnectError::invalid_argument(e));
        }
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "releaseIdTimezone" | "release_id_timezone" => {
                    req.release_id_timezone = value.into_owned()
                }
                "releaseIdTemplate" | "release_id_template" => {
                    req.release_id_template = value.into_owned()
                }
                _ => {}
            }
        }
        return gateway_response(service.create_release(ctx, req).await);
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    if parts.uri.path().ends_with(":listCategories") {
        return gateway_response(
            service
                .list_release_categories(
                    ctx,
                    ListReleaseCategoriesRequest {
                        parent,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    let options = match list_query(query, false) {
        Ok(v) => v,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    gateway_response(
        service
            .list_releases(
                ctx,
                ListReleasesRequest {
                    parent,
                    page_size: options.page_size,
                    page_token: options.page_token,
                    show_deleted: options.show_deleted,
                    filter: options.filter,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn access_grants(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        ActivateAccessGrantRequest, GetAccessGrantRequest, ListAccessGrantsRequest,
        RevokeAccessGrantRequest, SearchMyAccessGrantsRequest,
    };
    let (parts, body) = request.into_parts();
    let parent = format!("projects/{}", ids["project"]);
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.uri.path().ends_with(":searchMy") && !ids.contains_key("entry") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: SearchMyAccessGrantsRequest =
            match gateway_json::typed_body("bytebase.v1.SearchMyAccessGrantsRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.parent = parent;
        return gateway_response(service.search_my_access_grants(ctx, req).await);
    }
    if parts.method == Method::POST && !ids.contains_key("entry") {
        use super::wire::bytebase::v1::{AccessGrant, CreateAccessGrantRequest};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let grant: AccessGrant = match gateway_json::typed_body("bytebase.v1.AccessGrant", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        return gateway_response(
            service
                .create_access_grant(
                    ctx,
                    CreateAccessGrantRequest {
                        parent,
                        access_grant: grant.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::POST
        && let Some(id) = ids.get("entry").and_then(|s| s.strip_suffix(":activate"))
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: ActivateAccessGrantRequest = if bytes.is_empty() {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.ActivateAccessGrantRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            }
        };
        req.name = format!("{parent}/accessGrants/{id}");
        return gateway_response(service.activate_access_grant(ctx, req).await);
    }
    if parts.method == Method::POST
        && let Some(id) = ids.get("entry").and_then(|s| s.strip_suffix(":revoke"))
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: RevokeAccessGrantRequest = if bytes.is_empty() {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.RevokeAccessGrantRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            }
        };
        req.name = format!("{parent}/accessGrants/{id}");
        return gateway_response(service.revoke_access_grant(ctx, req).await);
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    if let Some(id) = ids.get("entry") {
        let name = format!("{parent}/accessGrants/{id}");
        return gateway_response(
            service
                .get_access_grant(
                    ctx,
                    GetAccessGrantRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    let q = match list_query(parts.uri.query().unwrap_or_default(), true) {
        Ok(v) => v,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    gateway_response(
        service
            .list_access_grants(
                ctx,
                ListAccessGrantsRequest {
                    parent,
                    page_size: q.page_size,
                    page_token: q.page_token,
                    order_by: q.order_by,
                    filter: q.filter,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn subscription(State(service): State<AuthService>, request: Request) -> Response {
    use super::wire::bytebase::v1::{ExportVCSProviderUsersRequest, GetSubscriptionRequest};
    let (parts, body) = request.into_parts();
    if parts.uri.path().ends_with("/license") {
        if parts.method != Method::PATCH {
            return method_error(parts.method, parts.uri);
        }
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let req = match gateway_json::typed_body("bytebase.v1.UploadLicenseRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        return gateway_response(service.upload_license(ctx, req).await);
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.uri.path().ends_with(":vcsProviderUsersExport") {
        gateway_response(
            service
                .export_vcs_users(ctx, ExportVCSProviderUsersRequest::default())
                .await,
        )
    } else {
        gateway_response(
            service
                .get_subscription(ctx, GetSubscriptionRequest::default())
                .await,
        )
    }
}

async fn list_settings(State(service): State<AuthService>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.list_settings(ctx, Default::default()).await)
}
async fn get_setting(
    State(service): State<AuthService>,
    Path(key): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method == Method::PATCH {
        use super::wire::bytebase::v1::{Setting, UpdateSettingRequest};
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut setting: Setting = match gateway_json::typed_body("bytebase.v1.Setting", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        setting.name = format!("settings/{key}");
        let query = parts.uri.query().unwrap_or_default();
        let (allow_missing, paths) = match patch_options("bytebase.v1.Setting", query, &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let mut validate_only = false;
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            if matches!(name.as_ref(), "validateOnly" | "validate_only") {
                validate_only = match parse_bool("validate_only", &value) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
                };
            }
        }
        let mask = buffa_types::google::protobuf::FieldMask {
            paths,
            ..Default::default()
        };
        return gateway_response(
            service
                .update_setting(
                    ctx,
                    UpdateSettingRequest {
                        setting: setting.into(),
                        allow_missing,
                        validate_only,
                        update_mask: mask.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_setting(
                ctx,
                super::wire::bytebase::v1::GetSettingRequest {
                    name: format!("settings/{key}"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn test_email_setting(
    State(service): State<AuthService>,
    Path(workspace): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: super::wire::bytebase::v1::TestEmailSettingRequest =
        match gateway_json::typed_body("bytebase.v1.TestEmailSettingRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
    req.parent = format!("workspaces/{workspace}");
    gateway_response(service.test_email_setting(ctx, req).await)
}
async fn ai_chat(State(service): State<AuthService>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let req: super::wire::bytebase::v1::AIChatRequest =
        match gateway_json::typed_body("bytebase.v1.AIChatRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
    gateway_response(service.ai_chat(ctx, req).await)
}

async fn database_resource(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{BatchGetDatabasesRequest, GetDatabaseRequest};
    use super::wire::bytebase::v1::{BatchUpdateDatabasesRequest, Database, UpdateDatabaseRequest};
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let mut parent = ids
        .get("project")
        .map(|id| format!("projects/{id}"))
        .unwrap_or_default();
    if let Some(id) = ids.get("instance") {
        if !parent.is_empty() {
            parent.push('/');
        }
        parent.push_str(&format!("instances/{id}"));
    }
    if let Some(id) = ids.get("metadata_database") {
        if parts.method != Method::GET {
            return method_error(parts.method, parts.uri);
        }
        let mut req = super::wire::bytebase::v1::GetDatabaseMetadataRequest {
            name: format!("{parent}/databases/{id}/metadata"),
            ..Default::default()
        };
        let query = parts.uri.query().unwrap_or_default();
        if let Err(e) = validate_query(query) {
            return gateway_error(ConnectError::invalid_argument(e));
        }
        for (key, v) in form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "filter" => req.filter = v.into_owned(),
                "limit" => {
                    req.limit = match parse_page_size(&v) {
                        Ok(n) => n,
                        Err(e) => {
                            return gateway_error(ConnectError::invalid_argument(
                                e.replace("page_size", "limit"),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        return gateway_response(service.get_database_metadata(ctx, req).await);
    }
    if let Some(id) = ids
        .get("sdl_database")
        .or_else(|| ids.get("definition_database"))
    {
        if parts.method != Method::GET {
            return method_error(parts.method, parts.uri);
        }
        let query = parts.uri.query().unwrap_or_default();
        if let Err(e) = validate_query(query) {
            return gateway_error(ConnectError::invalid_argument(e));
        }
        let sdl = ids.contains_key("sdl_database");
        let suffix = if sdl { "sdlSchema" } else { "schemaString" };
        let mut input = serde_json::json!({"name":format!("{parent}/databases/{id}/{suffix}")});
        for (k, v) in form_urlencoded::parse(query.as_bytes()) {
            match k.as_ref() {
                "schema" | "object" if !sdl => input[k.as_ref()] = serde_json::json!(v),
                key if key == if sdl { "format" } else { "type" } => {
                    input[key] = v
                        .parse::<i32>()
                        .map(serde_json::Value::from)
                        .unwrap_or_else(|_| serde_json::json!(v))
                }
                _ => {}
            }
        }
        if sdl {
            return match gateway_json::typed_body(
                "bytebase.v1.GetDatabaseSDLSchemaRequest",
                input.to_string().as_bytes(),
            ) {
                Ok(req) => gateway_response(service.get_sdl(ctx, req).await),
                Err(e) => gateway_error(e),
            };
        }
        return match gateway_json::typed_body(
            "bytebase.v1.GetSchemaStringRequest",
            input.to_string().as_bytes(),
        ) {
            Ok(req) => gateway_response(service.get_definition(ctx, req).await),
            Err(e) => gateway_error(e),
        };
    }
    if let Some(id) = ids.get("schema_database") {
        if parts.method != Method::GET {
            return method_error(parts.method, parts.uri);
        }
        return gateway_response(
            service
                .get_database_schema(
                    ctx,
                    super::wire::bytebase::v1::GetDatabaseSchemaRequest {
                        name: format!("{parent}/databases/{id}/schema"),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::POST {
        if let Some(id) = ids
            .get("database")
            .and_then(|id| id.strip_suffix(":diffSchema"))
        {
            return schema_diff_request(service, ctx, body, format!("{parent}/databases/{id}"))
                .await;
        }
        if let Some(id) = ids
            .get("database")
            .and_then(|id| id.strip_suffix(":diffMetadata"))
        {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: super::wire::bytebase::v1::DiffMetadataRequest =
                match gateway_json::typed_body("bytebase.v1.DiffMetadataRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.name = format!("{parent}/databases/{id}");
            return gateway_response(service.diff_metadata(ctx, req).await);
        }
        if let Some(id) = ids.get("database").and_then(|id| id.strip_suffix(":query")) {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: super::wire::bytebase::v1::QueryRequest =
                match gateway_json::typed_body("bytebase.v1.QueryRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.name = format!("{parent}/databases/{id}");
            return gateway_response(service.sql_query(ctx, req).await);
        }
        if let Some(id) = ids
            .get("database")
            .and_then(|id| id.strip_suffix(":export"))
        {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: super::wire::bytebase::v1::ExportRequest =
                match gateway_json::typed_body("bytebase.v1.ExportRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.name = format!("{parent}/databases/{id}");
            return gateway_response(service.sql_export(ctx, req).await);
        }
        use super::wire::bytebase::v1::{BatchSyncDatabasesRequest, SyncDatabaseRequest};
        let single = ids.get("database").and_then(|id| id.strip_suffix(":sync"));
        let batch =
            !ids.contains_key("database") && parts.uri.path().ends_with("/databases:batchSync");
        if single.is_some() || batch {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            if let Some(id) = single {
                let mut req: SyncDatabaseRequest =
                    match gateway_json::typed_body("bytebase.v1.SyncDatabaseRequest", &bytes) {
                        Ok(v) => v,
                        Err(e) => return gateway_error(e),
                    };
                req.name = format!("{parent}/databases/{id}");
                return gateway_response(service.sync_database(ctx, req).await);
            }
            let mut req: BatchSyncDatabasesRequest =
                match gateway_json::typed_body("bytebase.v1.BatchSyncDatabasesRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.parent = parent;
            return gateway_response(service.batch_sync_databases(ctx, req).await);
        }
    }
    let batch_update =
        parts.uri.path().ends_with("/databases:batchUpdate") && !ids.contains_key("database");
    if (parts.method == Method::PATCH && ids.contains_key("database"))
        || (parts.method == Method::POST && batch_update)
    {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        if batch_update {
            let mut req: BatchUpdateDatabasesRequest =
                match gateway_json::typed_body("bytebase.v1.BatchUpdateDatabasesRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.parent = parent;
            return gateway_response(service.batch_update_databases(ctx, req).await);
        }
        let mut database: Database = match gateway_json::typed_body("bytebase.v1.Database", &bytes)
        {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        database.name = format!("{parent}/databases/{}", ids["database"]);
        let (_, paths) = match patch_options(
            "bytebase.v1.Database",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let req = UpdateDatabaseRequest {
            database: database.into(),
            update_mask: buffa_types::google::protobuf::FieldMask {
                paths,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        };
        return gateway_response(service.update_database(ctx, req).await);
    }
    if parts.method != Method::GET || batch_update {
        return method_error(parts.method, parts.uri);
    }
    if !ids.contains_key("database") && parts.uri.path().ends_with("/databases") {
        if let Some(id) = ids.get("workspace") {
            parent = format!("workspaces/{id}")
        }
        let q = match list_query(parts.uri.query().unwrap_or_default(), true) {
            Ok(q) => q,
            Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
        };
        return gateway_response(
            service
                .list_databases(
                    ctx,
                    super::wire::bytebase::v1::ListDatabasesRequest {
                        parent,
                        page_token: q.page_token,
                        page_size: q.page_size,
                        order_by: q.order_by,
                        filter: q.filter,
                        show_deleted: q.show_deleted,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if let Some(id) = ids.get("database") {
        return gateway_response(
            service
                .get_database(
                    ctx,
                    GetDatabaseRequest {
                        name: format!("{parent}/databases/{id}"),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    let names = form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes())
        .filter(|(key, _)| key == "names")
        .map(|(_, value)| value.into_owned())
        .collect();
    gateway_response(
        service
            .batch_get_databases(
                ctx,
                BatchGetDatabasesRequest {
                    names,
                    parent,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn instance_resource(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{BatchUpdateInstancesRequest, Instance, UpdateInstanceRequest};
    use super::wire::bytebase::v1::{DeleteInstanceRequest, UndeleteInstanceRequest};
    use super::wire::bytebase::v1::{GetInstanceRequest, ListInstancesRequest};
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let parent = ids.get("project").map(|p| format!("projects/{p}"));
    if !ids.contains_key("instance") {
        use super::wire::bytebase::v1::BatchSyncInstancesRequest;
        if parts.uri.path().ends_with("instances:import") {
            use super::wire::bytebase::v1::ImportInstancesRequest;
            if parts.method != Method::POST {
                return method_error(parts.method, parts.uri);
            }
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: ImportInstancesRequest =
                match gateway_json::typed_body("bytebase.v1.ImportInstancesRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            if parent.is_some() {
                req.parent = parent;
            }
            return gateway_response(service.import_instances(ctx, req).await);
        }
        if parts.uri.path().ends_with("instances:discoverNeonBranches") {
            use super::wire::bytebase::v1::DiscoverNeonBranchesRequest;
            if parts.method != Method::POST {
                return method_error(parts.method, parts.uri);
            }
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: DiscoverNeonBranchesRequest =
                match gateway_json::typed_body("bytebase.v1.DiscoverNeonBranchesRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            if parent.is_some() {
                req.parent = parent;
            }
            return gateway_response(service.discover_neon_branches(ctx, req).await);
        }
        if parts
            .uri
            .path()
            .ends_with("instances:prepareSampleProjectInstance")
        {
            use super::wire::bytebase::v1::PrepareSampleProjectInstanceRequest;
            if parts.method != Method::POST {
                return method_error(parts.method, parts.uri);
            }
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: PrepareSampleProjectInstanceRequest = match gateway_json::typed_body(
                "bytebase.v1.PrepareSampleProjectInstanceRequest",
                &bytes,
            ) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            req.parent = parent.unwrap_or_default();
            return gateway_response(service.prepare_sample_project_instance(ctx, req).await);
        }
        if parts.uri.path().ends_with("instances:batchSync") {
            if parts.method != Method::POST {
                return method_error(parts.method, parts.uri);
            }
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: BatchSyncInstancesRequest =
                match gateway_json::typed_body("bytebase.v1.BatchSyncInstancesRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            if parent.is_some() {
                req.parent = parent
            }
            return gateway_response(service.batch_sync_instances(ctx, req).await);
        }
        if parts.uri.path().ends_with("instances:batchUpdate") {
            if parts.method != Method::POST {
                return method_error(parts.method, parts.uri);
            }
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: BatchUpdateInstancesRequest =
                match gateway_json::typed_body("bytebase.v1.BatchUpdateInstancesRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            if parent.is_some() {
                req.parent = parent
            }
            return gateway_response(service.batch_update_instances(ctx, req).await);
        }
        if parts.method == Method::POST {
            use super::wire::bytebase::v1::CreateInstanceRequest;
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let instance: Instance = match gateway_json::typed_body("bytebase.v1.Instance", &bytes)
            {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            let query = parts.uri.query().unwrap_or_default();
            if let Err(e) = validate_query(query) {
                return gateway_error(ConnectError::invalid_argument(e));
            }
            let mut req = CreateInstanceRequest {
                instance: instance.into(),
                parent,
                ..Default::default()
            };
            for (name, value) in form_urlencoded::parse(query.as_bytes()) {
                match name.as_ref() {
                    "instanceId" | "instance_id" => req.instance_id = value.into_owned(),
                    "validateOnly" | "validate_only" => {
                        req.validate_only = match parse_bool("validate_only", &value) {
                            Ok(v) => v,
                            Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
                        }
                    }
                    _ => {}
                }
            }
            return gateway_response(service.create_instance(ctx, req).await);
        }
        if parts.method != Method::GET {
            return method_error(parts.method, parts.uri);
        }
    }
    if let Some(id) = ids.get("instance") {
        let name = parent
            .map(|p| format!("{p}/instances/{id}"))
            .unwrap_or_else(|| format!("instances/{id}"));
        if parts.method == Method::POST
            && let Some(name) = name.strip_suffix(":sync")
        {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: super::wire::bytebase::v1::SyncInstanceRequest =
                match gateway_json::typed_body("bytebase.v1.SyncInstanceRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.name = name.to_owned();
            return gateway_response(service.sync_instance(ctx, req).await);
        }
        if parts.method == Method::POST
            && let Some(name) = name.strip_suffix(":databases")
        {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: super::wire::bytebase::v1::ListInstanceDatabaseRequest =
                match gateway_json::typed_body("bytebase.v1.ListInstanceDatabaseRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.name = name.to_owned();
            return gateway_response(service.list_instance_database(ctx, req).await);
        }
        if parts.method == Method::POST
            && let Some(name) = name.strip_suffix(":addDataSource")
        {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: super::wire::bytebase::v1::AddDataSourceRequest =
                match gateway_json::typed_body("bytebase.v1.AddDataSourceRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.name = name.to_owned();
            return gateway_response(service.add_data_source(ctx, req).await);
        }
        if parts.method == Method::POST
            && let Some(name) = name.strip_suffix(":removeDataSource")
        {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: super::wire::bytebase::v1::RemoveDataSourceRequest =
                match gateway_json::typed_body("bytebase.v1.RemoveDataSourceRequest", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            req.name = name.to_owned();
            return gateway_response(service.remove_data_source(ctx, req).await);
        }
        if parts.method == Method::PATCH
            && let Some(name) = name.strip_suffix(":updateDataSource")
        {
            use super::wire::bytebase::v1::{DataSource, UpdateDataSourceRequest};
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let source: DataSource =
                match gateway_json::typed_body("bytebase.v1.DataSource", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            let query = parts.uri.query().unwrap_or_default();
            let (allow_missing, paths) =
                match patch_options("bytebase.v1.DataSource", query, &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            let mut validate_only = false;
            for (key, value) in form_urlencoded::parse(query.as_bytes()) {
                if matches!(key.as_ref(), "validateOnly" | "validate_only") {
                    validate_only = match parse_bool("validate_only", &value) {
                        Ok(v) => v,
                        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
                    };
                }
            }
            let req = UpdateDataSourceRequest {
                name: name.to_owned(),
                data_source: source.into(),
                update_mask: buffa_types::google::protobuf::FieldMask {
                    paths,
                    ..Default::default()
                }
                .into(),
                allow_missing,
                validate_only,
                ..Default::default()
            };
            return gateway_response(service.update_data_source(ctx, req).await);
        }
        if parts.method == Method::PATCH {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut instance: Instance =
                match gateway_json::typed_body("bytebase.v1.Instance", &bytes) {
                    Ok(v) => v,
                    Err(e) => return gateway_error(e),
                };
            instance.name = name;
            let (allow_missing, paths) = match patch_options(
                "bytebase.v1.Instance",
                parts.uri.query().unwrap_or_default(),
                &bytes,
            ) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
            let req = UpdateInstanceRequest {
                instance: instance.into(),
                allow_missing,
                update_mask: buffa_types::google::protobuf::FieldMask {
                    paths,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            };
            return gateway_response(service.update_instance(ctx, req).await);
        }
        if parts.method == Method::DELETE {
            let mut req = DeleteInstanceRequest {
                name,
                ..Default::default()
            };
            let query = parts.uri.query().unwrap_or_default();
            if let Err(e) = validate_query(query) {
                return gateway_error(ConnectError::invalid_argument(e));
            }
            for (k, v) in form_urlencoded::parse(query.as_bytes()) {
                if !matches!(k.as_ref(), "force" | "purge") {
                    continue;
                }
                let flag = match parse_bool(&k, &v) {
                    Ok(flag) => flag,
                    Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
                };
                if k == "force" {
                    req.force = flag
                } else {
                    req.purge = flag
                }
            }
            return gateway_response(service.delete_instance(ctx, req).await);
        }
        if parts.method == Method::POST
            && let Some(name) = name.strip_suffix(":undelete")
        {
            let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let mut req: UndeleteInstanceRequest =
                match gateway_json::typed_body("bytebase.v1.UndeleteInstanceRequest", &bytes) {
                    Ok(req) => req,
                    Err(e) => return gateway_error(e),
                };
            req.name = name.to_owned();
            return gateway_response(service.undelete_instance(ctx, req).await);
        }
        if parts.method != Method::GET {
            return method_error(parts.method, parts.uri);
        }
        return gateway_response(
            service
                .get_instance(
                    ctx,
                    GetInstanceRequest {
                        name,
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    let q = match list_query(parts.uri.query().unwrap_or_default(), true) {
        Ok(q) => q,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    gateway_response(
        service
            .list_instances(
                ctx,
                ListInstancesRequest {
                    parent,
                    page_token: q.page_token,
                    page_size: q.page_size,
                    order_by: q.order_by,
                    filter: q.filter,
                    show_deleted: q.show_deleted,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn issue_comments(
    State(service): State<AuthService>,
    Path(ids): Path<std::collections::HashMap<String, String>>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{GetIssueCommentRequest, ListIssueCommentsRequest};
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let parent = format!("projects/{}/issues/{}", ids["project"], ids["issue"]);
    if let Some(id) = ids.get("comment") {
        return gateway_response(
            service
                .get_issue_comment(
                    ctx,
                    GetIssueCommentRequest {
                        name: format!("{parent}/issueComments/{id}"),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    let q = match list_query(parts.uri.query().unwrap_or_default(), true) {
        Ok(q) => q,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    gateway_response(
        service
            .list_issue_comments(
                ctx,
                ListIssueCommentsRequest {
                    parent,
                    page_token: q.page_token,
                    page_size: q.page_size,
                    filter: q.filter,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn review_run(
    State(service): State<AuthService>,
    Path((project, issue)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::GetReviewRunRequest;
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_review_run(
                ctx,
                GetReviewRunRequest {
                    name: format!("projects/{project}/issues/{issue}/reviewRun"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn comment_action(
    State(service): State<AuthService>,
    Path((project, action)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{CreateIssueCommentRequest, IssueComment};
    let (parts, body) = request.into_parts();
    if parts.method == Method::GET && !action.contains(':') {
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(
            service
                .get_issue(
                    ctx,
                    super::wire::bytebase::v1::GetIssueRequest {
                        name: format!("projects/{project}/issues/{action}"),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method == Method::PATCH && !action.contains(':') {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut issue: super::wire::bytebase::v1::Issue =
            match gateway_json::typed_body("bytebase.v1.Issue", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        issue.name = format!("projects/{project}/issues/{action}");
        let (allow_missing, paths) = match patch_options(
            "bytebase.v1.Issue",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(
            service
                .update_issue(
                    ctx,
                    super::wire::bytebase::v1::UpdateIssueRequest {
                        issue: issue.into(),
                        allow_missing,
                        update_mask: buffa_types::google::protobuf::FieldMask {
                            paths,
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if let Some(issue) = action.strip_suffix(":approve") {
        use super::wire::bytebase::v1::ApproveIssueRequest;
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: ApproveIssueRequest = if bytes.is_empty() {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.ApproveIssueRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            }
        };
        req.name = format!("projects/{project}/issues/{issue}");
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(service.approve_issue(ctx, req).await);
    }
    if let Some(issue) = action.strip_suffix(":reject") {
        use super::wire::bytebase::v1::RejectIssueRequest;
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: RejectIssueRequest = if bytes.is_empty() {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.RejectIssueRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            }
        };
        req.name = format!("projects/{project}/issues/{issue}");
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(service.reject_issue(ctx, req).await);
    }
    if let Some(issue) = action.strip_suffix(":request") {
        use super::wire::bytebase::v1::RequestIssueRequest;
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: RequestIssueRequest = if bytes.is_empty() {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.RequestIssueRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            }
        };
        req.name = format!("projects/{project}/issues/{issue}");
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(service.request_issue(ctx, req).await);
    }
    if let Some(issue) = action.strip_suffix(":retryApproval") {
        use super::wire::bytebase::v1::RetryIssueApprovalRequest;
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: RetryIssueApprovalRequest = if bytes.is_empty() {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.RetryIssueApprovalRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            }
        };
        req.name = format!("projects/{project}/issues/{issue}");
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(service.retry_issue_approval(ctx, req).await);
    }
    let Some(issue) = action.strip_suffix(":comment") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !matches!(parts.method, Method::POST | Method::PATCH) {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let comment: IssueComment = match gateway_json::typed_body("bytebase.v1.IssueComment", &bytes) {
        Ok(v) => v,
        Err(e) => return gateway_error(e),
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    if parts.method == Method::PATCH {
        let (allow_missing, paths) = match patch_options(
            "bytebase.v1.IssueComment",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        return gateway_response(
            service
                .update_issue_comment(
                    ctx,
                    super::wire::bytebase::v1::UpdateIssueCommentRequest {
                        parent: format!("projects/{project}/issues/{issue}"),
                        issue_comment: comment.into(),
                        allow_missing,
                        update_mask: buffa_types::google::protobuf::FieldMask {
                            paths,
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    gateway_response(
        service
            .create_issue_comment(
                ctx,
                CreateIssueCommentRequest {
                    parent: format!("projects/{project}/issues/{issue}"),
                    issue_comment: comment.into(),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn issue_collection(
    State(service): State<AuthService>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::{
        BatchUpdateIssuesStatusRequest, ListIssuesRequest, SearchIssuesRequest,
    };
    let (parts, body) = request.into_parts();
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    let parent = format!("projects/{project}");
    if parts.uri.path().ends_with(":batchUpdateStatus") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: BatchUpdateIssuesStatusRequest =
            match gateway_json::typed_body("bytebase.v1.BatchUpdateIssuesStatusRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.parent = parent;
        return gateway_response(service.batch_issue_status(ctx, req).await);
    }
    if parts.uri.path().ends_with(":search") {
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: SearchIssuesRequest =
            match gateway_json::typed_body("bytebase.v1.SearchIssuesRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        req.parent = parent;
        return gateway_response(service.search_issues(ctx, req).await);
    }
    if parts.method == Method::POST {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let issue: super::wire::bytebase::v1::Issue =
            match gateway_json::typed_body("bytebase.v1.Issue", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        return gateway_response(
            service
                .create_issue(
                    ctx,
                    super::wire::bytebase::v1::CreateIssueRequest {
                        parent,
                        issue: issue.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let input = parts.uri.query().unwrap_or_default();
    let q = match list_query(input, true) {
        Ok(v) => v,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    let query = form_urlencoded::parse(input.as_bytes())
        .find(|(k, _)| k == "query")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    gateway_response(
        service
            .list_issues(
                ctx,
                ListIssuesRequest {
                    parent,
                    query,
                    page_size: q.page_size,
                    page_token: q.page_token,
                    filter: q.filter,
                    order_by: q.order_by,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn plan_resource(
    State(service): State<AuthService>,
    Path((project, plan)): Path<(String, String)>,
    request: Request,
) -> Response {
    if request.method() == Method::POST && plan.ends_with(":runPlanChecks") {
        return run_plan_checks(State(service), Path((project, plan)), request).await;
    }
    let (parts, body) = request.into_parts();
    if parts.method == Method::PATCH {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut input: super::wire::bytebase::v1::Plan =
            match gateway_json::typed_body("bytebase.v1.Plan", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            };
        input.name = format!("projects/{project}/plans/{plan}");
        let (allow_missing, paths) = match patch_options(
            "bytebase.v1.Plan",
            parts.uri.query().unwrap_or_default(),
            &bytes,
        ) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(
            service
                .update_plan(
                    ctx,
                    super::wire::bytebase::v1::UpdatePlanRequest {
                        plan: input.into(),
                        allow_missing,
                        update_mask: buffa_types::google::protobuf::FieldMask {
                            paths,
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_plan(
                ctx,
                super::wire::bytebase::v1::GetPlanRequest {
                    name: format!("projects/{project}/plans/{plan}"),
                    ..Default::default()
                },
            )
            .await,
    )
}
async fn plan_collection(
    State(service): State<AuthService>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method == Method::POST {
        use super::wire::bytebase::v1::{CreatePlanRequest, Plan};
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let input: Plan = match gateway_json::typed_body("bytebase.v1.Plan", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        };
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(
            service
                .create_plan(
                    ctx,
                    CreatePlanRequest {
                        parent: format!("projects/{project}"),
                        plan: input.into(),
                        ..Default::default()
                    },
                )
                .await,
        );
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let q = match list_query(parts.uri.query().unwrap_or_default(), true) {
        Ok(v) => v,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .list_plans(
                ctx,
                super::wire::bytebase::v1::ListPlansRequest {
                    parent: format!("projects/{project}"),
                    page_size: q.page_size,
                    page_token: q.page_token,
                    filter: q.filter,
                    ..Default::default()
                },
            )
            .await,
    )
}
async fn plan_check_resource(
    State(service): State<AuthService>,
    Path((project, plan)): Path<(String, String)>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_plan_check_run(
                ctx,
                super::wire::bytebase::v1::GetPlanCheckRunRequest {
                    name: format!("projects/{project}/plans/{plan}/planCheckRun"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn cancel_plan_check(
    State(service): State<AuthService>,
    Path((project, plan)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::CancelPlanCheckRunRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: CancelPlanCheckRunRequest = if bytes.is_empty() {
        Default::default()
    } else {
        match gateway_json::typed_body("bytebase.v1.CancelPlanCheckRunRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        }
    };
    req.name = format!("projects/{project}/plans/{plan}/planCheckRun");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.cancel_plan_check_run(ctx, req).await)
}

async fn rollout_resource(
    State(service): State<AuthService>,
    Path((project, plan)): Path<(String, String)>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method == Method::POST {
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::CreateRolloutRequest = if bytes.is_empty() {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.CreateRolloutRequest", &bytes) {
                Ok(v) => v,
                Err(e) => return gateway_error(e),
            }
        };
        req.parent = format!("projects/{project}/plans/{plan}");
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(service.create_rollout(ctx, req).await);
    }
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_rollout(
                ctx,
                super::wire::bytebase::v1::GetRolloutRequest {
                    name: format!("projects/{project}/plans/{plan}/rollout"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn rollout_collection(
    State(service): State<AuthService>,
    Path(project): Path<String>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let q = match list_query(parts.uri.query().unwrap_or_default(), true) {
        Ok(v) => v,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .list_rollouts(
                ctx,
                super::wire::bytebase::v1::ListRolloutsRequest {
                    parent: format!("projects/{project}"),
                    page_size: q.page_size,
                    page_token: q.page_token,
                    filter: q.filter,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn task_run_resource(
    State(service): State<AuthService>,
    Path((project, plan, stage, task, run)): Path<(String, String, String, String, String)>,
    request: Request,
) -> Response {
    if let Some(run) = run.strip_suffix(":previewRollback") {
        let (parts, body) = request.into_parts();
        if parts.method != Method::POST {
            return method_error(parts.method, parts.uri);
        }
        let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let mut req: super::wire::bytebase::v1::PreviewTaskRunRollbackRequest = if bytes.is_empty()
        {
            Default::default()
        } else {
            match gateway_json::typed_body("bytebase.v1.PreviewTaskRunRollbackRequest", &bytes) {
                Ok(req) => req,
                Err(err) => return gateway_error(err),
            }
        };
        req.name = format!(
            "projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{run}"
        );
        let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
        return gateway_response(service.preview_task_run_rollback(ctx, req).await);
    }
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_task_run(
                ctx,
                super::wire::bytebase::v1::GetTaskRunRequest {
                    name: format!("projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{run}"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn task_run_collection(
    State(service): State<AuthService>,
    Path((project, plan, stage, task)): Path<(String, String, String, String)>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let q = match list_query(parts.uri.query().unwrap_or_default(), false) {
        Ok(v) => v,
        Err(e) => return gateway_error(ConnectError::invalid_argument(e)),
    };
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .list_task_runs(
                ctx,
                super::wire::bytebase::v1::ListTaskRunsRequest {
                    parent: format!(
                        "projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}"
                    ),
                    page_size: q.page_size,
                    page_token: q.page_token,
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn task_run_log_resource(
    State(service): State<AuthService>,
    Path((project, plan, stage, task, run)): Path<(String, String, String, String, String)>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_task_run_log(
                ctx,
                super::wire::bytebase::v1::GetTaskRunLogRequest {
                    parent: format!("projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{run}"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn task_run_session_resource(
    State(service): State<AuthService>,
    Path((project, plan, stage, task, run)): Path<(String, String, String, String, String)>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    if parts.method != Method::GET {
        return method_error(parts.method, parts.uri);
    }
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(
        service
            .get_task_run_session(
                ctx,
                super::wire::bytebase::v1::GetTaskRunSessionRequest {
                    parent: format!("projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}/taskRuns/{run}"),
                    ..Default::default()
                },
            )
            .await,
    )
}

async fn batch_cancel_task_runs(
    State(service): State<AuthService>,
    Path((project, plan, stage, task)): Path<(String, String, String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::BatchCancelTaskRunsRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: BatchCancelTaskRunsRequest = if bytes.is_empty() {
        Default::default()
    } else {
        match gateway_json::typed_body("bytebase.v1.BatchCancelTaskRunsRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        }
    };
    req.parent = format!("projects/{project}/plans/{plan}/rollout/stages/{stage}/tasks/{task}");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.batch_cancel_task_runs(ctx, req).await)
}

async fn batch_run_tasks(
    State(service): State<AuthService>,
    Path((project, plan, stage)): Path<(String, String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::BatchRunTasksRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: BatchRunTasksRequest = if bytes.is_empty() {
        Default::default()
    } else {
        match gateway_json::typed_body("bytebase.v1.BatchRunTasksRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        }
    };
    req.parent = format!("projects/{project}/plans/{plan}/rollout/stages/{stage}");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.batch_run_tasks(ctx, req).await)
}

async fn batch_skip_tasks(
    State(service): State<AuthService>,
    Path((project, plan, stage)): Path<(String, String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::BatchSkipTasksRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: BatchSkipTasksRequest = if bytes.is_empty() {
        Default::default()
    } else {
        match gateway_json::typed_body("bytebase.v1.BatchSkipTasksRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        }
    };
    req.parent = format!("projects/{project}/plans/{plan}/rollout/stages/{stage}");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.batch_skip_tasks(ctx, req).await)
}

async fn run_plan_checks(
    State(service): State<AuthService>,
    Path((project, plan)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::RunPlanChecksRequest;
    let (parts, body) = request.into_parts();
    let Some(plan) = plan.strip_suffix(":runPlanChecks") else {
        return method_error(parts.method, parts.uri);
    };
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: RunPlanChecksRequest = if bytes.is_empty() {
        Default::default()
    } else {
        match gateway_json::typed_body("bytebase.v1.RunPlanChecksRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        }
    };
    req.name = format!("projects/{project}/plans/{plan}");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.run_plan_checks(ctx, req).await)
}

async fn run_review(
    State(service): State<AuthService>,
    Path((project, issue)): Path<(String, String)>,
    request: Request,
) -> Response {
    use super::wire::bytebase::v1::RunReviewRequest;
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return method_error(parts.method, parts.uri);
    }
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let mut req: RunReviewRequest = if bytes.is_empty() {
        Default::default()
    } else {
        match gateway_json::typed_body("bytebase.v1.RunReviewRequest", &bytes) {
            Ok(v) => v,
            Err(e) => return gateway_error(e),
        }
    };
    req.name = format!("projects/{project}/issues/{issue}/reviewRun");
    let ctx = RequestContext::new(parts.headers).with_extensions(parts.extensions);
    gateway_response(service.run_review(ctx, req).await)
}
