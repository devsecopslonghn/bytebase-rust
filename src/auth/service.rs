use super::{
    headers,
    principal::{Principal, PrincipalKind, PrincipalResolver},
    tokens,
};
use crate::store::metadata_connection::Pool;
use crate::store::{metadata_json, web_refresh_tokens::WebRefreshTokens};
use axum::{
    extract::{ConnectInfo, Request},
    http::{Method, StatusCode},
    middleware::Next,
    response::Response as HttpResponse,
};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, Router, ServiceResult, handler_fn};
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Instant};

pub const LOGOUT_PATH: &str = "/bytebase.v1.AuthService/Logout";
#[derive(Clone)]
pub struct AuthService {
    pub(super) pool: Pool,
    pub(super) schema_syncs: Arc<super::database::SyncQueue>,
    pub(super) signals: Arc<super::signals::Signals>,
    pub(super) plan_checks: Arc<tokio::sync::Notify>,
    pub(super) approvals: Option<tokio::sync::mpsc::Sender<super::plans::Completion>>,
    pub(super) rollout_checks: Option<tokio::sync::mpsc::Sender<(String, i64)>>,
    pub(super) review_runs: Arc<tokio::sync::Notify>,
    pub(super) replica_id: Arc<str>,
    pub(super) review_v2: bool,
    pub(super) pending_tasks: Arc<tokio::sync::Notify>,
    pub(super) available_tasks: Arc<tokio::sync::Notify>,
    pub(super) postgres_tasks: Arc<tokio::sync::Notify>,
    pub(super) graph: Arc<crate::sharepoint::graph::Clients>,
    pub(super) actuator: Arc<crate::actuator::Snapshots>,
    pub(super) keys: Arc<super::wif_keys::KeyCache>,
    pub(super) secret: Arc<str>,
    pub(super) saas: bool,
    pub(super) external_url: Option<Arc<str>>,
    pub(super) license: super::session_policy::LicenseVerifier,
}
pub(super) struct Caller {
    pub email: String,
    pub name: String,
    pub workspace: String,
    pub actor: Option<tokens::Actor>,
}

pub(super) fn caller_ip(ctx: &RequestContext) -> String {
    ctx.header("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            ctx.header("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
        })
        .map(str::to_owned)
        .unwrap_or_else(|| {
            ctx.extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|v| v.0.ip().to_string())
                .unwrap_or_default()
        })
}
impl AuthService {
    pub async fn load(
        pool: impl Into<Pool>,
        saas: bool,
        mode: super::session_policy::LicenseMode,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let pool: Pool = pool.into();
        let row = pool
            .get()
            .await?
            .query_one(
                "SELECT payload::text,gen_random_uuid()::text FROM server_config LIMIT 1",
                &[],
            )
            .await?;
        let payload: String = row.try_get(0)?;
        let config = metadata_json::decode("bytebase.store.ServerConfigPayload", &payload)?;
        let secret = config
            .get_field_by_name("auth_secret")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        Ok(Self {
            pool,
            keys: Arc::default(),
            schema_syncs: Arc::default(),
            signals: Arc::default(),
            plan_checks: Arc::default(),
            review_runs: Arc::default(),
            approvals: None,
            rollout_checks: None,
            pending_tasks: Arc::default(),
            available_tasks: Arc::default(),
            postgres_tasks: Arc::default(),
            replica_id: row.try_get::<_, String>(1)?.into(),
            review_v2: saas || matches!(mode, super::session_policy::LicenseMode::Development),
            graph: Arc::default(),
            actuator: Arc::default(),
            secret: secret.into(),
            external_url: super::idp_login::deployment_url()?.map(Into::into),
            saas,
            license: super::session_policy::LicenseVerifier::source(mode),
        })
    }
    pub(super) async fn authenticate_access(
        &self,
        access: &str,
    ) -> Result<(Principal, tokens::VerifiedClaims), ConnectError> {
        if access.is_empty() {
            return Err(ConnectError::unauthenticated("access token not found"));
        }
        let claims = tokens::verify_for_general_api(
            access,
            self.secret.as_bytes(),
            super::session_policy::now_seconds(),
        )
        .map_err(|e| ConnectError::unauthenticated(e.to_string()))?;
        let user = PrincipalResolver::new(self.pool.clone())
            .resolve(&claims.subject, &claims.workspace_id, self.saas)
            .await
            .map_err(|e| ConnectError::unauthenticated(e.to_string()))?;
        Ok((user, claims))
    }

    // Public methods reject malformed headers. Invalid or expired tokens allow
    // anonymous access, while a verified principal supplies the audit identity.
    pub(super) async fn optional_caller(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<Option<Caller>, ConnectError> {
        let access = headers::access_token(headers).map_err(ConnectError::unauthenticated)?;
        let Ok((principal, claims)) = self.authenticate_access(&access).await else {
            return Ok(None);
        };
        let prefix = match principal.kind {
            PrincipalKind::EndUser => "users/",
            PrincipalKind::ServiceAccount => "serviceAccounts/",
            PrincipalKind::WorkloadIdentity => "workloadIdentities/",
        };
        Ok(Some(Caller {
            name: format!("{prefix}{}", principal.email),
            email: principal.email,
            workspace: claims.workspace_id,
            actor: claims.actor,
        }))
    }
    pub(super) async fn logout(&self, ctx: RequestContext, _: Empty) -> ServiceResult<Empty> {
        let identity = self.optional_caller(ctx.headers()).await?;
        let start = Instant::now();
        let token = headers::refresh_token(ctx.headers());
        if !token.is_empty()
            && let Err(error) = WebRefreshTokens::new(self.pool.clone())
                .delete(&tokens::hash_token(&token))
                .await
        {
            eprintln!("failed to delete refresh token: {error}");
        }
        let response = Response::new(Empty::default())
            .with_header("set-cookie", headers::CLEAR_ACCESS)
            .with_header("set-cookie", headers::CLEAR_REFRESH);
        if let Some(identity) = identity {
            let caller = caller_ip(&ctx);
            let elapsed = start.elapsed();
            let mut payload = json!({"parent":format!("workspaces/{}",identity.workspace),"method":LOGOUT_PATH,"user":identity.name,"severity":"INFO","request":"{}","response":"{}","latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos()),"requestMetadata":{"callerIp":caller,"callerSuppliedUserAgent":ctx.header("user-agent").and_then(|v|v.to_str().ok()).unwrap_or("")}});
            if let Some(actor) = identity.actor {
                payload["federatedIdentity"] = json!({"issuer":actor.iss,"subject":actor.sub});
            }
            self.write_audit(identity.workspace, payload).await;
        }
        Ok(response)
    }
    pub(super) async fn write_audit(&self, workspace: String, payload: serde_json::Value) {
        // Unary source auditing is best effort and outlives request cancellation.
        let pool = self.pool.clone();
        let write = tokio::spawn(async move {
            let parsed = super::audits::canonical_payload(payload).map_err(|e| e.to_string())?;
            let canonical = serde_json::to_string(&parsed).map_err(|e| e.to_string())?;
            pool.get()
                .await
                .map_err(|e| e.to_string())?
                .execute(
                    "INSERT INTO audit_log (workspace,payload) VALUES ($1,$2::text::jsonb)",
                    &[&workspace, &canonical],
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        });
        if let Err(error) = write.await.unwrap_or_else(|e| Err(e.to_string())) {
            eprintln!("audit interceptor: failed to create audit log: {error}");
        }
    }
    pub(super) async fn actuator_info(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> ServiceResult<super::wire::bytebase::v1::ActuatorInfo> {
        let access = headers::access_token(headers).map_err(ConnectError::unauthenticated)?;
        let (_, claims) = self.authenticate_access(&access).await?;
        self.actuator
            .info(
                &self.pool,
                &self.license,
                self.saas,
                &claims.workspace_id,
                self.external_url.as_deref(),
            )
            .await
            .map(Response::new)
    }
    pub fn routes(self) -> axum::Router {
        static REGISTER: std::sync::Once = std::sync::Once::new();
        REGISTER.call_once(|| {
            let mut registry = buffa::type_registry::TypeRegistry::new();
            super::wire::bytebase::v1::__buffa::register_types(&mut registry);
            super::wire::google::rpc::__buffa::register_types(&mut registry);
            let denial = registry
                .json_any_by_url("type.googleapis.com/bytebase.v1.PermissionDeniedDetail")
                .expect("registered API denial detail");
            registry.register_json_any(buffa::type_registry::JsonAnyEntry {
                type_url: super::audits::DENIAL,
                ..*denial
            });
            buffa::type_registry::set_type_registry(registry);
        });
        use super::wire::bytebase::v1::{
            ActuatorInfo, AuthenticationInfo, BatchDeleteProjectsRequest, BatchGetProjectsRequest,
            BatchGetProjectsResponse, CreateProjectRequest, DeleteProjectRequest,
            ExchangeTokenRequest, ExchangeTokenResponse, GetActuatorInfoRequest,
            GetAuthenticationInfoRequest, GetProjectRequest, ListProjectsRequest,
            ListProjectsResponse, LoginRequest, LoginResponse, Project,
            RequestPasswordResetRequest, ResetPasswordRequest, SearchProjectsRequest,
            SearchProjectsResponse, SendEmailLoginCodeRequest, SignupRequest,
            SwitchWorkspaceRequest, UndeleteProjectRequest, UpdateProjectRequest,
        };
        let actuator = self.clone();
        use super::wire::bytebase::v1::{
            AddWebhookRequest, DeleteWorkspaceRequest, GetIamPolicyRequest, GetWorkspaceRequest,
            IamPolicy, LeaveWorkspaceRequest, ListWorkspacesRequest, ListWorkspacesResponse,
            RemoveWebhookRequest, RotateDirectorySyncTokenRequest,
            RotateDirectorySyncTokenResponse, SetIamPolicyRequest, TestWebhookRequest,
            TestWebhookResponse, UpdateWebhookRequest, UpdateWorkspaceRequest, Workspace,
        };
        let test_webhook = self.clone();
        let get_workspace = self.clone();
        let list_workspaces = self.clone();
        let workspace_iam = self.clone();
        let delete_workspace = self.clone();
        let leave = self.clone();
        let rotate = self.clone();
        let update_workspace = self.clone();
        let add_webhook = self.clone();
        let update_webhook = self.clone();
        let remove_webhook = self.clone();
        let set_policy = self.clone();
        let set_workspace = self.clone();
        let get_policy = self.clone();
        let delete_project = self.clone();
        let batch_delete_projects = self.clone();
        let restore = self.clone();
        let update = self.clone();
        let create = self.clone();
        let projects = self.clone();
        let get = self.clone();
        let batch = self.clone();
        let search = self.clone();
        let switch = self.clone();
        let request_reset = self.clone();
        let send_login_code = self.clone();
        let reset = self.clone();
        let exchange = self.clone();
        let signup = self.clone();
        let login = self.clone();
        let info = self.clone();
        let gateway = super::gateway::routes(self.clone());
        let logout = self.clone();
        use super::wire::bytebase::v1::{
            CreateRoleRequest, DeleteRoleRequest, GetRoleRequest, ListRolesRequest,
            ListRolesResponse, Role, UpdateRoleRequest,
        };
        use super::wire::bytebase::v1::{
            CreateServiceAccountRequest, DeleteServiceAccountRequest, GetServiceAccountRequest,
            ListServiceAccountsRequest, ListServiceAccountsResponse, ServiceAccount,
            UndeleteServiceAccountRequest, UpdateServiceAccountRequest,
        };
        let list_service_accounts = self.clone();
        let get_service_account = self.clone();
        let create_service_account = self.clone();
        let update_service_account = self.clone();
        let delete_service_account = self.clone();
        let undelete_service_account = self.clone();
        use super::wire::bytebase::v1::{
            CreateWorkloadIdentityRequest, DeleteWorkloadIdentityRequest,
            GetWorkloadIdentityRequest, ListWorkloadIdentitiesRequest,
            ListWorkloadIdentitiesResponse, UndeleteWorkloadIdentityRequest,
            UpdateWorkloadIdentityRequest, WorkloadIdentity,
        };
        let list_workload_identities = self.clone();
        let get_workload_identity = self.clone();
        let create_workload_identity = self.clone();
        let update_workload_identity = self.clone();
        let delete_workload_identity = self.clone();
        let undelete_workload_identity = self.clone();
        use super::wire::bytebase::v1::{
            BatchGetGroupsRequest, BatchGetGroupsResponse, GetGroupRequest, Group,
            ListGroupsRequest, ListGroupsResponse,
        };
        let get_group = self.clone();
        let batch_groups = self.clone();
        let list_groups = self.clone();
        use super::wire::bytebase::v1::{
            CreateGroupRequest, DeleteGroupRequest, UpdateGroupRequest,
        };
        let create_group = self.clone();
        let update_group = self.clone();
        let delete_group = self.clone();
        use super::wire::bytebase::v1::{
            GetIdentityProviderRequest, IdentityProvider, ListIdentityProvidersRequest,
            ListIdentityProvidersResponse,
        };
        let get_provider = self.clone();
        let list_providers = self.clone();
        use super::wire::bytebase::v1::{
            CreateIdentityProviderRequest, DeleteIdentityProviderRequest,
            UpdateIdentityProviderRequest,
        };
        let create_provider = self.clone();
        let update_provider = self.clone();
        let delete_provider = self.clone();
        use super::wire::bytebase::v1::{
            TestIdentityProviderRequest, TestIdentityProviderResponse,
        };
        let test_provider = self.clone();
        use super::wire::bytebase::v1::{
            BatchCreateSheetsRequest, BatchCreateSheetsResponse, CreateSheetRequest,
            GetSheetRequest, Sheet,
        };
        let get_sheet = self.clone();
        let create_sheet = self.clone();
        let batch_create_sheets = self.clone();
        use super::wire::bytebase::v1::{
            GetQueryHistoryRequest, ListQueryHistoriesRequest, ListQueryHistoriesResponse,
            QueryHistory, SearchQueryHistoriesRequest, SearchQueryHistoriesResponse,
        };
        use super::wire::bytebase::v1::{SearchAuditLogsRequest, SearchAuditLogsResponse};
        let search_audits = self.clone();
        use super::wire::bytebase::v1::{ExportAuditLogsRequest, ExportAuditLogsResponse};
        let export_audits = self.clone();
        use super::wire::bytebase::v1::{
            GetSavedQueryPolicyRequest, GetSavedQueryRequest, SavedQuery, SavedQueryPolicy,
            UpdateSavedQueryStarRequest,
        };
        let get_saved_query = self.clone();
        let get_saved_policy = self.clone();
        let star_saved_query = self.clone();
        use super::wire::bytebase::v1::SetSavedQueryPolicyRequest;
        let set_saved_policy = self.clone();
        use super::wire::bytebase::v1::{
            DeleteSavedQueryRequest, MoveMySavedQueriesRequest, MoveMySavedQueriesResponse,
        };
        let delete_saved_query = self.clone();
        let move_saved_queries = self.clone();
        use super::wire::bytebase::v1::{ListSavedQueriesRequest, ListSavedQueriesResponse};
        let list_saved_queries = self.clone();
        use super::wire::bytebase::v1::{SearchSavedQueriesRequest, SearchSavedQueriesResponse};
        let search_saved_queries = self.clone();
        use super::wire::bytebase::v1::{
            SearchSavedQueryFoldersRequest, SearchSavedQueryFoldersResponse,
        };
        let search_saved_folders = self.clone();
        use super::wire::bytebase::v1::CreateSavedQueryRequest;
        let create_saved_query = self.clone();
        use super::wire::bytebase::v1::UpdateSavedQueryRequest;
        let update_saved_query = self.clone();
        use super::wire::bytebase::v1::{BatchParseRequest, BatchParseResponse};
        let batch_parse = self.clone();
        use super::wire::bytebase::v1::{BatchDeparseRequest, BatchDeparseResponse};
        let batch_deparse = self.clone();
        use super::wire::bytebase::v1::{
            ListReviewConfigsRequest, ListReviewConfigsResponse, ReviewConfig,
        };
        let list_review_configs = self.clone();
        use super::wire::bytebase::v1::GetReviewConfigRequest;
        let get_review_config = self.clone();
        use super::wire::bytebase::v1::CreateReviewConfigRequest;
        let create_review_config = self.clone();
        use super::wire::bytebase::v1::UpdateReviewConfigRequest;
        let update_review_config = self.clone();
        use super::wire::bytebase::v1::DeleteReviewConfigRequest;
        let delete_review_config = self.clone();
        use super::wire::bytebase::v1::{
            AIChatRequest, AIChatResponse, GetSettingRequest, ListSettingsRequest,
            ListSettingsResponse, Setting, TestEmailSettingRequest, TestEmailSettingResponse,
            UpdateSettingRequest,
        };
        use super::wire::bytebase::v1::{
            AccessGrant, ActivateAccessGrantRequest, CreateAccessGrantRequest,
            GetAccessGrantRequest, ListAccessGrantsRequest, ListAccessGrantsResponse,
            RevokeAccessGrantRequest, SearchMyAccessGrantsRequest, SearchMyAccessGrantsResponse,
        };
        use super::wire::bytebase::v1::{
            AddDataSourceRequest, ApproveIssueRequest, BatchCancelTaskRunsRequest,
            BatchCancelTaskRunsResponse, BatchGetDatabasesRequest, BatchGetDatabasesResponse,
            BatchRunTasksRequest, BatchRunTasksResponse, BatchSkipTasksRequest,
            BatchSkipTasksResponse, BatchSyncDatabasesRequest, BatchSyncDatabasesResponse,
            BatchSyncInstancesRequest, BatchSyncInstancesResponse, BatchUpdateDatabasesRequest,
            BatchUpdateDatabasesResponse, BatchUpdateInstancesRequest,
            BatchUpdateInstancesResponse, BatchUpdateIssuesStatusRequest,
            BatchUpdateIssuesStatusResponse, CancelPlanCheckRunRequest, CancelPlanCheckRunResponse,
            CreateInstanceRequest, CreateIssueCommentRequest, CreateIssueRequest,
            CreatePlanRequest, CreateRolloutRequest, Database, DatabaseCatalog, DatabaseMetadata,
            DatabaseSDLSchema, DatabaseSchema, DeleteInstanceRequest, DiffMetadataRequest,
            DiffMetadataResponse, DiffSchemaRequest, DiffSchemaResponse,
            DiscoverNeonBranchesRequest, DiscoverNeonBranchesResponse, GetDatabaseCatalogRequest,
            GetDatabaseMetadataRequest, GetDatabaseRequest, GetDatabaseSDLSchemaRequest,
            GetDatabaseSchemaRequest, GetInstanceRequest, GetIssueCommentRequest, GetIssueRequest,
            GetPlanCheckRunRequest, GetPlanRequest, GetReviewRunRequest, GetRolloutRequest,
            GetSchemaStringRequest, GetSchemaStringResponse, GetTaskRunLogRequest,
            GetTaskRunRequest, GetTaskRunSessionRequest, ImportInstancesRequest,
            ImportInstancesResponse, Instance, Issue, IssueComment, ListDatabasesRequest,
            ListDatabasesResponse, ListInstanceDatabaseRequest, ListInstanceDatabaseResponse,
            ListInstancesRequest, ListInstancesResponse, ListIssueCommentsRequest,
            ListIssueCommentsResponse, ListIssuesRequest, ListIssuesResponse, ListPlansRequest,
            ListPlansResponse, ListRolloutsRequest, ListRolloutsResponse, ListTaskRunsRequest,
            ListTaskRunsResponse, Plan, PlanCheckRun, PrepareSampleProjectInstanceRequest,
            PreviewTaskRunRollbackRequest, PreviewTaskRunRollbackResponse, RejectIssueRequest,
            RemoveDataSourceRequest, RequestIssueRequest, RetryIssueApprovalRequest, ReviewRun,
            Rollout, RunPlanChecksRequest, RunPlanChecksResponse, RunReviewRequest,
            SearchDatabasesRequest, SearchDatabasesResponse, SearchIssuesRequest,
            SearchIssuesResponse, SyncDatabaseRequest, SyncDatabaseResponse, SyncInstanceRequest,
            SyncInstanceResponse, TaskRun, TaskRunLog, TaskRunSession, UndeleteInstanceRequest,
            UpdateDataSourceRequest, UpdateDatabaseCatalogRequest, UpdateDatabaseRequest,
            UpdateInstanceRequest, UpdateIssueCommentRequest, UpdateIssueRequest,
            UpdatePlanRequest,
        };
        use super::wire::bytebase::v1::{
            BatchCreateRevisionsRequest, BatchCreateRevisionsResponse, DeleteRevisionRequest,
            GetRevisionRequest, ListRevisionsRequest, ListRevisionsResponse, Revision,
        };
        use super::wire::bytebase::v1::{
            Changelog, GetChangelogRequest, ListChangelogsRequest, ListChangelogsResponse,
        };
        use super::wire::bytebase::v1::{
            CheckReleaseRequest, CheckReleaseResponse, CreateReleaseRequest, DeleteReleaseRequest,
            GetReleaseRequest, ListReleaseCategoriesRequest, ListReleaseCategoriesResponse,
            ListReleasesRequest, ListReleasesResponse, Release, UndeleteReleaseRequest,
            UpdateReleaseRequest,
        };
        use super::wire::bytebase::v1::{
            CreateDatabaseGroupRequest, DatabaseGroup, DeleteDatabaseGroupRequest,
            GetDatabaseGroupRequest, ListDatabaseGroupsRequest, ListDatabaseGroupsResponse,
            UpdateDatabaseGroupRequest,
        };
        use super::wire::bytebase::v1::{
            CreatePolicyRequest, DeletePolicyRequest, UpdatePolicyRequest,
        };
        use super::wire::bytebase::v1::{
            ExportVCSProviderUsersRequest, ExportVCSProviderUsersResponse, GetSubscriptionRequest,
            Subscription, UploadLicenseRequest,
        };
        use super::wire::bytebase::v1::{GetPolicyRequest, Policy};
        use super::wire::bytebase::v1::{ListInstanceRolesRequest, ListInstanceRolesResponse};
        let org_create_policy = self.clone();
        let org_update_policy = self.clone();
        let list_database_groups = self.clone();
        let get_database_group = self.clone();
        let create_database_group = self.clone();
        let update_database_group = self.clone();
        let delete_database_group = self.clone();
        let list_databases = self.clone();
        let search_databases = self.clone();
        let update_database = self.clone();
        let sync_database = self.clone();
        let batch_sync_databases = self.clone();
        let batch_update_databases = self.clone();
        let diff_metadata = self.clone();
        let diff_schema = self.clone();
        let get_database_metadata = self.clone();
        let get_database_schema = self.clone();
        let get_sdl = self.clone();
        let get_definition = self.clone();
        let delete_instance = self.clone();
        let undelete_instance = self.clone();
        let update_instance = self.clone();
        let sync_instance = self.clone();
        let batch_sync_instances = self.clone();
        let batch_update_instances = self.clone();
        let create_instance = self.clone();
        let prepare_sample = self.clone();
        let import_instances = self.clone();
        let discover_neon = self.clone();
        let add_data_source = self.clone();
        let remove_data_source = self.clone();
        let update_data_source = self.clone();
        let list_instance_database = self.clone();
        let get_instance = self.clone();
        let list_instances = self.clone();
        let get_database = self.clone();
        let get_comment = self.clone();
        let get_issue = self.clone();
        let list_plans = self.clone();
        let run_plan_checks = self.clone();
        let cancel_plan_check_run = self.clone();
        let get_plan_check_run = self.clone();
        let update_plan = self.clone();
        let create_plan = self.clone();
        let get_rollout = self.clone();
        let create_rollout = self.clone();
        let batch_run_tasks = self.clone();
        let batch_skip_tasks = self.clone();
        let batch_cancel_task_runs = self.clone();
        let get_task_run_log = self.clone();
        let get_task_run_session = self.clone();
        let preview_task_run_rollback = self.clone();
        let get_task_run = self.clone();
        let list_rollouts = self.clone();
        let list_task_runs = self.clone();
        let get_plan = self.clone();
        let update_issue = self.clone();
        let create_issue = self.clone();
        let list_issues = self.clone();
        let search_issues = self.clone();
        let create_comment = self.clone();
        let update_comment = self.clone();
        let get_review_run = self.clone();
        let run_review = self.clone();
        let approve_issue = self.clone();
        let reject_issue = self.clone();
        let request_issue = self.clone();
        let batch_issue_status = self.clone();
        let retry_issue_approval = self.clone();
        let list_comments = self.clone();
        let batch_get_databases = self.clone();
        let get_database_catalog = self.clone();
        let update_database_catalog = self.clone();
        let instance_roles = self.clone();
        let list_changelogs = self.clone();
        let get_changelog = self.clone();
        let list_revisions = self.clone();
        let get_revision = self.clone();
        let delete_revision = self.clone();
        let batch_create_revisions = self.clone();
        let check_release = self.clone();
        let create_release = self.clone();
        let list_releases = self.clone();
        let list_release_categories = self.clone();
        let get_release = self.clone();
        let update_release = self.clone();
        let delete_release = self.clone();
        let undelete_release = self.clone();
        let create_access_grant = self.clone();
        let activate_access_grant = self.clone();
        let revoke_access_grant = self.clone();
        let list_access_grants = self.clone();
        let get_access_grant = self.clone();
        let search_my_access_grants = self.clone();
        let upload_license = self.clone();
        let get_subscription = self.clone();
        let export_vcs_users = self.clone();
        let ai_chat = self.clone();
        let update_setting = self.clone();
        let get_setting = self.clone();
        let test_email_setting = self.clone();
        let list_settings = self.clone();
        let org_delete_policy = self.clone();
        let org_get_policy = self.clone();
        use super::wire::bytebase::v1::{ListPoliciesRequest, ListPoliciesResponse};
        let list_policies = self.clone();
        let list_roles = self.clone();
        let get_role = self.clone();
        let create_role = self.clone();
        let update_role = self.clone();
        let delete_role = self.clone();
        use super::wire::bytebase::v1::{
            BatchGetUsersRequest, BatchGetUsersResponse, ChangePasswordRequest,
            ConfirmRecoveryCodesRequest, CreateUserRequest, DeleteUserRequest, DisableMFARequest,
            EnableMFARequest, GetUserRequest, ListUsersRequest, ListUsersResponse,
            RegenerateRecoveryCodesRequest, RegenerateRecoveryCodesResponse,
            RequestReauthCodeRequest, StartMFAEnrollmentRequest, StartMFAEnrollmentResponse,
            UndeleteUserRequest, UpdateEmailRequest, UpdateUserRequest, User,
        };
        let delete_user = self.clone();
        let undelete_user = self.clone();
        let start_mfa = self.clone();
        let enable_mfa = self.clone();
        let disable_mfa = self.clone();
        let regenerate_codes = self.clone();
        let confirm_codes = self.clone();
        let change_password = self.clone();
        let request_reauth = self.clone();
        let update_email = self.clone();
        let update_user = self.clone();
        let create_user = self.clone();
        let get_user = self.clone();
        let current_user = self.clone();
        let list_users = self.clone();
        let batch_users = self.clone();
        use super::wire::bytebase::v1::{
            ExportRequest, ExportResponse, QueryRequest, QueryResponse,
        };
        let query = self.clone();
        // SQLService keeps the pre-upgrade RPCs. IAM errors identify the requested method.
        let mut connect = Router::new().route::<_, QueryRequest, QueryResponse>(
            "bytebase.v1.SQLService",
            "Query",
            handler_fn(move |ctx, req| {
                let service = query.clone();
                async move { service.sql_query(ctx, req).await }
            }),
        );
        let export = self.clone();
        connect = connect.route::<_, ExportRequest, ExportResponse>(
            "bytebase.v1.SQLService",
            "Export",
            handler_fn(move |ctx, req| {
                let service = export.clone();
                async move { service.sql_export(ctx, req).await }
            }),
        );
        for (name, method) in [
            ("bytebase.v1.QueryHistoryService", super::histories::LIST),
            ("bytebase.v1.SQLService", super::histories::SQL_LIST),
        ] {
            let get_history = self.clone();
            let list_histories = self.clone();
            let search_histories = self.clone();
            connect = connect
                .route::<_, GetQueryHistoryRequest, QueryHistory>(
                    name,
                    "GetQueryHistory",
                    handler_fn(move |ctx, req| {
                        let service = get_history.clone();
                        async move { service.get_history(ctx, req).await }
                    }),
                )
                .route::<_, ListQueryHistoriesRequest, ListQueryHistoriesResponse>(
                    name,
                    "ListQueryHistories",
                    handler_fn(move |ctx, req| {
                        let service = list_histories.clone();
                        async move { service.list_histories_for(ctx, req, method).await }
                    }),
                )
                .route::<_, SearchQueryHistoriesRequest, SearchQueryHistoriesResponse>(
                    name,
                    "SearchQueryHistories",
                    handler_fn(move |ctx, req| {
                        let service = search_histories.clone();
                        async move { service.search_histories(ctx, req).await }
                    }),
                );
        }
        let connect = connect
            .route::<_, GetUserRequest, User>(
                "bytebase.v1.UserService",
                "GetUser",
                handler_fn(move |ctx, req| {
                    let service = get_user.clone();
                    async move { service.get_user(ctx, req).await }
                }),
            )
            .route::<_, CreateUserRequest, User>(
                "bytebase.v1.UserService",
                "CreateUser",
                handler_fn(move |ctx, req| {
                    let service = create_user.clone();
                    async move { service.create_user(ctx, req).await }
                }),
            )
            .route::<_, UpdateUserRequest, User>(
                "bytebase.v1.UserService",
                "UpdateUser",
                handler_fn(move |ctx, req| {
                    let service = update_user.clone();
                    async move { service.update_user(ctx, req).await }
                }),
            )
            .route::<_, UpdateEmailRequest, User>(
                "bytebase.v1.UserService",
                "UpdateEmail",
                handler_fn(move |ctx, req| {
                    let service = update_email.clone();
                    async move { service.update_email(ctx, req).await }
                }),
            )
            .route::<_, RequestReauthCodeRequest, Empty>(
                "bytebase.v1.UserService",
                "RequestReauthCode",
                handler_fn(move |ctx, req| {
                    let service = request_reauth.clone();
                    async move { service.request_reauth(ctx, req).await }
                }),
            )
            .route::<_, ChangePasswordRequest, User>(
                "bytebase.v1.UserService",
                "ChangePassword",
                handler_fn(move |ctx, req| {
                    let service = change_password.clone();
                    async move { service.change_password(ctx, req).await }
                }),
            )
            .route::<_, StartMFAEnrollmentRequest, StartMFAEnrollmentResponse>(
                "bytebase.v1.UserService",
                "StartMFAEnrollment",
                handler_fn(move |ctx, req| {
                    let service = start_mfa.clone();
                    async move { service.start_mfa(ctx, req).await }
                }),
            )
            .route::<_, EnableMFARequest, User>(
                "bytebase.v1.UserService",
                "EnableMFA",
                handler_fn(move |ctx, req| {
                    let service = enable_mfa.clone();
                    async move { service.enable_mfa(ctx, req).await }
                }),
            )
            .route::<_, DisableMFARequest, User>(
                "bytebase.v1.UserService",
                "DisableMFA",
                handler_fn(move |ctx, req| {
                    let service = disable_mfa.clone();
                    async move { service.disable_mfa(ctx, req).await }
                }),
            )
            .route::<_, RegenerateRecoveryCodesRequest, RegenerateRecoveryCodesResponse>(
                "bytebase.v1.UserService",
                "RegenerateRecoveryCodes",
                handler_fn(move |ctx, req| {
                    let service = regenerate_codes.clone();
                    async move { service.regenerate_codes(ctx, req).await }
                }),
            )
            .route::<_, ConfirmRecoveryCodesRequest, User>(
                "bytebase.v1.UserService",
                "ConfirmRecoveryCodes",
                handler_fn(move |ctx, req| {
                    let service = confirm_codes.clone();
                    async move { service.confirm_codes(ctx, req).await }
                }),
            )
            .route::<_, UndeleteUserRequest, User>(
                "bytebase.v1.UserService",
                "UndeleteUser",
                handler_fn(move |ctx, req| {
                    let service = undelete_user.clone();
                    async move { service.undelete_user(ctx, req).await }
                }),
            )
            .route::<_, DeleteUserRequest, Empty>(
                "bytebase.v1.UserService",
                "DeleteUser",
                handler_fn(move |ctx, req| {
                    let service = delete_user.clone();
                    async move { service.delete_user(ctx, req).await }
                }),
            )
            .route::<_, Empty, User>(
                "bytebase.v1.UserService",
                "GetCurrentUser",
                handler_fn(move |ctx, req| {
                    let service = current_user.clone();
                    async move { service.current_user(ctx, req).await }
                }),
            )
            .route::<_, BatchGetUsersRequest, BatchGetUsersResponse>(
                "bytebase.v1.UserService",
                "BatchGetUsers",
                handler_fn(move |ctx, req| {
                    let service = batch_users.clone();
                    async move { service.batch_users(ctx, req).await }
                }),
            )
            .route::<_, ListUsersRequest, ListUsersResponse>(
                "bytebase.v1.UserService",
                "ListUsers",
                handler_fn(move |ctx, req| {
                    let service = list_users.clone();
                    async move { service.list_users(ctx, req).await }
                }),
            )
            .route::<_, ListServiceAccountsRequest, ListServiceAccountsResponse>(
                "bytebase.v1.ServiceAccountService",
                "ListServiceAccounts",
                handler_fn(move |ctx, req| {
                    let service = list_service_accounts.clone();
                    async move { service.list_service_accounts(ctx, req).await }
                }),
            )
            .route::<_, GetServiceAccountRequest, ServiceAccount>(
                "bytebase.v1.ServiceAccountService",
                "GetServiceAccount",
                handler_fn(move |ctx, req| {
                    let service = get_service_account.clone();
                    async move { service.get_service_account(ctx, req).await }
                }),
            )
            .route::<_, CreateServiceAccountRequest, ServiceAccount>(
                "bytebase.v1.ServiceAccountService",
                "CreateServiceAccount",
                handler_fn(move |ctx, req| {
                    let service = create_service_account.clone();
                    async move { service.create_service_account(ctx, req).await }
                }),
            )
            .route::<_, UpdateServiceAccountRequest, ServiceAccount>(
                "bytebase.v1.ServiceAccountService",
                "UpdateServiceAccount",
                handler_fn(move |ctx, req| {
                    let service = update_service_account.clone();
                    async move { service.update_service_account(ctx, req).await }
                }),
            )
            .route::<_, DeleteServiceAccountRequest, Empty>(
                "bytebase.v1.ServiceAccountService",
                "DeleteServiceAccount",
                handler_fn(move |ctx, req| {
                    let service = delete_service_account.clone();
                    async move { service.delete_service_account(ctx, req).await }
                }),
            )
            .route::<_, UndeleteServiceAccountRequest, ServiceAccount>(
                "bytebase.v1.ServiceAccountService",
                "UndeleteServiceAccount",
                handler_fn(move |ctx, req| {
                    let service = undelete_service_account.clone();
                    async move { service.undelete_service_account(ctx, req).await }
                }),
            )
            .route::<_, ListWorkloadIdentitiesRequest, ListWorkloadIdentitiesResponse>(
                "bytebase.v1.WorkloadIdentityService",
                "ListWorkloadIdentities",
                handler_fn(move |ctx, req| {
                    let service = list_workload_identities.clone();
                    async move { service.list_workload_identities(ctx, req).await }
                }),
            )
            .route::<_, GetWorkloadIdentityRequest, WorkloadIdentity>(
                "bytebase.v1.WorkloadIdentityService",
                "GetWorkloadIdentity",
                handler_fn(move |ctx, req| {
                    let service = get_workload_identity.clone();
                    async move { service.get_workload_identity(ctx, req).await }
                }),
            )
            .route::<_, CreateWorkloadIdentityRequest, WorkloadIdentity>(
                "bytebase.v1.WorkloadIdentityService",
                "CreateWorkloadIdentity",
                handler_fn(move |ctx, req| {
                    let service = create_workload_identity.clone();
                    async move { service.create_workload_identity(ctx, req).await }
                }),
            )
            .route::<_, UpdateWorkloadIdentityRequest, WorkloadIdentity>(
                "bytebase.v1.WorkloadIdentityService",
                "UpdateWorkloadIdentity",
                handler_fn(move |ctx, req| {
                    let service = update_workload_identity.clone();
                    async move { service.update_workload_identity(ctx, req).await }
                }),
            )
            .route::<_, DeleteWorkloadIdentityRequest, Empty>(
                "bytebase.v1.WorkloadIdentityService",
                "DeleteWorkloadIdentity",
                handler_fn(move |ctx, req| {
                    let service = delete_workload_identity.clone();
                    async move { service.delete_workload_identity(ctx, req).await }
                }),
            )
            .route::<_, UndeleteWorkloadIdentityRequest, WorkloadIdentity>(
                "bytebase.v1.WorkloadIdentityService",
                "UndeleteWorkloadIdentity",
                handler_fn(move |ctx, req| {
                    let service = undelete_workload_identity.clone();
                    async move { service.undelete_workload_identity(ctx, req).await }
                }),
            )
            .route::<_, GetGroupRequest, Group>(
                "bytebase.v1.GroupService",
                "GetGroup",
                handler_fn(move |ctx, req| {
                    let service = get_group.clone();
                    async move { service.get_group(ctx, req).await }
                }),
            )
            .route::<_, BatchGetGroupsRequest, BatchGetGroupsResponse>(
                "bytebase.v1.GroupService",
                "BatchGetGroups",
                handler_fn(move |ctx, req| {
                    let service = batch_groups.clone();
                    async move { service.batch_groups(ctx, req).await }
                }),
            )
            .route::<_, ListGroupsRequest, ListGroupsResponse>(
                "bytebase.v1.GroupService",
                "ListGroups",
                handler_fn(move |ctx, req| {
                    let service = list_groups.clone();
                    async move { service.list_groups(ctx, req).await }
                }),
            )
            .route::<_, CreateGroupRequest, Group>(
                "bytebase.v1.GroupService",
                "CreateGroup",
                handler_fn(move |ctx, req| {
                    let service = create_group.clone();
                    async move { service.create_group(ctx, req).await }
                }),
            )
            .route::<_, UpdateGroupRequest, Group>(
                "bytebase.v1.GroupService",
                "UpdateGroup",
                handler_fn(move |ctx, req| {
                    let service = update_group.clone();
                    async move { service.update_group(ctx, req).await }
                }),
            )
            .route::<_, DeleteGroupRequest, Empty>(
                "bytebase.v1.GroupService",
                "DeleteGroup",
                handler_fn(move |ctx, req| {
                    let service = delete_group.clone();
                    async move { service.delete_group(ctx, req).await }
                }),
            )
            .route::<_, GetIdentityProviderRequest, IdentityProvider>(
                "bytebase.v1.IdentityProviderService",
                "GetIdentityProvider",
                handler_fn(move |ctx, req| {
                    let service = get_provider.clone();
                    async move { service.get_provider(ctx, req).await }
                }),
            )
            .route::<_, ListIdentityProvidersRequest, ListIdentityProvidersResponse>(
                "bytebase.v1.IdentityProviderService",
                "ListIdentityProviders",
                handler_fn(move |ctx, req| {
                    let service = list_providers.clone();
                    async move { service.list_providers(ctx, req).await }
                }),
            )
            .route::<_, CreateIdentityProviderRequest, IdentityProvider>(
                "bytebase.v1.IdentityProviderService",
                "CreateIdentityProvider",
                handler_fn(move |ctx, req| {
                    let service = create_provider.clone();
                    async move { service.create_provider(ctx, req).await }
                }),
            )
            .route::<_, UpdateIdentityProviderRequest, IdentityProvider>(
                "bytebase.v1.IdentityProviderService",
                "UpdateIdentityProvider",
                handler_fn(move |ctx, req| {
                    let service = update_provider.clone();
                    async move { service.update_provider(ctx, req).await }
                }),
            )
            .route::<_, DeleteIdentityProviderRequest, Empty>(
                "bytebase.v1.IdentityProviderService",
                "DeleteIdentityProvider",
                handler_fn(move |ctx, req| {
                    let service = delete_provider.clone();
                    async move { service.delete_provider(ctx, req).await }
                }),
            )
            .route::<_, TestIdentityProviderRequest, TestIdentityProviderResponse>(
                "bytebase.v1.IdentityProviderService",
                "TestIdentityProvider",
                handler_fn(move |ctx, req| {
                    let service = test_provider.clone();
                    async move { service.test_provider(ctx, req).await }
                }),
            )
            .route::<_, GetSheetRequest, Sheet>(
                "bytebase.v1.SheetService",
                "GetSheet",
                handler_fn(move |ctx, req| {
                    let service = get_sheet.clone();
                    async move { service.get_sheet(ctx, req).await }
                }),
            )
            .route::<_, CreateSheetRequest, Sheet>(
                "bytebase.v1.SheetService",
                "CreateSheet",
                handler_fn(move |ctx, req| {
                    let service = create_sheet.clone();
                    async move { service.create_sheet(ctx, req).await }
                }),
            )
            .route::<_, BatchCreateSheetsRequest, BatchCreateSheetsResponse>(
                "bytebase.v1.SheetService",
                "BatchCreateSheets",
                handler_fn(move |ctx, req| {
                    let service = batch_create_sheets.clone();
                    async move { service.batch_create_sheets(ctx, req).await }
                }),
            )
            .route::<_, SearchAuditLogsRequest, SearchAuditLogsResponse>(
                "bytebase.v1.AuditLogService",
                "SearchAuditLogs",
                handler_fn(move |ctx, req| {
                    let service = search_audits.clone();
                    async move { service.search_audits(ctx, req).await }
                }),
            )
            .route::<_, ExportAuditLogsRequest, ExportAuditLogsResponse>(
                "bytebase.v1.AuditLogService",
                "ExportAuditLogs",
                handler_fn(move |ctx, req| {
                    let service = export_audits.clone();
                    async move { service.export_audits(ctx, req).await }
                }),
            )
            .route::<_, GetSavedQueryRequest, SavedQuery>(
                "bytebase.v1.SavedQueryService",
                "GetSavedQuery",
                handler_fn(move |ctx, req| {
                    let service = get_saved_query.clone();
                    async move { service.get_saved_query(ctx, req).await }
                }),
            )
            .route::<_, GetSavedQueryPolicyRequest, SavedQueryPolicy>(
                "bytebase.v1.SavedQueryService",
                "GetSavedQueryPolicy",
                handler_fn(move |ctx, req| {
                    let service = get_saved_policy.clone();
                    async move { service.get_saved_policy(ctx, req).await }
                }),
            )
            .route::<_, UpdateSavedQueryStarRequest, SavedQuery>(
                "bytebase.v1.SavedQueryService",
                "UpdateSavedQueryStar",
                handler_fn(move |ctx, req| {
                    let service = star_saved_query.clone();
                    async move { service.star_saved_query(ctx, req).await }
                }),
            )
            .route::<_, SetSavedQueryPolicyRequest, SavedQueryPolicy>(
                "bytebase.v1.SavedQueryService",
                "SetSavedQueryPolicy",
                handler_fn(move |ctx, req| {
                    let service = set_saved_policy.clone();
                    async move { service.set_saved_policy(ctx, req).await }
                }),
            )
            .route::<_, DeleteSavedQueryRequest, Empty>(
                "bytebase.v1.SavedQueryService",
                "DeleteSavedQuery",
                handler_fn(move |ctx, req| {
                    let service = delete_saved_query.clone();
                    async move { service.delete_saved_query(ctx, req).await }
                }),
            )
            .route::<_, MoveMySavedQueriesRequest, MoveMySavedQueriesResponse>(
                "bytebase.v1.SavedQueryService",
                "MoveMySavedQueries",
                handler_fn(move |ctx, req| {
                    let service = move_saved_queries.clone();
                    async move { service.move_saved_queries(ctx, req).await }
                }),
            )
            .route::<_, ListSavedQueriesRequest, ListSavedQueriesResponse>(
                "bytebase.v1.SavedQueryService",
                "ListSavedQueries",
                handler_fn(move |ctx, req| {
                    let service = list_saved_queries.clone();
                    async move { service.list_saved_queries(ctx, req).await }
                }),
            )
            .route::<_, SearchSavedQueriesRequest, SearchSavedQueriesResponse>(
                "bytebase.v1.SavedQueryService",
                "SearchSavedQueries",
                handler_fn(move |ctx, req| {
                    let service = search_saved_queries.clone();
                    async move { service.search_saved_queries(ctx, req).await }
                }),
            )
            .route::<_, SearchSavedQueryFoldersRequest, SearchSavedQueryFoldersResponse>(
                "bytebase.v1.SavedQueryService",
                "SearchSavedQueryFolders",
                handler_fn(move |ctx, req| {
                    let service = search_saved_folders.clone();
                    async move { service.search_saved_folders(ctx, req).await }
                }),
            )
            .route::<_, CreateSavedQueryRequest, super::wire::bytebase::v1::SavedQuery>(
                "bytebase.v1.SavedQueryService",
                "CreateSavedQuery",
                handler_fn(move |ctx, req| {
                    let service = create_saved_query.clone();
                    async move { service.create_saved_query(ctx, req).await }
                }),
            )
            .route::<_, UpdateSavedQueryRequest, super::wire::bytebase::v1::SavedQuery>(
                "bytebase.v1.SavedQueryService",
                "UpdateSavedQuery",
                handler_fn(move |ctx, req| {
                    let service = update_saved_query.clone();
                    async move { service.update_saved_query(ctx, req).await }
                }),
            )
            .route::<_, BatchParseRequest, BatchParseResponse>(
                "bytebase.v1.CelService",
                "BatchParse",
                handler_fn(move |ctx, req| {
                    let service = batch_parse.clone();
                    async move { service.batch_parse(ctx, req).await }
                }),
            )
            .route::<_, BatchDeparseRequest, BatchDeparseResponse>(
                "bytebase.v1.CelService",
                "BatchDeparse",
                handler_fn(move |ctx, req| {
                    let service = batch_deparse.clone();
                    async move { service.batch_deparse(ctx, req).await }
                }),
            )
            .route::<_, ListReviewConfigsRequest, ListReviewConfigsResponse>(
                "bytebase.v1.ReviewConfigService",
                "ListReviewConfigs",
                handler_fn(move |ctx, req| {
                    let service = list_review_configs.clone();
                    async move { service.list_review_configs(ctx, req).await }
                }),
            )
            .route::<_, GetReviewConfigRequest, ReviewConfig>(
                "bytebase.v1.ReviewConfigService",
                "GetReviewConfig",
                handler_fn(move |ctx, req| {
                    let service = get_review_config.clone();
                    async move { service.get_review_config(ctx, req).await }
                }),
            )
            .route::<_, CreateReviewConfigRequest, ReviewConfig>(
                "bytebase.v1.ReviewConfigService",
                "CreateReviewConfig",
                handler_fn(move |ctx, req| {
                    let service = create_review_config.clone();
                    async move { service.create_review_config(ctx, req).await }
                }),
            )
            .route::<_, UpdateReviewConfigRequest, ReviewConfig>(
                "bytebase.v1.ReviewConfigService",
                "UpdateReviewConfig",
                handler_fn(move |ctx, req| {
                    let service = update_review_config.clone();
                    async move { service.update_review_config(ctx, req).await }
                }),
            )
            .route::<_, DeleteReviewConfigRequest, Empty>(
                "bytebase.v1.ReviewConfigService",
                "DeleteReviewConfig",
                handler_fn(move |ctx, req| {
                    let service = delete_review_config.clone();
                    async move { service.delete_review_config(ctx, req).await }
                }),
            )
            .route::<_, CreatePolicyRequest, Policy>(
                "bytebase.v1.OrgPolicyService",
                "CreatePolicy",
                handler_fn(move |ctx, req| {
                    let service = org_create_policy.clone();
                    async move { service.create_policy(ctx, req).await }
                }),
            )
            .route::<_, UpdatePolicyRequest, Policy>(
                "bytebase.v1.OrgPolicyService",
                "UpdatePolicy",
                handler_fn(move |ctx, req| {
                    let service = org_update_policy.clone();
                    async move { service.update_policy(ctx, req).await }
                }),
            )
            .route::<_, ListDatabaseGroupsRequest, ListDatabaseGroupsResponse>(
                "bytebase.v1.DatabaseGroupService",
                "ListDatabaseGroups",
                handler_fn(move |ctx, req| {
                    let service = list_database_groups.clone();
                    async move { service.list_database_groups(ctx, req).await }
                }),
            )
            .route::<_, GetDatabaseGroupRequest, DatabaseGroup>(
                "bytebase.v1.DatabaseGroupService",
                "GetDatabaseGroup",
                handler_fn(move |ctx, req| {
                    let service = get_database_group.clone();
                    async move { service.get_database_group(ctx, req).await }
                }),
            )
            .route::<_, CreateDatabaseGroupRequest, DatabaseGroup>(
                "bytebase.v1.DatabaseGroupService",
                "CreateDatabaseGroup",
                handler_fn(move |ctx, req| {
                    let service = create_database_group.clone();
                    async move { service.create_database_group(ctx, req).await }
                }),
            )
            .route::<_, UpdateDatabaseGroupRequest, DatabaseGroup>(
                "bytebase.v1.DatabaseGroupService",
                "UpdateDatabaseGroup",
                handler_fn(move |ctx, req| {
                    let service = update_database_group.clone();
                    async move { service.update_database_group(ctx, req).await }
                }),
            )
            .route::<_, DeleteDatabaseGroupRequest, Empty>(
                "bytebase.v1.DatabaseGroupService",
                "DeleteDatabaseGroup",
                handler_fn(move |ctx, req| {
                    let service = delete_database_group.clone();
                    async move { service.delete_database_group(ctx, req).await }
                }),
            )
            .route::<_, ListDatabasesRequest, ListDatabasesResponse>(
                "bytebase.v1.DatabaseService",
                "ListDatabases",
                handler_fn(move |ctx, req| {
                    let service = list_databases.clone();
                    async move { service.list_databases(ctx, req).await }
                }),
            )
            .route::<_, SearchDatabasesRequest, SearchDatabasesResponse>(
                "bytebase.v1.DatabaseService",
                "SearchDatabases",
                handler_fn(move |ctx, req| {
                    let service = search_databases.clone();
                    async move { service.search_databases(ctx, req).await }
                }),
            )
            .route::<_, SyncDatabaseRequest, SyncDatabaseResponse>(
                "bytebase.v1.DatabaseService",
                "SyncDatabase",
                handler_fn(move |ctx, req| {
                    let service = sync_database.clone();
                    async move { service.sync_database(ctx, req).await }
                }),
            )
            .route::<_, BatchSyncDatabasesRequest, BatchSyncDatabasesResponse>(
                "bytebase.v1.DatabaseService",
                "BatchSyncDatabases",
                handler_fn(move |ctx, req| {
                    let service = batch_sync_databases.clone();
                    async move { service.batch_sync_databases(ctx, req).await }
                }),
            )
            .route::<_, UpdateDatabaseRequest, Database>(
                "bytebase.v1.DatabaseService",
                "UpdateDatabase",
                handler_fn(move |ctx, req| {
                    let service = update_database.clone();
                    async move { service.update_database(ctx, req).await }
                }),
            )
            .route::<_, BatchUpdateDatabasesRequest, BatchUpdateDatabasesResponse>(
                "bytebase.v1.DatabaseService",
                "BatchUpdateDatabases",
                handler_fn(move |ctx, req| {
                    let service = batch_update_databases.clone();
                    async move { service.batch_update_databases(ctx, req).await }
                }),
            )
            .route::<_, DiffMetadataRequest, DiffMetadataResponse>(
                "bytebase.v1.DatabaseService",
                "DiffMetadata",
                handler_fn(move |ctx, req| {
                    let service = diff_metadata.clone();
                    async move { service.diff_metadata(ctx, req).await }
                }),
            )
            .route::<_, DiffSchemaRequest, DiffSchemaResponse>(
                "bytebase.v1.DatabaseService",
                "DiffSchema",
                handler_fn(move |ctx, req| {
                    let service = diff_schema.clone();
                    async move { service.diff_schema(ctx, req).await }
                }),
            )
            .route::<_, GetDatabaseMetadataRequest, DatabaseMetadata>(
                "bytebase.v1.DatabaseService",
                "GetDatabaseMetadata",
                handler_fn(move |ctx, req| {
                    let service = get_database_metadata.clone();
                    async move { service.get_database_metadata(ctx, req).await }
                }),
            )
            .route::<_, GetDatabaseSDLSchemaRequest, DatabaseSDLSchema>(
                "bytebase.v1.DatabaseService",
                "GetDatabaseSDLSchema",
                handler_fn(move |ctx, req| {
                    let service = get_sdl.clone();
                    async move { service.get_sdl(ctx, req).await }
                }),
            )
            .route::<_, GetSchemaStringRequest, GetSchemaStringResponse>(
                "bytebase.v1.DatabaseService",
                "GetSchemaString",
                handler_fn(move |ctx, req| {
                    let service = get_definition.clone();
                    async move { service.get_definition(ctx, req).await }
                }),
            )
            .route::<_, GetDatabaseSchemaRequest, DatabaseSchema>(
                "bytebase.v1.DatabaseService",
                "GetDatabaseSchema",
                handler_fn(move |ctx, req| {
                    let service = get_database_schema.clone();
                    async move { service.get_database_schema(ctx, req).await }
                }),
            )
            .route::<_, DeleteInstanceRequest, Empty>(
                "bytebase.v1.InstanceService",
                "DeleteInstance",
                handler_fn(move |ctx, req| {
                    let service = delete_instance.clone();
                    async move { service.delete_instance(ctx, req).await }
                }),
            )
            .route::<_, UndeleteInstanceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "UndeleteInstance",
                handler_fn(move |ctx, req| {
                    let service = undelete_instance.clone();
                    async move { service.undelete_instance(ctx, req).await }
                }),
            )
            .route::<_, UpdateInstanceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "UpdateInstance",
                handler_fn(move |ctx, req| {
                    let service = update_instance.clone();
                    async move { service.update_instance(ctx, req).await }
                }),
            )
            .route::<_, SyncInstanceRequest, SyncInstanceResponse>(
                "bytebase.v1.InstanceService",
                "SyncInstance",
                handler_fn(move |ctx, req| {
                    let service = sync_instance.clone();
                    async move { service.sync_instance(ctx, req).await }
                }),
            )
            .route::<_, BatchSyncInstancesRequest, BatchSyncInstancesResponse>(
                "bytebase.v1.InstanceService",
                "BatchSyncInstances",
                handler_fn(move |ctx, req| {
                    let service = batch_sync_instances.clone();
                    async move { service.batch_sync_instances(ctx, req).await }
                }),
            )
            .route::<_, BatchUpdateInstancesRequest, BatchUpdateInstancesResponse>(
                "bytebase.v1.InstanceService",
                "BatchUpdateInstances",
                handler_fn(move |ctx, req| {
                    let service = batch_update_instances.clone();
                    async move { service.batch_update_instances(ctx, req).await }
                }),
            )
            .route::<_, ImportInstancesRequest, ImportInstancesResponse>(
                "bytebase.v1.InstanceService",
                "ImportInstances",
                handler_fn(move |ctx, req| {
                    let service = import_instances.clone();
                    async move { service.import_instances(ctx, req).await }
                }),
            )
            .route::<_, DiscoverNeonBranchesRequest, DiscoverNeonBranchesResponse>(
                "bytebase.v1.InstanceService",
                "DiscoverNeonBranches",
                handler_fn(move |ctx, req| {
                    let service = discover_neon.clone();
                    async move { service.discover_neon_branches(ctx, req).await }
                }),
            )
            .route::<_, PrepareSampleProjectInstanceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "PrepareSampleProjectInstance",
                handler_fn(move |ctx, req| {
                    let service = prepare_sample.clone();
                    async move { service.prepare_sample_project_instance(ctx, req).await }
                }),
            )
            .route::<_, CreateInstanceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "CreateInstance",
                handler_fn(move |ctx, req| {
                    let service = create_instance.clone();
                    async move { service.create_instance(ctx, req).await }
                }),
            )
            .route::<_, AddDataSourceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "AddDataSource",
                handler_fn(move |ctx, req| {
                    let service = add_data_source.clone();
                    async move { service.add_data_source(ctx, req).await }
                }),
            )
            .route::<_, RemoveDataSourceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "RemoveDataSource",
                handler_fn(move |ctx, req| {
                    let service = remove_data_source.clone();
                    async move { service.remove_data_source(ctx, req).await }
                }),
            )
            .route::<_, UpdateDataSourceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "UpdateDataSource",
                handler_fn(move |ctx, req| {
                    let service = update_data_source.clone();
                    async move { service.update_data_source(ctx, req).await }
                }),
            )
            .route::<_, ListInstanceDatabaseRequest, ListInstanceDatabaseResponse>(
                "bytebase.v1.InstanceService",
                "ListInstanceDatabase",
                handler_fn(move |ctx, req| {
                    let service = list_instance_database.clone();
                    async move { service.list_instance_database(ctx, req).await }
                }),
            )
            .route::<_, GetInstanceRequest, Instance>(
                "bytebase.v1.InstanceService",
                "GetInstance",
                handler_fn(move |ctx, req| {
                    let service = get_instance.clone();
                    async move { service.get_instance(ctx, req).await }
                }),
            )
            .route::<_, ListInstancesRequest, ListInstancesResponse>(
                "bytebase.v1.InstanceService",
                "ListInstances",
                handler_fn(move |ctx, req| {
                    let service = list_instances.clone();
                    async move { service.list_instances(ctx, req).await }
                }),
            )
            .route::<_, GetReviewRunRequest, ReviewRun>(
                "bytebase.v1.IssueService",
                "GetReviewRun",
                handler_fn(move |ctx, req| {
                    let service = get_review_run.clone();
                    async move { service.get_review_run(ctx, req).await }
                }),
            )
            .route::<_, ApproveIssueRequest, Issue>(
                "bytebase.v1.IssueService",
                "ApproveIssue",
                handler_fn(move |ctx, req| {
                    let service = approve_issue.clone();
                    async move { service.approve_issue(ctx, req).await }
                }),
            )
            .route::<_, RejectIssueRequest, Issue>(
                "bytebase.v1.IssueService",
                "RejectIssue",
                handler_fn(move |ctx, req| {
                    let service = reject_issue.clone();
                    async move { service.reject_issue(ctx, req).await }
                }),
            )
            .route::<_, RequestIssueRequest, Issue>(
                "bytebase.v1.IssueService",
                "RequestIssue",
                handler_fn(move |ctx, req| {
                    let service = request_issue.clone();
                    async move { service.request_issue(ctx, req).await }
                }),
            )
            .route::<_, BatchUpdateIssuesStatusRequest, BatchUpdateIssuesStatusResponse>(
                "bytebase.v1.IssueService",
                "BatchUpdateIssuesStatus",
                handler_fn(move |ctx, req| {
                    let service = batch_issue_status.clone();
                    async move { service.batch_issue_status(ctx, req).await }
                }),
            )
            .route::<_, RetryIssueApprovalRequest, Issue>(
                "bytebase.v1.IssueService",
                "RetryIssueApproval",
                handler_fn(move |ctx, req| {
                    let service = retry_issue_approval.clone();
                    async move { service.retry_issue_approval(ctx, req).await }
                }),
            )
            .route::<_, RunReviewRequest, ReviewRun>(
                "bytebase.v1.IssueService",
                "RunReview",
                handler_fn(move |ctx, req| {
                    let service = run_review.clone();
                    async move { service.run_review(ctx, req).await }
                }),
            )
            .route::<_, UpdateIssueCommentRequest, IssueComment>(
                "bytebase.v1.IssueService",
                "UpdateIssueComment",
                handler_fn(move |ctx, req| {
                    let service = update_comment.clone();
                    async move { service.update_issue_comment(ctx, req).await }
                }),
            )
            .route::<_, CreateIssueCommentRequest, IssueComment>(
                "bytebase.v1.IssueService",
                "CreateIssueComment",
                handler_fn(move |ctx, req| {
                    let service = create_comment.clone();
                    async move { service.create_issue_comment(ctx, req).await }
                }),
            )
            .route::<_, ListIssuesRequest, ListIssuesResponse>(
                "bytebase.v1.IssueService",
                "ListIssues",
                handler_fn(move |ctx, req| {
                    let service = list_issues.clone();
                    async move { service.list_issues(ctx, req).await }
                }),
            )
            .route::<_, SearchIssuesRequest, SearchIssuesResponse>(
                "bytebase.v1.IssueService",
                "SearchIssues",
                handler_fn(move |ctx, req| {
                    let service = search_issues.clone();
                    async move { service.search_issues(ctx, req).await }
                }),
            )
            .route::<_, CreateIssueRequest, Issue>(
                "bytebase.v1.IssueService",
                "CreateIssue",
                handler_fn(move |ctx, req| {
                    let service = create_issue.clone();
                    async move { service.create_issue(ctx, req).await }
                }),
            )
            .route::<_, UpdateIssueRequest, Issue>(
                "bytebase.v1.IssueService",
                "UpdateIssue",
                handler_fn(move |ctx, req| {
                    let service = update_issue.clone();
                    async move { service.update_issue(ctx, req).await }
                }),
            )
            .route::<_, ListTaskRunsRequest, ListTaskRunsResponse>(
                "bytebase.v1.RolloutService",
                "ListTaskRuns",
                handler_fn(move |ctx, req| {
                    let service = list_task_runs.clone();
                    async move { service.list_task_runs(ctx, req).await }
                }),
            )
            .route::<_, ListRolloutsRequest, ListRolloutsResponse>(
                "bytebase.v1.RolloutService",
                "ListRollouts",
                handler_fn(move |ctx, req| {
                    let service = list_rollouts.clone();
                    async move { service.list_rollouts(ctx, req).await }
                }),
            )
            .route::<_, ListPlansRequest, ListPlansResponse>(
                "bytebase.v1.PlanService",
                "ListPlans",
                handler_fn(move |ctx, req| {
                    let service = list_plans.clone();
                    async move { service.list_plans(ctx, req).await }
                }),
            )
            .route::<_, RunPlanChecksRequest, RunPlanChecksResponse>(
                "bytebase.v1.PlanService",
                "RunPlanChecks",
                handler_fn(move |ctx, req| {
                    let service = run_plan_checks.clone();
                    async move { service.run_plan_checks(ctx, req).await }
                }),
            )
            .route::<_, CancelPlanCheckRunRequest, CancelPlanCheckRunResponse>(
                "bytebase.v1.PlanService",
                "CancelPlanCheckRun",
                handler_fn(move |ctx, req| {
                    let service = cancel_plan_check_run.clone();
                    async move { service.cancel_plan_check_run(ctx, req).await }
                }),
            )
            .route::<_, GetPlanCheckRunRequest, PlanCheckRun>(
                "bytebase.v1.PlanService",
                "GetPlanCheckRun",
                handler_fn(move |ctx, req| {
                    let service = get_plan_check_run.clone();
                    async move { service.get_plan_check_run(ctx, req).await }
                }),
            )
            .route::<_, UpdatePlanRequest, Plan>(
                "bytebase.v1.PlanService",
                "UpdatePlan",
                handler_fn(move |ctx, req| {
                    let service = update_plan.clone();
                    async move { service.update_plan(ctx, req).await }
                }),
            )
            .route::<_, CreatePlanRequest, Plan>(
                "bytebase.v1.PlanService",
                "CreatePlan",
                handler_fn(move |ctx, req| {
                    let service = create_plan.clone();
                    async move { service.create_plan(ctx, req).await }
                }),
            )
            .route::<_, BatchRunTasksRequest, BatchRunTasksResponse>(
                "bytebase.v1.RolloutService",
                "BatchRunTasks",
                handler_fn(move |ctx, req| {
                    let service = batch_run_tasks.clone();
                    async move { service.batch_run_tasks(ctx, req).await }
                }),
            )
            .route::<_, BatchSkipTasksRequest, BatchSkipTasksResponse>(
                "bytebase.v1.RolloutService",
                "BatchSkipTasks",
                handler_fn(move |ctx, req| {
                    let service = batch_skip_tasks.clone();
                    async move { service.batch_skip_tasks(ctx, req).await }
                }),
            )
            .route::<_, BatchCancelTaskRunsRequest, BatchCancelTaskRunsResponse>(
                "bytebase.v1.RolloutService",
                "BatchCancelTaskRuns",
                handler_fn(move |ctx, req| {
                    let service = batch_cancel_task_runs.clone();
                    async move { service.batch_cancel_task_runs(ctx, req).await }
                }),
            )
            .route::<_, GetTaskRunLogRequest, TaskRunLog>(
                "bytebase.v1.RolloutService",
                "GetTaskRunLog",
                handler_fn(move |ctx, req| {
                    let service = get_task_run_log.clone();
                    async move { service.get_task_run_log(ctx, req).await }
                }),
            )
            .route::<_, GetTaskRunSessionRequest, TaskRunSession>(
                "bytebase.v1.RolloutService",
                "GetTaskRunSession",
                handler_fn(move |ctx, req| {
                    let service = get_task_run_session.clone();
                    async move { service.get_task_run_session(ctx, req).await }
                }),
            )
            .route::<_, PreviewTaskRunRollbackRequest, PreviewTaskRunRollbackResponse>(
                "bytebase.v1.RolloutService",
                "PreviewTaskRunRollback",
                handler_fn(move |ctx, req| {
                    let service = preview_task_run_rollback.clone();
                    async move { service.preview_task_run_rollback(ctx, req).await }
                }),
            )
            .route::<_, GetTaskRunRequest, TaskRun>(
                "bytebase.v1.RolloutService",
                "GetTaskRun",
                handler_fn(move |ctx, req| {
                    let service = get_task_run.clone();
                    async move { service.get_task_run(ctx, req).await }
                }),
            )
            .route::<_, CreateRolloutRequest, Rollout>(
                "bytebase.v1.RolloutService",
                "CreateRollout",
                handler_fn(move |ctx, req| {
                    let service = create_rollout.clone();
                    async move { service.create_rollout(ctx, req).await }
                }),
            )
            .route::<_, GetRolloutRequest, Rollout>(
                "bytebase.v1.RolloutService",
                "GetRollout",
                handler_fn(move |ctx, req| {
                    let service = get_rollout.clone();
                    async move { service.get_rollout(ctx, req).await }
                }),
            )
            .route::<_, GetPlanRequest, Plan>(
                "bytebase.v1.PlanService",
                "GetPlan",
                handler_fn(move |ctx, req| {
                    let service = get_plan.clone();
                    async move { service.get_plan(ctx, req).await }
                }),
            )
            .route::<_, GetIssueRequest, Issue>(
                "bytebase.v1.IssueService",
                "GetIssue",
                handler_fn(move |ctx, req| {
                    let service = get_issue.clone();
                    async move { service.get_issue(ctx, req).await }
                }),
            )
            .route::<_, GetIssueCommentRequest, IssueComment>(
                "bytebase.v1.IssueService",
                "GetIssueComment",
                handler_fn(move |ctx, req| {
                    let service = get_comment.clone();
                    async move { service.get_issue_comment(ctx, req).await }
                }),
            )
            .route::<_, ListIssueCommentsRequest, ListIssueCommentsResponse>(
                "bytebase.v1.IssueService",
                "ListIssueComments",
                handler_fn(move |ctx, req| {
                    let service = list_comments.clone();
                    async move { service.list_issue_comments(ctx, req).await }
                }),
            )
            .route::<_, GetDatabaseRequest, Database>(
                "bytebase.v1.DatabaseService",
                "GetDatabase",
                handler_fn(move |ctx, req| {
                    let service = get_database.clone();
                    async move { service.get_database(ctx, req).await }
                }),
            )
            .route::<_, BatchGetDatabasesRequest, BatchGetDatabasesResponse>(
                "bytebase.v1.DatabaseService",
                "BatchGetDatabases",
                handler_fn(move |ctx, req| {
                    let service = batch_get_databases.clone();
                    async move { service.batch_get_databases(ctx, req).await }
                }),
            )
            .route::<_, GetDatabaseCatalogRequest, DatabaseCatalog>(
                "bytebase.v1.DatabaseCatalogService",
                "GetDatabaseCatalog",
                handler_fn(move |ctx, req| {
                    let service = get_database_catalog.clone();
                    async move { service.get_database_catalog(ctx, req).await }
                }),
            )
            .route::<_, UpdateDatabaseCatalogRequest, DatabaseCatalog>(
                "bytebase.v1.DatabaseCatalogService",
                "UpdateDatabaseCatalog",
                handler_fn(move |ctx, req| {
                    let service = update_database_catalog.clone();
                    async move { service.update_database_catalog(ctx, req).await }
                }),
            )
            .route::<_, ListInstanceRolesRequest, ListInstanceRolesResponse>(
                "bytebase.v1.InstanceRoleService",
                "ListInstanceRoles",
                handler_fn(move |ctx, req| {
                    let service = instance_roles.clone();
                    async move { service.list_instance_roles(ctx, req).await }
                }),
            )
            .route::<_, ListChangelogsRequest, ListChangelogsResponse>(
                "bytebase.v1.ChangelogService",
                "ListChangelogs",
                handler_fn(move |ctx, req| {
                    let service = list_changelogs.clone();
                    async move { service.list_changelogs(ctx, req).await }
                }),
            )
            .route::<_, GetChangelogRequest, Changelog>(
                "bytebase.v1.ChangelogService",
                "GetChangelog",
                handler_fn(move |ctx, req| {
                    let service = get_changelog.clone();
                    async move { service.get_changelog(ctx, req).await }
                }),
            )
            .route::<_, ListRevisionsRequest, ListRevisionsResponse>(
                "bytebase.v1.RevisionService",
                "ListRevisions",
                handler_fn(move |ctx, req| {
                    let service = list_revisions.clone();
                    async move { service.list_revisions(ctx, req).await }
                }),
            )
            .route::<_, GetRevisionRequest, Revision>(
                "bytebase.v1.RevisionService",
                "GetRevision",
                handler_fn(move |ctx, req| {
                    let service = get_revision.clone();
                    async move { service.get_revision(ctx, req).await }
                }),
            )
            .route::<_, DeleteRevisionRequest, Empty>(
                "bytebase.v1.RevisionService",
                "DeleteRevision",
                handler_fn(move |ctx, req| {
                    let service = delete_revision.clone();
                    async move { service.delete_revision(ctx, req).await }
                }),
            )
            .route::<_, BatchCreateRevisionsRequest, BatchCreateRevisionsResponse>(
                "bytebase.v1.RevisionService",
                "BatchCreateRevisions",
                handler_fn(move |ctx, req| {
                    let service = batch_create_revisions.clone();
                    async move { service.batch_create_revisions(ctx, req).await }
                }),
            )
            .route::<_, CheckReleaseRequest, CheckReleaseResponse>(
                "bytebase.v1.ReleaseService",
                "CheckRelease",
                handler_fn(move |ctx, req| {
                    let service = check_release.clone();
                    async move { service.check_release(ctx, req).await }
                }),
            )
            .route::<_, CreateReleaseRequest, Release>(
                "bytebase.v1.ReleaseService",
                "CreateRelease",
                handler_fn(move |ctx, req| {
                    let service = create_release.clone();
                    async move { service.create_release(ctx, req).await }
                }),
            )
            .route::<_, ListReleasesRequest, ListReleasesResponse>(
                "bytebase.v1.ReleaseService",
                "ListReleases",
                handler_fn(move |ctx, req| {
                    let service = list_releases.clone();
                    async move { service.list_releases(ctx, req).await }
                }),
            )
            .route::<_, ListReleaseCategoriesRequest, ListReleaseCategoriesResponse>(
                "bytebase.v1.ReleaseService",
                "ListReleaseCategories",
                handler_fn(move |ctx, req| {
                    let service = list_release_categories.clone();
                    async move { service.list_release_categories(ctx, req).await }
                }),
            )
            .route::<_, GetReleaseRequest, Release>(
                "bytebase.v1.ReleaseService",
                "GetRelease",
                handler_fn(move |ctx, req| {
                    let service = get_release.clone();
                    async move { service.get_release(ctx, req).await }
                }),
            )
            .route::<_, UpdateReleaseRequest, Release>(
                "bytebase.v1.ReleaseService",
                "UpdateRelease",
                handler_fn(move |ctx, req| {
                    let service = update_release.clone();
                    async move { service.update_release(ctx, req).await }
                }),
            )
            .route::<_, DeleteReleaseRequest, Empty>(
                "bytebase.v1.ReleaseService",
                "DeleteRelease",
                handler_fn(move |ctx, req| {
                    let service = delete_release.clone();
                    async move { service.delete_release(ctx, req).await }
                }),
            )
            .route::<_, UndeleteReleaseRequest, Release>(
                "bytebase.v1.ReleaseService",
                "UndeleteRelease",
                handler_fn(move |ctx, req| {
                    let service = undelete_release.clone();
                    async move { service.undelete_release(ctx, req).await }
                }),
            )
            .route::<_, CreateAccessGrantRequest, AccessGrant>(
                "bytebase.v1.AccessGrantService",
                "CreateAccessGrant",
                handler_fn(move |ctx, req| {
                    let service = create_access_grant.clone();
                    async move { service.create_access_grant(ctx, req).await }
                }),
            )
            .route::<_, ActivateAccessGrantRequest, AccessGrant>(
                "bytebase.v1.AccessGrantService",
                "ActivateAccessGrant",
                handler_fn(move |ctx, req| {
                    let service = activate_access_grant.clone();
                    async move { service.activate_access_grant(ctx, req).await }
                }),
            )
            .route::<_, RevokeAccessGrantRequest, AccessGrant>(
                "bytebase.v1.AccessGrantService",
                "RevokeAccessGrant",
                handler_fn(move |ctx, req| {
                    let service = revoke_access_grant.clone();
                    async move { service.revoke_access_grant(ctx, req).await }
                }),
            )
            .route::<_, ListAccessGrantsRequest, ListAccessGrantsResponse>(
                "bytebase.v1.AccessGrantService",
                "ListAccessGrants",
                handler_fn(move |ctx, req| {
                    let service = list_access_grants.clone();
                    async move { service.list_access_grants(ctx, req).await }
                }),
            )
            .route::<_, GetAccessGrantRequest, AccessGrant>(
                "bytebase.v1.AccessGrantService",
                "GetAccessGrant",
                handler_fn(move |ctx, req| {
                    let service = get_access_grant.clone();
                    async move { service.get_access_grant(ctx, req).await }
                }),
            )
            .route::<_, SearchMyAccessGrantsRequest, SearchMyAccessGrantsResponse>(
                "bytebase.v1.AccessGrantService",
                "SearchMyAccessGrants",
                handler_fn(move |ctx, req| {
                    let service = search_my_access_grants.clone();
                    async move { service.search_my_access_grants(ctx, req).await }
                }),
            )
            .route::<_, UploadLicenseRequest, Subscription>(
                "bytebase.v1.SubscriptionService",
                "UploadLicense",
                handler_fn(move |ctx, req| {
                    let service = upload_license.clone();
                    async move { service.upload_license(ctx, req).await }
                }),
            )
            .route::<_, GetSubscriptionRequest, Subscription>(
                "bytebase.v1.SubscriptionService",
                "GetSubscription",
                handler_fn(move |ctx, req| {
                    let service = get_subscription.clone();
                    async move { service.get_subscription(ctx, req).await }
                }),
            )
            .route::<_, ExportVCSProviderUsersRequest, ExportVCSProviderUsersResponse>(
                "bytebase.v1.SubscriptionService",
                "ExportVCSProviderUsers",
                handler_fn(move |ctx, req| {
                    let service = export_vcs_users.clone();
                    async move { service.export_vcs_users(ctx, req).await }
                }),
            )
            .route::<_, AIChatRequest, AIChatResponse>(
                "bytebase.v1.AIService",
                "Chat",
                handler_fn(move |ctx, req| {
                    let service = ai_chat.clone();
                    async move { service.ai_chat(ctx, req).await }
                }),
            )
            .route::<_, UpdateSettingRequest, Setting>(
                "bytebase.v1.SettingService",
                "UpdateSetting",
                handler_fn(move |ctx, req| {
                    let service = update_setting.clone();
                    async move { service.update_setting(ctx, req).await }
                }),
            )
            .route::<_, GetSettingRequest, Setting>(
                "bytebase.v1.SettingService",
                "GetSetting",
                handler_fn(move |ctx, req| {
                    let service = get_setting.clone();
                    async move { service.get_setting(ctx, req).await }
                }),
            )
            .route::<_, TestEmailSettingRequest, TestEmailSettingResponse>(
                "bytebase.v1.SettingService",
                "TestEmailSetting",
                handler_fn(move |ctx, req| {
                    let service = test_email_setting.clone();
                    async move { service.test_email_setting(ctx, req).await }
                }),
            )
            .route::<_, ListSettingsRequest, ListSettingsResponse>(
                "bytebase.v1.SettingService",
                "ListSettings",
                handler_fn(move |ctx, req| {
                    let service = list_settings.clone();
                    async move { service.list_settings(ctx, req).await }
                }),
            )
            .route::<_, DeletePolicyRequest, Empty>(
                "bytebase.v1.OrgPolicyService",
                "DeletePolicy",
                handler_fn(move |ctx, req| {
                    let service = org_delete_policy.clone();
                    async move { service.delete_policy(ctx, req).await }
                }),
            )
            .route::<_, GetPolicyRequest, Policy>(
                "bytebase.v1.OrgPolicyService",
                "GetPolicy",
                handler_fn(move |ctx, req| {
                    let service = org_get_policy.clone();
                    async move { service.get_policy(ctx, req).await }
                }),
            )
            .route::<_, ListPoliciesRequest, ListPoliciesResponse>(
                "bytebase.v1.OrgPolicyService",
                "ListPolicies",
                handler_fn(move |ctx, req| {
                    let service = list_policies.clone();
                    async move { service.list_policies(ctx, req).await }
                }),
            )
            .route::<_, ListRolesRequest, ListRolesResponse>(
                "bytebase.v1.RoleService",
                "ListRoles",
                handler_fn(move |ctx, req| {
                    let service = list_roles.clone();
                    async move { service.list_roles(ctx, req).await }
                }),
            )
            .route::<_, GetRoleRequest, Role>(
                "bytebase.v1.RoleService",
                "GetRole",
                handler_fn(move |ctx, req| {
                    let service = get_role.clone();
                    async move { service.get_role(ctx, req).await }
                }),
            )
            .route::<_, CreateRoleRequest, Role>(
                "bytebase.v1.RoleService",
                "CreateRole",
                handler_fn(move |ctx, req| {
                    let service = create_role.clone();
                    async move { service.create_role(ctx, req).await }
                }),
            )
            .route::<_, UpdateRoleRequest, Role>(
                "bytebase.v1.RoleService",
                "UpdateRole",
                handler_fn(move |ctx, req| {
                    let service = update_role.clone();
                    async move { service.update_role(ctx, req).await }
                }),
            )
            .route::<_, DeleteRoleRequest, Empty>(
                "bytebase.v1.RoleService",
                "DeleteRole",
                handler_fn(move |ctx, req| {
                    let service = delete_role.clone();
                    async move { service.delete_role(ctx, req).await }
                }),
            )
            .route::<_, SearchProjectsRequest, SearchProjectsResponse>(
                "bytebase.v1.ProjectService",
                "SearchProjects",
                handler_fn(move |ctx, req| {
                    let service = search.clone();
                    async move { service.search_projects(ctx, req).await }
                }),
            )
            .route::<_, GetProjectRequest, Project>(
                "bytebase.v1.ProjectService",
                "GetProject",
                handler_fn(move |ctx, req| {
                    let service = get.clone();
                    async move { service.get_project(ctx, req).await }
                }),
            )
            .route::<_, BatchGetProjectsRequest, BatchGetProjectsResponse>(
                "bytebase.v1.ProjectService",
                "BatchGetProjects",
                handler_fn(move |ctx, req| {
                    let service = batch.clone();
                    async move { service.batch_get_projects(ctx, req).await }
                }),
            )
            .route::<_, CreateProjectRequest, Project>(
                "bytebase.v1.ProjectService",
                "CreateProject",
                handler_fn(move |ctx, req| {
                    let service = create.clone();
                    async move { service.create_project(ctx, req).await }
                }),
            )
            .route::<_, SetIamPolicyRequest, IamPolicy>(
                "bytebase.v1.WorkspaceService",
                "SetIamPolicy",
                handler_fn(move |ctx, req| {
                    let service = set_workspace.clone();
                    async move { service.set_iam(ctx, req, true).await }
                }),
            )
            .route::<_, SetIamPolicyRequest, IamPolicy>(
                "bytebase.v1.ProjectService",
                "SetIamPolicy",
                handler_fn(move |ctx, req| {
                    let service = set_policy.clone();
                    async move { service.set_iam(ctx, req, false).await }
                }),
            )
            .route::<_, AddWebhookRequest, Project>(
                "bytebase.v1.ProjectService",
                "AddWebhook",
                handler_fn(move |ctx, req| {
                    let service = add_webhook.clone();
                    async move { service.add_webhook(ctx, req).await }
                }),
            )
            .route::<_, UpdateWebhookRequest, Project>(
                "bytebase.v1.ProjectService",
                "UpdateWebhook",
                handler_fn(move |ctx, req| {
                    let service = update_webhook.clone();
                    async move { service.update_webhook(ctx, req).await }
                }),
            )
            .route::<_, RemoveWebhookRequest, Project>(
                "bytebase.v1.ProjectService",
                "RemoveWebhook",
                handler_fn(move |ctx, req| {
                    let service = remove_webhook.clone();
                    async move { service.remove_webhook(ctx, req).await }
                }),
            )
            .route::<_, TestWebhookRequest, TestWebhookResponse>(
                "bytebase.v1.ProjectService",
                "TestWebhook",
                handler_fn(move |ctx, req| {
                    let service = test_webhook.clone();
                    async move { service.test_webhook(ctx, req).await }
                }),
            )
            .route::<_, GetWorkspaceRequest, Workspace>(
                "bytebase.v1.WorkspaceService",
                "GetWorkspace",
                handler_fn(move |ctx, req| {
                    let service = get_workspace.clone();
                    async move { service.get_workspace(ctx, req).await }
                }),
            )
            .route::<_, ListWorkspacesRequest, ListWorkspacesResponse>(
                "bytebase.v1.WorkspaceService",
                "ListWorkspaces",
                handler_fn(move |ctx, req| {
                    let service = list_workspaces.clone();
                    async move { service.list_workspaces(ctx, req).await }
                }),
            )
            .route::<_, GetIamPolicyRequest, IamPolicy>(
                "bytebase.v1.WorkspaceService",
                "GetIamPolicy",
                handler_fn(move |ctx, req| {
                    let service = workspace_iam.clone();
                    async move { service.workspace_iam(ctx, req).await }
                }),
            )
            .route::<_, DeleteWorkspaceRequest, LoginResponse>(
                "bytebase.v1.WorkspaceService",
                "DeleteWorkspace",
                handler_fn(move |ctx, req| {
                    let service = delete_workspace.clone();
                    async move { service.delete_workspace(ctx, req).await }
                }),
            )
            .route::<_, LeaveWorkspaceRequest, LoginResponse>(
                "bytebase.v1.WorkspaceService",
                "LeaveWorkspace",
                handler_fn(move |ctx, req| {
                    let service = leave.clone();
                    async move { service.leave(ctx, req).await }
                }),
            )
            .route::<_, RotateDirectorySyncTokenRequest, RotateDirectorySyncTokenResponse>(
                "bytebase.v1.WorkspaceService",
                "RotateDirectorySyncToken",
                handler_fn(move |ctx, req| {
                    let service = rotate.clone();
                    async move { service.rotate(ctx, req).await }
                }),
            )
            .route::<_, UpdateWorkspaceRequest, Workspace>(
                "bytebase.v1.WorkspaceService",
                "UpdateWorkspace",
                handler_fn(move |ctx, req| {
                    let service = update_workspace.clone();
                    async move { service.update_workspace(ctx, req).await }
                }),
            )
            .route::<_, GetIamPolicyRequest, IamPolicy>(
                "bytebase.v1.ProjectService",
                "GetIamPolicy",
                handler_fn(move |ctx, req| {
                    let service = get_policy.clone();
                    async move { service.get_project_iam(ctx, req).await }
                }),
            )
            .route::<_, DeleteProjectRequest, Empty>(
                "bytebase.v1.ProjectService",
                "DeleteProject",
                handler_fn(move |ctx, req| {
                    let service = delete_project.clone();
                    async move { service.delete_project(ctx, req).await }
                }),
            )
            .route::<_, BatchDeleteProjectsRequest, Empty>(
                "bytebase.v1.ProjectService",
                "BatchDeleteProjects",
                handler_fn(move |ctx, req| {
                    let service = batch_delete_projects.clone();
                    async move { service.batch_delete_projects(ctx, req).await }
                }),
            )
            .route::<_, UndeleteProjectRequest, Project>(
                "bytebase.v1.ProjectService",
                "UndeleteProject",
                handler_fn(move |ctx, req| {
                    let service = restore.clone();
                    async move { service.undelete_project(ctx, req).await }
                }),
            )
            .route::<_, UpdateProjectRequest, Project>(
                "bytebase.v1.ProjectService",
                "UpdateProject",
                handler_fn(move |ctx, req| {
                    let service = update.clone();
                    async move { service.update_project(ctx, req).await }
                }),
            )
            .route::<_, ListProjectsRequest, ListProjectsResponse>(
                "bytebase.v1.ProjectService",
                "ListProjects",
                handler_fn(move |ctx, req| {
                    let service = projects.clone();
                    async move { service.list_projects(ctx, req).await }
                }),
            )
            .route::<_, GetActuatorInfoRequest, ActuatorInfo>(
                "bytebase.v1.ActuatorService",
                "GetActuatorInfo",
                handler_fn(move |ctx: RequestContext, _| {
                    let service = actuator.clone();
                    async move { service.actuator_info(ctx.headers()).await }
                }),
            )
            .route::<_, SwitchWorkspaceRequest, LoginResponse>(
                "bytebase.v1.AuthService",
                "SwitchWorkspace",
                handler_fn(move |ctx, request| {
                    let service = switch.clone();
                    async move { service.switch_workspace(ctx, request).await }
                }),
            )
            .route::<_, RequestPasswordResetRequest, Empty>(
                "bytebase.v1.AuthService",
                "RequestPasswordReset",
                handler_fn(move |ctx, request: RequestPasswordResetRequest| {
                    let service = request_reset.clone();
                    async move {
                        service
                            .send_code(
                                ctx,
                                request.email,
                                request.workspace,
                                super::send_code::Purpose::Reset,
                            )
                            .await
                    }
                }),
            )
            .route::<_, SendEmailLoginCodeRequest, Empty>(
                "bytebase.v1.AuthService",
                "SendEmailLoginCode",
                handler_fn(move |ctx, request: SendEmailLoginCodeRequest| {
                    let service = send_login_code.clone();
                    async move {
                        service
                            .send_code(
                                ctx,
                                request.email,
                                request.workspace,
                                super::send_code::Purpose::Login,
                            )
                            .await
                    }
                }),
            )
            .route::<_, ResetPasswordRequest, Empty>(
                "bytebase.v1.AuthService",
                "ResetPassword",
                handler_fn(move |ctx, request| {
                    let service = reset.clone();
                    async move { service.reset_password(ctx, request).await }
                }),
            )
            .route::<_, ExchangeTokenRequest, ExchangeTokenResponse>(
                "bytebase.v1.AuthService",
                "ExchangeToken",
                handler_fn(move |ctx, request| {
                    let service = exchange.clone();
                    async move { service.exchange(ctx, request).await }
                }),
            )
            .route::<_, SignupRequest, LoginResponse>(
                "bytebase.v1.AuthService",
                "Signup",
                handler_fn(move |ctx, request| {
                    let service = signup.clone();
                    async move { service.signup(ctx, request).await }
                }),
            )
            .route::<_, LoginRequest, LoginResponse>(
                "bytebase.v1.AuthService",
                "Login",
                handler_fn(move |ctx, request| {
                    let service = login.clone();
                    async move { service.login(ctx, request).await }
                }),
            )
            .route::<_, GetAuthenticationInfoRequest, AuthenticationInfo>(
                "bytebase.v1.AuthService",
                "GetAuthenticationInfo",
                handler_fn(
                    move |ctx: RequestContext, request: GetAuthenticationInfoRequest| {
                        let service = info.clone();
                        async move {
                            service.optional_caller(ctx.headers()).await?;
                            service
                                .authentication_info(&request.workspace)
                                .await
                                .map(Response::new)
                        }
                    },
                ),
            )
            .route::<_, Empty, Empty>(
                "bytebase.v1.AuthService",
                "Logout",
                handler_fn(move |ctx, request| {
                    let service = logout.clone();
                    async move { service.logout(ctx, request).await }
                }),
            )
            .route::<_, Empty, Empty>(
                "bytebase.v1.AuthService",
                "Refresh",
                handler_fn(move |ctx, request| {
                    let service = self.clone();
                    async move { service.refresh(ctx, request).await }
                }),
            );
        let service = connect
            .into_axum_service()
            .with_limits(connectrpc::Limits::unlimited())
            .with_compression_policy(
                connectrpc::compression::CompressionPolicy::default().with_min_size(0),
            );
        axum::Router::new()
            .route_service(
                super::authentication_info::INFO_PATH,
                service
                    .clone()
                    .with_interceptor(super::gateway_json::info_diagnostics()),
            )
            .route_service(super::projects::SEARCH_PATH, service.clone())
            .route_service(super::projects::GET_PATH, service.clone())
            .route_service(super::projects::BATCH_PATH, service.clone())
            .route_service(super::project_create::PATH, service.clone())
            .route_service(super::projects::RESTORE_PATH, service.clone())
            .route_service(super::projects::SET_IAM_PATH, service.clone())
            .route_service(super::projects::webhook::ADD, service.clone())
            .route_service(super::projects::webhook::UPDATE, service.clone())
            .route_service(super::projects::webhook::REMOVE, service.clone())
            .route_service(super::projects::webhook::TEST, service.clone())
            .route_service(super::service_accounts::LIST, service.clone())
            .route_service(super::service_accounts::GET, service.clone())
            .route_service(super::service_accounts::CREATE, service.clone())
            .route_service(super::service_accounts::UPDATE, service.clone())
            .route_service(super::service_accounts::DELETE, service.clone())
            .route_service(super::service_accounts::UNDELETE, service.clone())
            .route_service(super::workload_identities::LIST, service.clone())
            .route_service(super::workload_identities::GET, service.clone())
            .route_service(super::workload_identities::CREATE, service.clone())
            .route_service(super::workload_identities::UPDATE, service.clone())
            .route_service(super::workload_identities::DELETE, service.clone())
            .route_service(super::workload_identities::UNDELETE, service.clone())
            .route_service(super::groups::GET, service.clone())
            .route_service(super::groups::BATCH, service.clone())
            .route_service(super::groups::LIST, service.clone())
            .route_service(super::groups::CREATE, service.clone())
            .route_service(super::groups::UPDATE, service.clone())
            .route_service(super::groups::DELETE, service.clone())
            .route_service(super::providers::GET, service.clone())
            .route_service(super::providers::LIST, service.clone())
            .route_service(super::providers::CREATE, service.clone())
            .route_service(super::providers::UPDATE, service.clone())
            .route_service(super::providers::DELETE, service.clone())
            .route_service(super::providers::TEST, service.clone())
            .route_service(super::sheets::GET, service.clone())
            .route_service(super::sheets::CREATE, service.clone())
            .route_service(super::sheets::BATCH, service.clone())
            .route_service(super::histories::GET, service.clone())
            .route_service(super::histories::LIST, service.clone())
            .route_service(super::histories::SEARCH, service.clone())
            .route_service(super::sql_query::QUERY, service.clone())
            .route_service(super::sql_query::EXPORT, service.clone())
            .route_service(super::histories::SQL_GET, service.clone())
            .route_service(super::histories::SQL_LIST, service.clone())
            .route_service(super::histories::SQL_SEARCH, service.clone())
            .route_service(super::audits::SEARCH, service.clone())
            .route_service(super::audits::EXPORT, service.clone())
            .route_service(super::saved_queries::GET, service.clone())
            .route_service(super::saved_queries::POLICY, service.clone())
            .route_service(super::saved_queries::STAR, service.clone())
            .route_service(super::saved_queries::SET, service.clone())
            .route_service(super::saved_queries::DELETE, service.clone())
            .route_service(super::saved_queries::MOVE, service.clone())
            .route_service(super::saved_queries::LIST, service.clone())
            .route_service(super::saved_queries::SEARCH, service.clone())
            .route_service(super::saved_queries::FOLDERS, service.clone())
            .route_service(super::saved_queries::CREATE, service.clone())
            .route_service(super::saved_queries::UPDATE, service.clone())
            .route_service(super::cel::PARSE, service.clone())
            .route_service(super::cel::DEPARSE, service.clone())
            .route_service(super::review::LIST, service.clone())
            .route_service(super::review::GET, service.clone())
            .route_service(super::review::CREATE, service.clone())
            .route_service(super::review::UPDATE, service.clone())
            .route_service(super::review::DELETE, service.clone())
            .route_service(super::org_policy::CREATE, service.clone())
            .route_service(super::org_policy::UPDATE, service.clone())
            .route_service(super::database_groups::LIST, service.clone())
            .route_service(super::database_groups::GET, service.clone())
            .route_service(super::database_groups::CREATE, service.clone())
            .route_service(super::database_groups::UPDATE, service.clone())
            .route_service(super::database_groups::DELETE, service.clone())
            .route_service(super::database::LIST, service.clone())
            .route_service(super::database::SEARCH, service.clone())
            .route_service(super::database::SYNC, service.clone())
            .route_service(super::database::BATCH_SYNC, service.clone())
            .route_service(super::database::UPDATE, service.clone())
            .route_service(super::database::BATCH_UPDATE, service.clone())
            .route_service(super::database::METADATA, service.clone())
            .route_service(super::database::diff::METADATA, service.clone())
            .route_service(super::database::diff::SCHEMA, service.clone())
            .route_service(super::database::SCHEMA, service.clone())
            .route_service(super::database::definition::SDL, service.clone())
            .route_service(super::database::definition::STRING, service.clone())
            .route_service(super::instances::DELETE, service.clone())
            .route_service(super::instances::UNDELETE, service.clone())
            .route_service(super::instances::SYNC, service.clone())
            .route_service(super::instances::BATCH_SYNC, service.clone())
            .route_service(super::instances::UPDATE, service.clone())
            .route_service(super::instances::BATCH_UPDATE, service.clone())
            .route_service(super::instances::CREATE, service.clone())
            .route_service(super::instances::PREPARE_SAMPLE, service.clone())
            .route_service(super::instances::IMPORT, service.clone())
            .route_service(super::instances::DISCOVER_NEON, service.clone())
            .route_service(super::instances::ADD_DATA_SOURCE, service.clone())
            .route_service(super::instances::REMOVE_DATA_SOURCE, service.clone())
            .route_service(super::instances::UPDATE_DATA_SOURCE, service.clone())
            .route_service(super::instances::PREVIEW, service.clone())
            .route_service(super::instances::GET, service.clone())
            .route_service(super::instances::LIST, service.clone())
            .route_service(super::review_run::GET, service.clone())
            .route_service(super::issues::APPROVE, service.clone())
            .route_service(super::issues::REJECT, service.clone())
            .route_service(super::issues::REQUEST, service.clone())
            .route_service(super::issues::BATCH_STATUS, service.clone())
            .route_service(super::issues::RETRY, service.clone())
            .route_service(super::review_run::RUN, service.clone())
            .route_service(super::issue_comments::UPDATE, service.clone())
            .route_service(super::issue_comments::CREATE, service.clone())
            .route_service(super::issues::LIST, service.clone())
            .route_service(super::issues::SEARCH, service.clone())
            .route_service(super::issues::CREATE, service.clone())
            .route_service(super::issues::UPDATE, service.clone())
            .route_service(super::plans::LIST, service.clone())
            .route_service(super::plans::queue::RUN, service.clone())
            .route_service(super::plans::CANCEL, service.clone())
            .route_service(super::plans::CHECK, service.clone())
            .route_service(super::plans::UPDATE, service.clone())
            .route_service(super::plans::CREATE, service.clone())
            .route_service(super::rollouts::CREATE, service.clone())
            .route_service(super::rollouts::GET, service.clone())
            .route_service(super::rollouts::runs::RUN, service.clone())
            .route_service(super::rollouts::runs::SKIP, service.clone())
            .route_service(super::rollouts::runs::CANCEL, service.clone())
            .route_service(super::rollouts::runs::LOG, service.clone())
            .route_service(super::rollouts::runs::SESSION, service.clone())
            .route_service(super::rollouts::runs::ROLLBACK, service.clone())
            .route_service(super::rollouts::runs::GET, service.clone())
            .route_service(super::rollouts::LIST, service.clone())
            .route_service(super::rollouts::runs::LIST, service.clone())
            .route_service(super::plans::GET, service.clone())
            .route_service(super::issues::GET, service.clone())
            .route_service(super::issue_comments::GET, service.clone())
            .route_service(super::issue_comments::LIST, service.clone())
            .route_service(super::database::GET, service.clone())
            .route_service(super::database::BATCH, service.clone())
            .route_service(super::database_catalog::GET, service.clone())
            .route_service(super::database_catalog::UPDATE, service.clone())
            .route_service(super::instance_roles::LIST, service.clone())
            .route_service(super::changelog::LIST, service.clone())
            .route_service(super::changelog::GET, service.clone())
            .route_service(super::revisions::LIST, service.clone())
            .route_service(super::revisions::GET, service.clone())
            .route_service(super::revisions::DELETE, service.clone())
            .route_service(super::revisions::BATCH, service.clone())
            .route_service(super::releases::CHECK, service.clone())
            .route_service(super::releases::CREATE, service.clone())
            .route_service(super::releases::LIST, service.clone())
            .route_service(super::releases::CATEGORIES, service.clone())
            .route_service(super::releases::GET, service.clone())
            .route_service(super::releases::UPDATE, service.clone())
            .route_service(super::releases::DELETE, service.clone())
            .route_service(super::releases::UNDELETE, service.clone())
            .route_service(super::access_grants::CREATE, service.clone())
            .route_service(super::access_grants::ACTIVATE, service.clone())
            .route_service(super::access_grants::REVOKE, service.clone())
            .route_service(super::access_grants::LIST, service.clone())
            .route_service(super::access_grants::GET, service.clone())
            .route_service(super::access_grants::SEARCH, service.clone())
            .route_service(super::subscription::UPLOAD, service.clone())
            .route_service(super::subscription::GET, service.clone())
            .route_service(super::subscription::EXPORT, service.clone())
            .route_service(super::settings::GET, service.clone())
            .route_service(super::ai::CHAT, service.clone())
            .route_service(super::settings::update::UPDATE, service.clone())
            .route_service(super::settings::LIST, service.clone())
            .route_service(super::settings::TEST_EMAIL, service.clone())
            .route_service(super::org_policy::DELETE, service.clone())
            .route_service(super::org_policy::GET, service.clone())
            .route_service(super::org_policy::LIST, service.clone())
            .route_service(super::roles::LIST, service.clone())
            .route_service(super::users::GET, service.clone())
            .route_service(super::users::CURRENT, service.clone())
            .route_service(super::users::lifecycle::DELETE, service.clone())
            .route_service(super::users::lifecycle::RESTORE, service.clone())
            .route_service(super::users::create::CREATE, service.clone())
            .route_service(super::users::update::UPDATE, service.clone())
            .route_service(super::users::change_email::EMAIL, service.clone())
            .route_service(super::send_code::REAUTH, service.clone())
            .route_service(super::users::password::CHANGE, service.clone())
            .route_service(super::users::factor::START, service.clone())
            .route_service(super::users::factor::ENABLE, service.clone())
            .route_service(super::users::factor::DISABLE, service.clone())
            .route_service(super::users::factor::REGENERATE, service.clone())
            .route_service(super::users::factor::CONFIRM, service.clone())
            .route_service(super::users::LIST, service.clone())
            .route_service(super::users::BATCH, service.clone())
            .route_service(super::roles::GET, service.clone())
            .route_service(super::roles::CREATE, service.clone())
            .route_service(super::roles::UPDATE, service.clone())
            .route_service(super::roles::DELETE, service.clone())
            .route_service(super::workspace::GET, service.clone())
            .route_service(super::workspace::LIST, service.clone())
            .route_service(super::workspace::SET_IAM, service.clone())
            .route_service(super::workspace::IAM, service.clone())
            .route_service(super::workspace::DELETE, service.clone())
            .route_service(super::workspace::LEAVE, service.clone())
            .route_service(super::workspace::ROTATE, service.clone())
            .route_service(super::workspace::UPDATE, service.clone())
            .route_service(super::projects::IAM_PATH, service.clone())
            .route_service(super::projects::DELETE_PATH, service.clone())
            .route_service(super::projects::BATCH_DELETE_PATH, service.clone())
            .route_service(super::projects::UPDATE_PATH, service.clone())
            .route_service(super::projects::PATH, service.clone())
            .route_service(crate::actuator::PATH, service.clone())
            .route_service(super::switch::SWITCH_PATH, service.clone())
            .route_service(super::send_code::Purpose::Reset.path(), service.clone())
            .route_service(super::send_code::Purpose::Login.path(), service.clone())
            .route_service(super::reset::PATH, service.clone())
            .route_service(super::exchange::PATH, service.clone())
            .route_service(super::signup::SIGNUP_PATH, service.clone())
            .route_service(super::login::LOGIN_PATH, service.clone())
            .route_service(LOGOUT_PATH, service.clone())
            .route_service(super::refresh::REFRESH_PATH, service)
            .layer(axum::middleware::from_fn(compat))
            .merge(gateway)
    }
}
async fn compat(mut request: Request, next: Next) -> HttpResponse {
    if request.method() == Method::GET {
        return HttpResponse::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "POST")
            .body(axum::body::Body::empty())
            .unwrap();
    }
    if request
        .headers()
        .get("content-encoding")
        .is_some_and(|v| v == "gzip")
        && request
            .headers()
            .get("accept-encoding")
            .is_none_or(|v| v == "identity" || v.is_empty())
    {
        request.headers_mut().insert(
            "accept-encoding",
            axum::http::HeaderValue::from_static("gzip"),
        );
    }
    if request.uri().path() == super::refresh::REFRESH_PATH
        && let Some(value) = request
            .headers()
            .get("connect-timeout-ms")
            .and_then(|v| v.to_str().ok())
        && value.len() <= 10
        && !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(millis) = value.parse::<u64>()
        && let Some(deadline) = Instant::now().checked_add(std::time::Duration::from_millis(millis))
    {
        request
            .extensions_mut()
            .insert(super::refresh::RefreshDeadline(deadline));
        request.headers_mut().remove("connect-timeout-ms");
    }
    let content_type = request.headers().get("content-type").cloned();
    let mut response = next.run(request).await;
    if response.status().is_success()
        && let Some(content_type) = content_type
        && content_type
            .to_str()
            .is_ok_and(|v| v.starts_with("application/json;"))
    {
        response.headers_mut().insert("content-type", content_type);
    }
    response
}

// This harness exists only in the unit test executable. Production has no
// configurable endpoint override.
#[cfg(test)]
#[tokio::test]
#[ignore = "started by loopback integration fixtures"]
async fn loopback_server() {
    let addr = std::env::var("BYTEBASE_LISTEN")
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let config = std::env::var("BYTEBASE_METADATA_URL")
        .unwrap()
        .parse::<tokio_postgres::Config>()
        .unwrap();
    let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        config,
        tokio_postgres::NoTls,
    ))
    .max_size(4)
    .build()
    .unwrap();
    let saas = std::env::var("BYTEBASE_SAAS").as_deref() == Ok("true");
    let mut auth = AuthService::load(
        pool,
        saas,
        crate::auth::session_policy::LicenseMode::Development,
    )
    .await
    .unwrap();
    if let Ok(key) = std::env::var("BB_TEST_PUBLIC_KEY") {
        auth.license = super::session_policy::LicenseVerifier::from_public_key_pem(
            &std::fs::read_to_string(key).unwrap(),
        )
        .unwrap();
    }
    let mut workers = tokio::task::JoinSet::new();
    if std::env::var_os("BB_WEBHOOK_FIXTURE_PORT").is_some() {
        auth = auth.with_approval_checks(&mut workers);
        workers.spawn(auth.clone().run_available_tasks());
    }
    if std::env::var_os("BB_TEST_PLAN_WORKER").is_some() {
        tokio::spawn(
            auth.clone()
                .run_plan_check_worker(crate::auth::session_policy::LicenseMode::Development),
        );
    }
    let app = crate::router_with_auth(crate::Config { saas }, auth);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap();
}
