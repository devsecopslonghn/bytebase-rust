use super::{
    headers, permissions,
    principal::{PrincipalKind, PrincipalResolver},
    service::{AuthService, caller_ip},
    wire::bytebase::v1::{CreateProjectRequest, Project},
};
use crate::store::{projects, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::Instant;

pub(super) const PATH: &str = "/bytebase.v1.ProjectService/CreateProject";
const CREATE: &str = "bb.projects.create";

pub(super) fn valid_resource_id(id: &str) -> bool {
    !(id.len() > 63
        || !id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        || id.ends_with('-')
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}
fn validate_id(id: &str) -> Result<(), ConnectError> {
    if !valid_resource_id(id) {
        return Err(ConnectError::invalid_argument(format!(
            "invalid project ID {id}"
        )));
    }
    if id == "default" || id.starts_with("default-") {
        return Err(ConnectError::invalid_argument(format!(
            "project ID {id:?} is reserved"
        )));
    }
    Ok(())
}

pub(super) fn validate_labels(project: &Project) -> Result<(), ConnectError> {
    validate_label_map(&project.labels)
}
pub(super) fn validate_label_map(
    labels: &std::collections::HashMap<String, String, impl std::hash::BuildHasher>,
) -> Result<(), ConnectError> {
    if labels.len() > 64 {
        return Err(ConnectError::invalid_argument(format!(
            "maximum 64 labels allowed, got {}",
            labels.len()
        )));
    }
    for (key, value) in labels {
        if key.len() > 63
            || !key.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        {
            return Err(ConnectError::invalid_argument(format!(
                "invalid label key {key:?}: must start with lowercase letter and contain only lowercase letters, numbers, underscores, and dashes (max 63 chars)"
            )));
        }
        if value.len() > 63
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(ConnectError::invalid_argument(format!(
                "invalid label value {value:?} for key {key:?}: must contain only letters, numbers, underscores, and dashes (max 63 chars)"
            )));
        }
    }
    Ok(())
}
pub(super) fn validate_issue_labels(project: &Project) -> Result<(), ConnectError> {
    for label in &project.issue_labels {
        if let Some(c) = label.color.as_option()
            && (![c.red, c.green, c.blue]
                .iter()
                .all(|v| (0.0..=1.0).contains(v))
                || c.alpha.as_option().is_some_and(|v| v.value != 1.0))
        {
            return Err(ConnectError::invalid_argument(format!(
                "issue label {:?} color invalid",
                label.value
            )));
        }
    }
    Ok(())
}

impl AuthService {
    pub(super) async fn create_project(
        &self,
        ctx: RequestContext,
        req: CreateProjectRequest,
    ) -> ServiceResult<Project> {
        super::validation::create_project(&req)?;
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&access).await?;
        let ws = claims.workspace_id.clone();
        let started = Instant::now();
        let allowed = PrincipalResolver::new(self.pool.clone())
            .check_workspace_permission(&ws, &user, self.saas, CREATE)
            .await
            .map_err(|e| {
                ConnectError::internal(format!(
                    "failed to check permission for method {PATH:?}, extra [], err: {e}"
                ))
            })?;
        if !allowed {
            return Err(permissions::denied(PATH, CREATE));
        }
        if req.project.as_option().is_none() && validate_id(&req.project_id).is_ok() {
            return Err(ConnectError::internal("internal error"));
        }
        let request = redact_project(
            serde_json::to_value(&req).map_err(|e| ConnectError::internal(e.to_string()))?,
        );
        let id = &req.project_id;
        let outcome = async {
            validate_id(id)?;
            let project = req
                .project
                .as_option()
                .ok_or_else(|| ConnectError::internal("internal error"))?;
            validate_labels(project)?;
            validate_issue_labels(project)?;
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            let row = projects::create(
                &db,
                ws.clone(),
                id.clone(),
                project.title.clone(),
                user.email.clone(),
                request["project"].clone(),
            )
            .await
            .map_err(|e| {
                if e.to_string().contains("duplicate key") {
                    ConnectError::already_exists(format!("project ID {id:?} already exists"))
                } else {
                    ConnectError::internal(e.to_string())
                }
            })?;
            serde_json::from_value::<Project>(
                row.public_fields()
                    .map_err(|e| ConnectError::internal(e.to_string()))?,
            )
            .map_err(|e| ConnectError::internal(e.to_string()))
        }
        .await;
        ProjectAudit {
            started,
            method: PATH,
            parent: format!("workspaces/{ws}"),
            resource: format!("projects/{id}"),
            request,
        }
        .write(self, &ctx, &user, claims, &outcome)
        .await;
        outcome.map(Response::new)
    }
}

pub(super) fn redact_project(mut request: serde_json::Value) -> serde_json::Value {
    if let Some(hooks) = request
        .pointer_mut("/project/webhooks")
        .and_then(|v| v.as_array_mut())
    {
        for hook in hooks.iter_mut().filter_map(|v| v.as_object_mut()) {
            hook.remove("url");
        }
    }
    request
}

pub(super) struct ProjectAudit {
    pub started: Instant,
    pub method: &'static str,
    pub parent: String,
    pub resource: String,
    pub request: serde_json::Value,
}

pub(super) enum AuditDetail {
    ServiceData(serde_json::Value),
    HiddenDenial,
    PolicyDenial(&'static str),
}

impl ProjectAudit {
    pub(super) async fn write<T: serde::Serialize>(
        self,
        service: &AuthService,
        ctx: &RequestContext,
        user: &super::principal::Principal,
        claims: super::tokens::VerifiedClaims,
        outcome: &Result<T, ConnectError>,
    ) {
        self.write_with_data(service, ctx, user, claims, outcome, None)
            .await
    }
    pub(super) async fn write_with_data<T: serde::Serialize>(
        self,
        service: &AuthService,
        ctx: &RequestContext,
        user: &super::principal::Principal,
        claims: super::tokens::VerifiedClaims,
        outcome: &Result<T, ConnectError>,
        data: Option<AuditDetail>,
    ) {
        let prefix = match user.kind {
            PrincipalKind::EndUser => "users",
            PrincipalKind::ServiceAccount => "serviceAccounts",
            PrincipalKind::WorkloadIdentity => "workloadIdentities",
        };
        let elapsed = self.started.elapsed();
        let mut payload = json!({"parent":self.parent,"method":self.method,"user":format!("{prefix}/{}",user.email),
            "severity":"INFO","request":self.request.to_string(),
            "latency":format!("{}.{:09}s",elapsed.as_secs(),elapsed.subsec_nanos()),
            "requestMetadata":{"callerIp":caller_ip(ctx),"callerSuppliedUserAgent":ctx.header("user-agent").and_then(|v|v.to_str().ok()).unwrap_or("")}});
        if matches!(data, Some(AuditDetail::HiddenDenial)) {
            payload["severity"] = json!("WARNING");
        }
        if let Some(AuditDetail::ServiceData(data)) = &data {
            payload["serviceData"] = data.clone();
        }
        if !self.resource.is_empty() {
            payload["resource"] = json!(self.resource);
        }
        if let Some(actor) = claims.actor {
            payload["federatedIdentity"] = json!({"issuer":actor.iss,"subject":actor.sub});
        }
        match outcome {
            Ok(project) => {
                payload["response"] = json!(serde_json::to_string(project).unwrap_or_default())
            }
            Err(e) => {
                // Only IAM denials use the Go warning marker. The SaaS self-only rule returns an ordinary status.
                if matches!(
                    self.method,
                    super::workspace::DELETE
                        | super::groups::DELETE
                        | super::groups::UPDATE
                        | super::users::lifecycle::DELETE
                        | super::users::lifecycle::RESTORE
                        | super::users::update::UPDATE
                        | super::users::factor::DISABLE
                        | super::issue_comments::UPDATE
                        | super::issues::UPDATE
                        | super::plans::UPDATE
                        | super::rollouts::CREATE
                        | super::rollouts::runs::CANCEL
                        | super::rollouts::runs::RUN
                        | super::rollouts::runs::SKIP
                ) && e.code == connectrpc::ErrorCode::PermissionDenied
                    && e.message.as_deref() != Some(super::users::update::SAAS_SELF_ONLY)
                    // An allowMissing role request can fail the license check
                    // after IAM succeeds. Go marks only the IAM refusal.
                    && (!matches!(self.method, super::groups::UPDATE | super::issues::UPDATE)
                        || e.message
                            .as_deref()
                            .is_some_and(|m| m.starts_with("user does not have permission")))
                {
                    payload["severity"] = json!("WARNING");
                }
                payload["status"] = json!({"code":e.code.grpc_code(),"message":e.message});
                if let Some(AuditDetail::PolicyDenial(permission)) = data {
                    payload["severity"] = json!("WARNING");
                    payload["status"]["details"] = json!([{"@type":super::audits::DENIAL,"method":self.method,"requiredPermissions":[permission]}]);
                }
            }
        }
        service.write_audit(claims.workspace_id, payload).await;
    }
}
