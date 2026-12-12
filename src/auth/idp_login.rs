//! External login resolves the provider before it knows the user's workspace.
use super::{
    login_policy::LoginPolicy,
    login_workspace::{LoginWorkspaceResolver, ProvisionSettings},
    password_credentials::{Onboarding, lowercase_email, valid_email},
    principal::{Principal, PrincipalResolver},
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{LoginRequest, identity_provider_context::Context},
};
use crate::store::{identity_provider::Provider, workspaces::WorkspaceStore};
use connectrpc::ConnectError;

pub(super) struct UserInfo {
    pub identifier: String,
    pub name: String,
    pub phone: String,
    pub groups: Option<Vec<String>>,
}

pub(super) fn deployment_url() -> Result<Option<String>, String> {
    let raw = std::env::var("BYTEBASE_EXTERNAL_URL").unwrap_or_default();
    if raw.is_empty() {
        return Ok(None);
    }
    let text = raw.trim();
    let url = reqwest::Url::parse(text).map_err(|_| "malformed BYTEBASE_EXTERNAL_URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "BYTEBASE_EXTERNAL_URL must be an HTTP(S) URL without userinfo, query or fragment"
                .into(),
        );
    }
    Ok(Some(url.as_str().trim_end_matches('/').to_owned()))
}

fn domain(raw: &str) -> Option<&str> {
    for part in raw.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.') {
        for candidate in part.split("..") {
            let candidate = candidate.trim_matches('.');
            if let Some((_, rest)) = candidate.split_once('.') {
                return Some(if rest.contains('.') { rest } else { candidate });
            }
        }
    }
    None
}

impl AuthService {
    async fn guard_seats(&self, workspace: &str) -> Result<(), ConnectError> {
        let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .effective(workspace, now_seconds())
            .await;
        let limit = plan.user_limit();
        let count = PrincipalResolver::new(self.pool.clone())
            .count_iam_users(workspace, self.saas)
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to count users in IAM policy: {e}"))
            })?;
        if count >= limit {
            return Err(ConnectError::resource_exhausted(format!(
                "workspace has {count} users, reaching the limit of {limit}"
            )));
        }
        Ok(())
    }

    pub(super) async fn authenticate_provider(
        &self,
        input: &LoginRequest,
        settings: &ProvisionSettings,
    ) -> Result<Principal, ConnectError> {
        // Never use local credentials for a provider request, even with a password.
        let name = &input.idp_name;
        let mut parts = name.split('/');
        let (Some(prefix), Some(id), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(ConnectError::invalid_argument(format!(
                "failed to get identity provider ID: invalid request {name:?}"
            )));
        };
        if prefix != "idps" || id.is_empty() {
            return Err(ConnectError::invalid_argument(format!(
                "failed to get identity provider ID: invalid prefix \"idps/\" in request {name:?}"
            )));
        }
        let provider = crate::store::identity_provider::IdentityProviders::new(self.pool.clone())
            .by_id(id)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get identity provider: {e}")))?
            .ok_or_else(|| ConnectError::not_found("identity provider not found"))?;
        let external = if let Some(url) = &self.external_url {
            url.to_string()
        } else {
            let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
            let profile = LoginPolicy::new(session, self.saas)
                .profile(&provider.workspace)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to get workspace setting: {e}"))
                })?;
            profile
                .get_field_by_name("external_url")
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        };
        if external.is_empty() {
            return Err(ConnectError::failed_precondition(
                "external URL isn't setup yet, see https://docs.bytebase.com/get-started/self-host/external-url",
            ));
        }
        let info = match (provider.kind.as_str(), input.idp_context.context.as_ref()) {
            ("OAUTH2", Some(Context::Oauth2Context(ctx))) => {
                let config = provider
                    .config
                    .as_ref()
                    .and_then(|v| v.fields().next())
                    .and_then(|(_, v)| v.as_message())
                    .ok_or_else(|| ConnectError::internal("invalid OAuth2 configuration"))?;
                super::oauth2::authenticate(config, &external, &ctx.code).await?
            }
            ("OAUTH2", _) => return Err(ConnectError::invalid_argument("missing OAuth2 context")),
            ("OIDC", Some(Context::OidcContext(ctx))) => {
                let config = provider
                    .config
                    .as_ref()
                    .and_then(|v| v.fields().next())
                    .and_then(|(_, v)| v.as_message())
                    .ok_or_else(|| ConnectError::internal("invalid OIDC configuration"))?;
                super::oidc::authenticate(config, &external, &ctx.code).await?
            }
            ("LDAP", _) => {
                return Err(ConnectError::unimplemented(
                    "external identity provider login is unavailable",
                ));
            }
            ("OIDC", _) => return Err(ConnectError::invalid_argument("missing OIDC context")),
            (kind, _) => {
                return Err(ConnectError::invalid_argument(format!(
                    "identity provider type {kind} not supported"
                )));
            }
        };
        self.provider_user(&provider, info, settings).await
    }

    async fn provider_user(
        &self,
        provider: &Provider,
        info: UserInfo,
        settings: &ProvisionSettings,
    ) -> Result<Principal, ConnectError> {
        if info.identifier.is_empty() {
            return Err(ConnectError::invalid_argument(format!(
                "missing identifier in user info from identity provider {:?}",
                provider.title
            )));
        }
        let mut email = lowercase_email(&info.identifier);
        if !valid_email(&email) {
            let domain = domain(&provider.domain).ok_or_else(|| {
                ConnectError::invalid_argument(format!(
                    "invalid email {:?}: invalid email address",
                    info.identifier
                ))
            })?;
            email = format!("{email}@{}", domain.to_ascii_lowercase());
        }
        let principals = PrincipalResolver::new(self.pool.clone());
        let resolver = LoginWorkspaceResolver::new(self.pool.clone(), self.saas);
        let mut workspace = provider.workspace.clone();
        let existing = principals.user(&email).await.map_err(|e| {
            ConnectError::internal(format!("failed to list users by email {email}: {e}"))
        })?;
        let user = if let Some(user) = existing {
            if workspace.is_empty() {
                workspace = resolver.resolve(&user, "").await.unwrap_or_default();
            }
            user
        } else {
            if !workspace.is_empty() {
                let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
                LoginPolicy::new(session.clone(), self.saas)
                    .validate_email(&email, &workspace)
                    .await?;
                let (feature, minimum) = if provider.kind == "OAUTH2"
                    && matches!(provider.domain.as_str(), "github.com" | "google.com")
                {
                    ("FEATURE_GOOGLE_AND_GITHUB_SSO", "TEAM")
                } else {
                    ("FEATURE_ENTERPRISE_SSO", "ENTERPRISE")
                };
                if !session
                    .effective(&workspace, now_seconds())
                    .await
                    .feature_enabled(feature)
                {
                    return Err(ConnectError::permission_denied(format!(
                        "feature {feature} is a {minimum} feature, please upgrade to access it"
                    )));
                }
                self.guard_seats(&workspace).await?;
            }
            self.create_login_user(email.clone(), info.name, info.phone, Onboarding::Provider)
                .await?
        };
        if workspace.is_empty() {
            workspace = resolver
                .create_default(&email, settings, "Default Workspace")
                .await
                .map_err(ConnectError::internal)?;
        } else {
            let store = WorkspaceStore::new(self.pool.clone());
            let found = store
                .find(Some(&workspace), &email, !self.saas)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to check workspace membership: {e}"))
                })?;
            if found.is_none() {
                store
                    .grant_workspace_member(&workspace, &email)
                    .await
                    .map_err(|e| {
                        ConnectError::internal(format!("failed to add user to workspace: {e}"))
                    })?;
            }
        }
        let user = if user.deleted {
            self.guard_seats(&workspace).await?;
            principals
                .reactivate(&user)
                .await
                .map_err(|e| ConnectError::internal(format!("failed to undelete user: {e}")))?
        } else {
            user
        };
        if let Some(groups) = info.groups {
            super::idp_groups::sync(self.pool.clone(), &workspace, &user.email, &groups)
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to sync user groups: internal: {e}"))
                })?;
        }
        Ok(user)
    }
}
