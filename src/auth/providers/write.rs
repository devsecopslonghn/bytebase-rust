use super::{AuthService, IdentityProvider, IdentityProviders, Provider, id, project, validation};
use crate::auth::{
    permissions,
    principal::PrincipalResolver,
    project_create::{ProjectAudit, valid_resource_id},
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{
        CreateIdentityProviderRequest, DeleteIdentityProviderRequest, IdentityProviderType,
        UpdateIdentityProviderRequest,
    },
};
use crate::store::{identity_provider::Patch, metadata_json, request::RequestDb};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::Instant;

pub(in crate::auth) const CREATE: &str =
    "/bytebase.v1.IdentityProviderService/CreateIdentityProvider";
pub(in crate::auth) const UPDATE: &str =
    "/bytebase.v1.IdentityProviderService/UpdateIdentityProvider";
pub(in crate::auth) const DELETE: &str =
    "/bytebase.v1.IdentityProviderService/DeleteIdentityProvider";

fn safe_request(mut req: Value) -> Value {
    if let Some(config) = req
        .pointer_mut("/identityProvider/config")
        .and_then(Value::as_object_mut)
    {
        for item in config.values_mut().filter_map(Value::as_object_mut) {
            item.remove("clientSecret");
            item.remove("bindPassword");
        }
    }
    req
}

fn domain(input: &IdentityProvider) -> Result<String, ConnectError> {
    if input.domain.to_lowercase() != input.domain {
        return Err(ConnectError::invalid_argument(
            "domain name must use lower-case",
        ));
    }
    Ok(input.domain.clone())
}

pub(super) fn stored_config(
    kind: &str,
    input: &IdentityProvider,
    prior: Option<&Provider>,
) -> Result<prost_reflect::DynamicMessage, ConnectError> {
    let (variant, secret) = match kind {
        "OAUTH2" => ("oauth2Config", "clientSecret"),
        "OIDC" => ("oidcConfig", "clientSecret"),
        "LDAP" => ("ldapConfig", "bindPassword"),
        _ => {
            return Err(ConnectError::invalid_argument(format!(
                "unexpected provider type {kind}"
            )));
        }
    };
    let mut config = json!(input).get("config").cloned().unwrap_or_default();
    let selected = config
        .get_mut(variant)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| ConnectError::invalid_argument("unexpected provider config value"))?;
    selected.remove("authEndpoint");
    selected.entry("fieldMapping").or_insert_with(|| json!({}));
    if !selected.contains_key(secret)
        && let Some(old) = prior.and_then(|p| p.config.as_ref())
        && let Some(value) = json!(old)[variant].get(secret)
    {
        selected.insert(secret.into(), value.clone());
    }
    metadata_json::decode("bytebase.store.IdentityProviderConfig", &config.to_string())
        .map_err(|_| ConnectError::invalid_argument("unexpected provider config value"))
}

pub(super) async fn lookup(
    store: &IdentityProviders,
    ws: &str,
    key: &str,
) -> Result<Option<Provider>, ConnectError> {
    Ok(store
        .list(Some(ws), Some(key))
        .await
        .map_err(|e| ConnectError::internal(e.to_string()))?
        .pop())
}

fn missing(name: &str) -> ConnectError {
    ConnectError::not_found(format!("identity provider {name:?} not found"))
}

impl AuthService {
    async fn licensed_provider(
        &self,
        ctx: &RequestContext,
        ws: &str,
        input: &IdentityProvider,
    ) -> Result<(), ConnectError> {
        let (feature, level) = if input.r#type == IdentityProviderType::OAUTH2
            && matches!(input.domain.as_str(), "google.com" | "github.com")
        {
            ("FEATURE_GOOGLE_AND_GITHUB_SSO", "TEAM")
        } else {
            ("FEATURE_ENTERPRISE_SSO", "ENTERPRISE")
        };
        let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await;
        if !plan.feature_enabled(feature) {
            return Err(ConnectError::permission_denied(format!(
                "feature {feature} is a {level} feature, please upgrade to access it"
            )));
        }
        Ok(())
    }

    async fn insert_provider(
        &self,
        ctx: &RequestContext,
        ws: &str,
        key: &str,
        input: &IdentityProvider,
        validate_only: bool,
    ) -> Result<IdentityProvider, ConnectError> {
        self.effective_external_url(ws, &RequestDb::new(self.pool.clone(), ctx.deadline()))
            .await?;
        if !valid_resource_id(key) {
            return Err(ConnectError::invalid_argument(format!(
                "invalid identity provider ID {key}"
            )));
        }
        let domain = domain(input)?;
        let kind = json!(input.r#type);
        let kind = kind
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| kind.to_string());
        let config = stored_config(&kind, input, None)?;
        let provider = Provider {
            workspace: ws.to_owned(),
            resource_id: key.to_owned(),
            title: input.title.clone(),
            domain,
            kind,
            config: Some(config),
        };
        if validate_only {
            return project(provider).await;
        }
        let created = IdentityProviders::new(self.pool.clone())
            .create(provider)
            .await
            .map_err(|e| {
                if e.to_string().contains("duplicate key") {
                    ConnectError::already_exists(format!(
                        "identity provider ID {key:?} already exists"
                    ))
                } else {
                    ConnectError::internal(format!("failed to create identity provider: {e}"))
                }
            })?;
        project(created).await
    }
    pub(in crate::auth) async fn create_provider(
        &self,
        ctx: RequestContext,
        req: CreateIdentityProviderRequest,
    ) -> ServiceResult<IdentityProvider> {
        validation::provider(
            "bytebase.v1.CreateIdentityProviderRequest",
            req.identity_provider.as_option(),
        )?;
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, CREATE, "bb.identityProviders.create", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let result = async {
            let input = req
                .identity_provider
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("identity provider must be set"))?;
            self.licensed_provider(&ctx, ws, input).await?;
            self.insert_provider(
                &ctx,
                ws,
                &req.identity_provider_id,
                input,
                req.validate_only,
            )
            .await
        }
        .await;
        if req.validate_only && result.is_ok() {
            return result.map(Response::new);
        }
        ProjectAudit {
            started,
            method: CREATE,
            parent: format!("workspaces/{ws}"),
            resource: req.identity_provider.name.clone(),
            request: safe_request(json!(req)),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
    pub(in crate::auth) async fn update_provider(
        &self,
        ctx: RequestContext,
        req: UpdateIdentityProviderRequest,
    ) -> ServiceResult<IdentityProvider> {
        validation::provider(
            "bytebase.v1.UpdateIdentityProviderRequest",
            req.identity_provider.as_option(),
        )?;
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, UPDATE, "bb.identityProviders.update", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        if req.allow_missing
            && !PrincipalResolver::new(self.pool.clone())
                .check_workspace_permission(
                    ws,
                    &access.user,
                    self.saas,
                    "bb.identityProviders.create",
                )
                .await
                .map_err(|e| ConnectError::internal(e.to_string()))?
        {
            return Err(permissions::denied_detail(
                ConnectError::permission_denied(
                    "permission denied: allow_missing=true requires both bb.identityProviders.update and bb.identityProviders.create, extra []",
                ),
                UPDATE,
                &["bb.identityProviders.update", "bb.identityProviders.create"],
                &[],
            ));
        }
        let result = async {
            let input = req
                .identity_provider
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("identity provider must be set"))?;
            let mask = req
                .update_mask
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("update_mask must be set"))?;
            self.licensed_provider(&ctx, ws, input).await?;
            let key = id(&input.name)?;
            let store = IdentityProviders::new(self.pool.clone());
            let Some(current) = lookup(&store, ws, key).await? else {
                if req.allow_missing {
                    return self.insert_provider(&ctx, ws, key, input, false).await;
                }
                return Err(missing(&input.name));
            };
            let mut patch = Patch::default();
            for field in &mask.paths {
                match field.as_str() {
                    "title" => patch.title = Some(input.title.clone()),
                    "domain" => patch.domain = Some(domain(input)?),
                    "config" if input.config.as_option().is_some() => {
                        patch.config = Some(stored_config(&current.kind, input, Some(&current))?)
                    }
                    _ => {}
                }
            }
            let saved = store
                .update_in_workspace(ws, key, patch)
                .await
                .map_err(|e| ConnectError::internal(e.to_string()))?;
            project(saved).await
        }
        .await;
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("workspaces/{ws}"),
            resource: req.identity_provider.name.clone(),
            request: safe_request(json!(req)),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
    pub(in crate::auth) async fn delete_provider(
        &self,
        ctx: RequestContext,
        req: DeleteIdentityProviderRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let access = self
            .authorize_projects(&ctx, DELETE, "bb.identityProviders.delete", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let result = async {
            let key = id(&req.name)?;
            let store = IdentityProviders::new(self.pool.clone());
            lookup(&store, ws, key)
                .await?
                .ok_or_else(|| missing(&req.name))?;
            store
                .delete_in_workspace(ws, key)
                .await
                .map_err(|e| ConnectError::internal(e.to_string()))?;
            Ok(Empty::default())
        }
        .await;
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("workspaces/{ws}"),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}
