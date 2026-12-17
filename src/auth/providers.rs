//! Workspace administrator views. Only named public fields leave the store.
mod connection;
mod write;
use super::{
    discovery,
    service::AuthService,
    validation,
    wire::bytebase::v1::{
        GetIdentityProviderRequest, IdentityProvider, ListIdentityProvidersRequest,
        ListIdentityProvidersResponse,
    },
};
use crate::store::identity_provider::{IdentityProviders, Provider};
pub(super) use connection::TEST;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
pub(super) use write::{CREATE, DELETE, UPDATE};

pub(super) const GET: &str = "/bytebase.v1.IdentityProviderService/GetIdentityProvider";
pub(super) const LIST: &str = "/bytebase.v1.IdentityProviderService/ListIdentityProviders";

fn select(config: &Value, fields: &[&str]) -> Value {
    let mut value = json!({});
    for field in fields {
        if let Some(v) = config.get(field) {
            value[*field] = v.clone();
        }
    }
    value
}
async fn project(provider: Provider) -> Result<IdentityProvider, ConnectError> {
    let mut result = json!({"name":format!("idps/{}",provider.resource_id),"title":provider.title,"domain":provider.domain,"type":provider.kind});
    if let Some(wrapper) = provider.config {
        let (key, fields): (&str, &[&str]) = match provider.kind.as_str() {
            "OAUTH2" => (
                "oauth2Config",
                &[
                    "authUrl",
                    "tokenUrl",
                    "userInfoUrl",
                    "clientId",
                    "scopes",
                    "skipTlsVerify",
                    "authStyle",
                ],
            ),
            "OIDC" => (
                "oidcConfig",
                &["issuer", "clientId", "scopes", "skipTlsVerify", "authStyle"],
            ),
            "LDAP" => (
                "ldapConfig",
                &[
                    "host",
                    "port",
                    "skipTlsVerify",
                    "bindDn",
                    "baseDn",
                    "userFilter",
                    "securityProtocol",
                ],
            ),
            _ => return Err(ConnectError::internal("unexpected identity provider type")),
        };
        let config = json!(wrapper);
        let selected = &config[key];
        let mut public = select(selected, fields);
        public["fieldMapping"] = select(
            &selected["fieldMapping"],
            &["identifier", "displayName", "phone", "groups"],
        );
        if key == "oidcConfig"
            && let Some(issuer) = selected["issuer"].as_str()
            && let Some(endpoint) = discovery::endpoint(
                issuer.to_owned(),
                selected["skipTlsVerify"].as_bool().unwrap_or_default(),
            )
            .await
        {
            public["authEndpoint"] = json!(endpoint);
        }
        result["config"] = json!({(key):public});
    }
    serde_json::from_value(result)
        .map_err(|_| ConnectError::internal("failed to convert identity provider"))
}

fn id(name: &str) -> Result<&str, ConnectError> {
    if name.split('/').count() != 2 {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    name.strip_prefix("idps/")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid prefix \"idps/\" in request {name:?}"))
        })
}
impl AuthService {
    pub(super) async fn get_provider(
        &self,
        ctx: RequestContext,
        req: GetIdentityProviderRequest,
    ) -> ServiceResult<IdentityProvider> {
        let access = self
            .authorize_projects(&ctx, GET, "bb.identityProviders.get", &[])
            .await?;
        let mut providers = IdentityProviders::new(self.pool.clone())
            .list(Some(&access.claims.workspace_id), Some(id(&req.name)?))
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        let provider = providers.pop().ok_or_else(|| {
            ConnectError::not_found(format!("identity provider {:?} not found", req.name))
        })?;
        project(provider).await.map(Response::new)
    }
    pub(super) async fn list_providers(
        &self,
        ctx: RequestContext,
        req: ListIdentityProvidersRequest,
    ) -> ServiceResult<ListIdentityProvidersResponse> {
        validation::workspace_parent(&req.parent)?;
        let access = self
            .authorize_projects(&ctx, LIST, "bb.identityProviders.list", &[req.parent])
            .await?;
        let providers = IdentityProviders::new(self.pool.clone())
            .list(Some(&access.claims.workspace_id), None)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        let mut identity_providers = Vec::with_capacity(providers.len());
        for provider in providers {
            identity_providers.push(project(provider).await?)
        }
        Ok(Response::new(ListIdentityProvidersResponse {
            identity_providers,
            ..Default::default()
        }))
    }
}
