//! Browser-facing sign-in information. Only explicitly selected fields can leave the store.
use super::{
    discovery,
    login_policy::{LoginPolicy, Restriction},
    login_workspace::ProvisionSettings,
    service::AuthService,
    session_policy::SessionPolicy,
};
use crate::store::identity_provider::{IdentityProviders, Provider};
use connectrpc::ConnectError;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationInfo {
    pub workspace: String,
    pub restriction: Restriction,
    pub identity_providers: Vec<LoginIdentityProvider>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginIdentityProvider {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub authorization_request: Option<AuthorizationRequest>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationRequest {
    pub endpoint: String,
    pub client_id: String,
    pub scopes: Vec<String>,
}

async fn project(provider: Provider) -> LoginIdentityProvider {
    let mut result = LoginIdentityProvider {
        name: format!("idps/{}", provider.resource_id),
        kind: provider.kind,
        title: provider.title,
        authorization_request: None,
    };
    let Some(wrapper) = provider.config else {
        return result;
    };
    let Some((field, value)) = wrapper.fields().next() else {
        return result;
    };
    let config = value.as_message().expect("pinned provider config");
    let field_value = |name: &str| config.get_field_by_name(name).unwrap().into_owned();
    let string = |name: &str| field_value(name).as_str().unwrap().to_owned();
    let endpoint = match field.name() {
        "oauth2_config" => string("auth_url"),
        "oidc_config" => discovery::endpoint(
            string("issuer"),
            field_value("skip_tls_verify").as_bool().unwrap(),
        )
        .await
        .unwrap_or_default(),
        _ => return result,
    };
    result.authorization_request = Some(AuthorizationRequest {
        endpoint,
        client_id: string("client_id"),
        scopes: field_value("scopes")
            .as_list()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
    });
    result
}

impl AuthService {
    pub async fn authentication_info(
        &self,
        name: &str,
    ) -> Result<AuthenticationInfo, ConnectError> {
        let (_, workspace) = self.authentication_workspace(Some(name)).await?;
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let restriction = LoginPolicy::new(session, self.saas)
            .restriction(&workspace, &ProvisionSettings::from_env().email_config)
            .await?;
        let providers = IdentityProviders::new(self.pool.clone())
            .login_providers(&workspace, self.saas)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        let mut identity_providers = Vec::with_capacity(providers.len());
        for provider in providers {
            identity_providers.push(project(provider).await);
        }
        Ok(AuthenticationInfo {
            workspace: if workspace.is_empty() {
                String::new()
            } else {
                format!("workspaces/{workspace}")
            },
            restriction,
            identity_providers,
        })
    }
}
