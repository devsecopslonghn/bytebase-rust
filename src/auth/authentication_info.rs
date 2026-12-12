//! Browser-facing sign-in information. Only explicitly selected fields can leave the store.
use super::wire::bytebase::v1::{
    AuthenticationInfo, AuthorizationRequest, IdentityProviderType, LoginIdentityProvider,
    Restriction, workspace_profile_setting::PasswordRestriction,
};
use super::{
    discovery, login_policy::LoginPolicy, login_workspace::ProvisionSettings, service::AuthService,
    session_policy::SessionPolicy,
};
use crate::store::identity_provider::{IdentityProviders, Provider};
use buffa::Enumeration;
use connectrpc::ConnectError;

pub const INFO_PATH: &str = "/bytebase.v1.AuthService/GetAuthenticationInfo";

async fn project(provider: Provider) -> LoginIdentityProvider {
    let mut result = LoginIdentityProvider {
        name: format!("idps/{}", provider.resource_id),
        r#type: IdentityProviderType::from_proto_name(&provider.kind)
            .unwrap_or_default()
            .into(),
        title: provider.title,
        ..Default::default()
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
    result.authorization_request = AuthorizationRequest {
        endpoint,
        client_id: string("client_id"),
        scopes: field_value("scopes")
            .as_list()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
        ..Default::default()
    }
    .into();
    result
}

impl AuthService {
    pub(super) async fn authentication_info(
        &self,
        name: &str,
    ) -> Result<AuthenticationInfo, ConnectError> {
        let (_, workspace) = self.authentication_workspace(Some(name)).await?;
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let restriction = LoginPolicy::new(session, self.saas)
            .restriction(&workspace, &ProvisionSettings::from_env().email_config)
            .await?;
        // Store and API password restrictions have the same seven protobuf fields.
        let password_restriction = restriction
            .password_restriction
            .as_ref()
            .map(|password| {
                let bytes = prost_reflect::prost::Message::encode_to_vec(password);
                <PasswordRestriction as buffa::Message>::decode_from_slice(&bytes)
                    .map_err(|_| ConnectError::internal("invalid password restriction"))
            })
            .transpose()?;
        let restriction = Restriction {
            disallow_signup: restriction.disallow_signup,
            disallow_password_signin: restriction.disallow_password_signin,
            allow_email_code_signin: restriction.allow_email_code_signin,
            password_reset_enabled: restriction.password_reset_enabled,
            password_restriction: password_restriction.into(),
            ..Default::default()
        };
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
            restriction: restriction.into(),
            identity_providers,
            ..Default::default()
        })
    }
}
