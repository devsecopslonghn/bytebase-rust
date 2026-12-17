use super::{AuthService, IdentityProviders, id, validation, write};
use crate::auth::{
    ldap, oauth2, oidc,
    wire::bytebase::v1::{
        TestIdentityProviderRequest, TestIdentityProviderResponse,
        test_identity_provider_request::Context,
    },
};
use crate::store::request::RequestDb;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(in crate::auth) const TEST: &str = "/bytebase.v1.IdentityProviderService/TestIdentityProvider";

fn display(value: &Value) -> String {
    match value {
        Value::Null => "<nil>".into(),
        Value::String(v) => v.clone(),
        Value::Array(v) => format!("[{}]", v.iter().map(display).collect::<Vec<_>>().join(" ")),
        Value::Object(obj) => {
            let mut fields = obj
                .iter()
                .map(|(k, v)| format!("{k}:{}", display(v)))
                .collect::<Vec<_>>();
            fields.sort();
            format!("map[{}]", fields.join(" "))
        }
        _ => value.to_string(),
    }
}
fn provider_error(e: ConnectError) -> ConnectError {
    let message = e.message.as_deref().unwrap_or_default();
    if message.starts_with("failed to create new OAuth2") {
        return ConnectError::internal("failed to new oauth2 identity provider");
    }
    for (prefix, label) in [
        (
            "failed to exchange token: ",
            "failed to exchange access token",
        ),
        ("failed to get user info: ", "failed to get user info"),
    ] {
        if let Some(reason) = message.strip_prefix(prefix) {
            return ConnectError::invalid_argument(format!("{label}, error: {reason}"));
        }
    }
    e
}

impl AuthService {
    pub(in crate::auth) async fn test_provider(
        &self,
        ctx: RequestContext,
        req: TestIdentityProviderRequest,
    ) -> ServiceResult<TestIdentityProviderResponse> {
        validation::provider(
            "bytebase.v1.TestIdentityProviderRequest",
            req.identity_provider.as_option(),
        )?;
        let access = self
            .authorize_projects(&ctx, TEST, "bb.identityProviders.update", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let input = req
            .identity_provider
            .as_option()
            .ok_or_else(|| ConnectError::not_found("identity provider not found"))?;
        let external = self
            .effective_external_url(ws, &RequestDb::new(self.pool.clone(), ctx.deadline()))
            .await?;
        let kind = json!(input.r#type);
        let kind = kind
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| kind.to_string());
        let (variant, secret, fields): (&str, &str, &[&str]) = match kind.as_str() {
            "OAUTH2" => (
                "oauth2Config",
                "clientSecret",
                &[
                    "tokenUrl",
                    "userInfoUrl",
                    "clientId",
                    "skipTlsVerify",
                    "authStyle",
                ],
            ),
            "OIDC" => (
                "oidcConfig",
                "clientSecret",
                &["issuer", "clientId", "skipTlsVerify", "authStyle"],
            ),
            "LDAP" => (
                "ldapConfig",
                "bindPassword",
                &[
                    "host",
                    "port",
                    "bindDn",
                    "securityProtocol",
                    "skipTlsVerify",
                ],
            ),
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "identity provider type {kind} not supported"
                )));
            }
        };
        let request = json!(input);
        let config = &request["config"][variant];
        let prior = if config[secret].as_str().unwrap_or_default().is_empty() {
            let key = id(&input.name).map_err(|e| {
                ConnectError::internal(format!(
                    "failed to find identity provider, error: invalid_argument: {}",
                    e.message.unwrap_or_default()
                ))
            })?;
            let previous=write::lookup(&IdentityProviders::new(self.pool.clone()),ws,key).await?.ok_or_else(||ConnectError::internal(format!("failed to find identity provider, error: not_found: identity provider {:?} not found",input.name)))?;
            // Keep stored credentials bound to their configured destination.
            let saved = json!(previous.config);
            if previous.kind != kind
                || fields
                    .iter()
                    .any(|key| config[*key] != saved[variant][*key])
            {
                return Err(ConnectError::invalid_argument(
                    "supply credentials when changing the provider connection",
                ));
            }
            Some(previous)
        } else {
            None
        };
        let wrapper = write::stored_config(&kind, input, prior.as_ref())?;
        let value = wrapper
            .fields()
            .next()
            .ok_or_else(|| ConnectError::invalid_argument("unexpected provider config value"))?
            .1;
        let selected = value
            .as_message()
            .ok_or_else(|| ConnectError::invalid_argument("unexpected provider config value"))?;
        let (user, claims) = match (kind.as_str(), req.context.as_ref()) {
            ("OAUTH2", Some(Context::Oauth2Context(v))) => {
                oauth2::identity_claims(selected, &external, &v.code)
                    .await
                    .map_err(provider_error)?
            }
            ("OAUTH2", _) => return Err(ConnectError::invalid_argument("missing OAuth2 context")),
            ("OIDC", Some(Context::OidcContext(v))) => {
                oidc::identity_claims(selected, &external, &v.code)
                    .await
                    .map_err(provider_error)?
            }
            ("OIDC", _) => return Err(ConnectError::invalid_argument("missing OIDC context")),
            _ => {
                let credentials = match req.context.as_ref() {
                    Some(Context::LdapContext(v)) => {
                        Some((v.username.as_str(), v.password.as_str()))
                    }
                    _ => None,
                };
                let Some(result) = ldap::test_connection(selected, credentials).await? else {
                    return Ok(Response::new(Default::default()));
                };
                result
            }
        };
        let mut result = TestIdentityProviderResponse::default();
        if let Some(obj) = claims.as_object() {
            for (k, v) in obj {
                result.claims.insert(k.clone(), display(v));
            }
        }
        for (field, value) in [
            ("email", user.identifier),
            ("title", user.name),
            ("phone", user.phone),
        ] {
            if !value.is_empty() {
                result.user_info.insert(field.into(), value);
            }
        }
        if let Some(groups) = user.groups {
            result
                .user_info
                .insert("groups".into(), format!("[{}]", groups.join(" ")));
        }
        Ok(Response::new(result))
    }
}
