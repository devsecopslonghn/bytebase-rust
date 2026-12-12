//! OAuth2 authorization-code exchange. Credentials and provider bodies stay out of logs.
use super::idp_login::UserInfo;
use connectrpc::ConnectError;
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Mapping {
    groups: String,
    pub identifier: String,
    display_name: String,
    phone: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Config {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub token_url: String,
    user_info_url: String,
    pub skip_tls_verify: bool,
    pub auth_style: String,
    pub field_mapping: Mapping,
}

fn escaped(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace("%7E", "~")
        .replace('*', "%2A")
}

pub(super) fn field<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    path_value(value, path)?.as_str()
}

fn path_value<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(value, |current, key| current.as_object()?.get(key))
}

pub(super) struct Token {
    pub access: String,
    pub id: Option<String>,
}

pub(super) async fn exchange(
    client: &Client,
    config: &Config,
    callback: &str,
    code: &str,
) -> Result<Token, ConnectError> {
    let prefix = if config.issuer.is_empty() {
        "failed to exchange access token"
    } else {
        "exchange token"
    };
    let fail = |reason: &str| {
        ConnectError::internal(format!("failed to exchange token: {prefix}: {reason}"))
    };
    let mut fields = vec![
        ("code", code),
        ("grant_type", "authorization_code"),
        ("redirect_uri", callback),
    ];
    let mut request = client.post(&config.token_url);
    if config.auth_style == "IN_HEADER" {
        request = request.basic_auth(
            escaped(&config.client_id),
            Some(escaped(&config.client_secret)),
        );
    } else {
        fields.push(("client_id", &config.client_id));
        fields.push(("client_secret", &config.client_secret));
    }
    let mut response = request
        .form(&fields)
        .send()
        .await
        .map_err(|_| fail("token endpoint unavailable"))?;
    let success = response.status().is_success();
    let form = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            matches!(
                v.split(';').next().unwrap_or("").trim(),
                "text/plain" | "application/x-www-form-urlencoded"
            )
        });
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| fail("cannot read response"))?
    {
        if body.len() + chunk.len() > 1 << 20 {
            return Err(fail("token response too large"));
        }
        body.extend_from_slice(&chunk);
    }
    let data: Value = if form {
        Value::Object(
            form_urlencoded::parse(&body)
                .map(|(k, v)| (k.into_owned(), Value::String(v.into_owned())))
                .collect(),
        )
    } else {
        serde_json::from_slice(&body).map_err(|_| fail("invalid token response"))?
    };
    if let Some(reason) = data["error"].as_str().filter(|s| !s.is_empty()) {
        return Err(fail(match reason {
            "invalid_grant" => "oauth2: \"invalid_grant\"",
            "invalid_client" => "oauth2: \"invalid_client\"",
            _ => "oauth2: token request rejected",
        }));
    }
    if !success {
        return Err(fail("token request rejected"));
    }
    let access = data["access_token"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| fail("oauth2: server response missing access_token"))?;
    Ok(Token {
        access,
        id: data["id_token"].as_str().map(str::to_owned),
    })
}

async fn github_email(client: &Client, token: &str) -> Option<String> {
    let response = client
        .get("https://api.github.com/user/emails")
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .ok()?;
    let emails: Value = serde_json::from_slice(&response.bytes().await.ok()?).ok()?;
    emails
        .as_array()?
        .iter()
        .find(|e| e["primary"] == true && e["verified"] == true)?["email"]
        .as_str()
        .map(str::to_owned)
}

pub(super) async fn authenticate(
    config: &prost_reflect::DynamicMessage,
    external: &str,
    code: &str,
) -> Result<UserInfo, ConnectError> {
    identity_claims(config, external, code)
        .await
        .map(|(user, _)| user)
}

pub(super) async fn identity_claims(
    config: &prost_reflect::DynamicMessage,
    external: &str,
    code: &str,
) -> Result<(UserInfo, Value), ConnectError> {
    let config: Config = serde_json::from_value(
        serde_json::to_value(config)
            .map_err(|_| ConnectError::internal("invalid OAuth2 configuration"))?,
    )
    .map_err(|_| ConnectError::internal("invalid OAuth2 configuration"))?;
    let mapping = &config.field_mapping;
    // Go's map collapses identical empty keys, keeping the last field name.
    for (value, name) in [
        (&mapping.identifier, "fieldMapping.identifier"),
        (&config.user_info_url, "userInfoUrl"),
        (&config.token_url, "tokenUrl"),
        (&config.client_secret, "clientSecret"),
        (&config.client_id, "clientId"),
    ] {
        if value.is_empty() {
            return Err(ConnectError::internal(format!(
                "failed to create new OAuth2 identity provider: the field {name:?} is empty but required"
            )));
        }
    }
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(config.skip_tls_verify)
        .build()
        .map_err(|_| ConnectError::internal("failed to create new OAuth2 identity provider"))?;
    let token = exchange(
        &client,
        &config,
        &format!("{external}/oauth/callback"),
        code,
    )
    .await?;
    let token = token.access;
    let url = Url::parse(&config.user_info_url).map_err(|_| {
        ConnectError::internal("failed to get user info: failed to new http request")
    })?;
    let response = client
        .get(url.clone())
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|_| {
            ConnectError::internal("failed to get user info: failed to get user information")
        })?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(ConnectError::internal(format!(
            "failed to get user info: user info request failed with status {}",
            response.status().as_u16()
        )));
    }
    let body = response.bytes().await.map_err(|_| {
        ConnectError::internal("failed to get user info: failed to read response body")
    })?;
    let mut claims: Value = serde_json::from_slice(&body).map_err(|_| {
        ConnectError::internal("failed to get user info: failed to unmarshal response body")
    })?;
    if !claims.is_object() && !claims.is_null() {
        return Err(ConnectError::internal(
            "failed to get user info: failed to unmarshal response body",
        ));
    }
    let mut identifier = field(&claims, &mapping.identifier)
        .unwrap_or_default()
        .to_owned();
    if identifier.is_empty()
        && mapping.identifier == "email"
        && url.host_str() == Some("api.github.com")
        && url.port().is_none()
        && let Some(email) = github_email(&client, &token).await
    {
        identifier = email;
        claims["email"] = Value::String(identifier.clone());
    }
    Ok((mapped_user(&claims, mapping, identifier, false), claims))
}

pub(super) fn mapped_user(
    claims: &Value,
    mapping: &Mapping,
    identifier: String,
    oidc: bool,
) -> UserInfo {
    let name = field(claims, &mapping.display_name)
        .filter(|s| !mapping.display_name.is_empty() && !s.is_empty())
        .unwrap_or(&identifier)
        .to_owned();
    let phone = field(claims, &mapping.phone)
        .filter(|s| {
            !mapping.phone.is_empty() && phonenumber::parse(None, *s).is_ok_and(|n| n.is_valid())
        })
        .unwrap_or_default()
        .to_owned();
    let groups = (oidc && !mapping.groups.is_empty())
        .then(|| {
            path_value(claims, &mapping.groups)?
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .flat_map(|group| {
                            if group.starts_with('[')
                                && group.ends_with(']')
                                && let Ok(items) = serde_json::from_str::<Vec<String>>(group)
                            {
                                return items;
                            }
                            vec![group.to_owned()]
                        })
                        .collect()
                })
        })
        .flatten();
    UserInfo {
        groups,
        identifier,
        name,
        phone,
    }
}
