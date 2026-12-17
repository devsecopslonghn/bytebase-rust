//! Login performs fresh discovery. The public login-page cache lacks signing metadata.
use super::{
    idp_login::UserInfo,
    oauth2::{self, Config},
    oidc_signature::Signed,
    session_policy::now_seconds,
};
use connectrpc::ConnectError;
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

#[derive(Deserialize, Default)]
#[serde(default)]
struct Discovery {
    issuer: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: String,
    id_token_signing_alg_values_supported: Vec<String>,
}

async fn read(response: reqwest::Response) -> Option<Vec<u8>> {
    if response.status() != 200 {
        return None;
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 1 << 20 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(bytes)
}

async fn get<T: serde::de::DeserializeOwned>(client: &Client, url: &str) -> Option<T> {
    let bytes = read(client.get(url).send().await.ok()?).await?;
    serde_json::from_slice(&bytes).ok()
}

fn check_claims(claims: &Value, issuer: &str, client: &str, now: f64) -> Result<(), String> {
    let actual = claims["iss"].as_str().unwrap_or_default();
    if actual != issuer
        && !(issuer == "https://accounts.google.com" && actual == "accounts.google.com")
    {
        return Err(format!(
            "oidc: id token issued by a different provider, expected {issuer:?} got {actual:?}"
        ));
    }
    let audience = match &claims["aud"] {
        Value::String(s) => vec![s.as_str()],
        Value::Array(values) => values
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
            .ok_or("oidc: invalid audience")?,
        _ => vec![],
    };
    if !audience.contains(&client) {
        return Err(format!(
            "oidc: expected audience {client:?} got [{}]",
            audience
                .iter()
                .map(|v| format!("{v:?}"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    if claims["exp"].as_f64().is_none_or(|v| v.trunc() < now) {
        return Err("oidc: token is expired".into());
    }
    if !claims["nbf"].is_null()
        && claims["nbf"]
            .as_f64()
            .is_none_or(|v| v.trunc() > now + 60.0)
    {
        return Err("oidc: token is not yet valid".into());
    }
    if claims["sub"].as_str().is_none_or(str::is_empty) {
        return Err("oidc: missing subject".into());
    }
    // Login passes an empty expected nonce in auth_service_idp.go.
    Ok(())
}

async fn userinfo(
    client: &Client,
    discovery: &Discovery,
    token: &str,
    keys: &[Value],
    algs: &[String],
) -> Option<Value> {
    let url = &discovery.userinfo_endpoint;
    if url.is_empty() {
        return None;
    }
    let response = client.get(url).bearer_auth(token).send().await.ok()?;
    let signed = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/jwt")
        });
    let bytes = read(response).await?;
    if signed {
        let signed = Signed::parse(std::str::from_utf8(&bytes).ok()?, algs).ok()?;
        if let Ok(claims) = signed.verified_claims(keys) {
            return Some(claims);
        }
        // The issuer may have rotated keys between signing the two responses.
        let refreshed: Value = get(client, &discovery.jwks_uri).await?;
        signed.verified_claims(refreshed["keys"].as_array()?).ok()
    } else {
        serde_json::from_slice(&bytes).ok()
    }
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
    let invalid = || ConnectError::internal("invalid OIDC configuration");
    let mut config: Config =
        serde_json::from_value(serde_json::to_value(config).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    let create = |e: &str| {
        ConnectError::internal(format!("failed to create new OIDC identity provider: {e}"))
    };
    for (v, name) in [
        (&config.field_mapping.identifier, "fieldMapping.identifier"),
        (&config.client_secret, "clientSecret"),
        (&config.client_id, "clientId"),
        (&config.issuer, "issuer"),
    ] {
        if v.is_empty() {
            return Err(create(&format!("the field {name:?} is empty but required")));
        }
    }
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(config.skip_tls_verify)
        .build()
        .map_err(|_| invalid())?;
    let url = format!(
        "{}/.well-known/openid-configuration",
        config.issuer.trim_end_matches('/')
    );
    let discovery: Discovery = get(&client, &url)
        .await
        .ok_or_else(|| create("create new provider: discovery unavailable"))?;
    if discovery.issuer != config.issuer {
        return Err(create(&format!(
            "create new provider: oidc: issuer did not match the issuer returned by provider, expected {:?} got {:?}",
            config.issuer, discovery.issuer
        )));
    }
    let mut algs = discovery.id_token_signing_alg_values_supported.clone();
    algs.retain(|alg| {
        matches!(
            alg.as_str(),
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512"
        )
    });
    if algs.is_empty() {
        algs.push("RS256".into());
    }
    config.token_url.clone_from(&discovery.token_endpoint);
    let token =
        oauth2::exchange(&client, &config, &format!("{external}/oidc/callback"), code).await?;
    let raw = token.id.ok_or_else(|| {
        ConnectError::internal(r#"failed to get user info: missing "id_token" from the issuer's authorization response"#)
    })?;
    let fail = |reason: String| {
        ConnectError::internal(format!(
            "failed to get user info: verify raw ID Token: {reason}"
        ))
    };
    let signed = Signed::parse(&raw, &algs).map_err(fail)?;
    let jwks: Value = get(&client, &discovery.jwks_uri)
        .await
        .ok_or_else(|| fail("failed to fetch keys".into()))?;
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| fail("invalid key set".into()))?;
    let mut claims = signed.verified_claims(keys).map_err(fail)?;
    check_claims(&claims, &config.issuer, &config.client_id, now_seconds()).map_err(fail)?;
    let extra = userinfo(&client, &discovery, &token.access, keys, &algs).await;
    merge_userinfo(&mut claims, extra);
    let mapping = &config.field_mapping;
    let identifier = oauth2::field(&claims, &mapping.identifier)
        .unwrap_or_default()
        .to_owned();
    Ok((
        oauth2::mapped_user(&claims, mapping, identifier, true),
        claims,
    ))
}

// OIDC Core 5.3.2 requires an exact subject match before using UserInfo claims.
fn merge_userinfo(claims: &mut Value, extra: Option<Value>) {
    if let Some(Value::Object(extra)) = extra
        && claims["sub"].as_str().is_some_and(|s| !s.is_empty())
        && extra.get("sub") == claims.get("sub")
        && let Some(base) = claims.as_object_mut()
    {
        base.extend(extra);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn subject_binding() {
        let mut claims = json!({"sub":"one","email":"original"});
        for bad in [
            json!({"email":"missing"}),
            json!({"sub":"two","email":"other"}),
        ] {
            merge_userinfo(&mut claims, Some(bad));
            assert_eq!(claims["email"], "original");
        }
        merge_userinfo(&mut claims, Some(json!({"sub":"one","email":"new"})));
        assert_eq!(claims["email"], "new");
    }

    #[test]
    fn required_claims() {
        let claims = json!({"iss":"i","sub":"s","aud":["c","b"],"exp":110,"nbf":160});
        assert!(check_claims(&claims, "i", "c", 100.0).is_ok());
        for key in ["iss", "sub", "aud", "exp"] {
            let mut invalid = claims.clone();
            invalid.as_object_mut().unwrap().remove(key);
            assert!(check_claims(&invalid, "i", "c", 100.0).is_err());
        }
        assert!(check_claims(&claims, "i", "c", 99.0).is_err());
        assert!(check_claims(&claims, "i", "c", 110.1).is_err());
    }
}
