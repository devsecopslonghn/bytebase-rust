use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt;

pub const ACCESS_AUDIENCE: &str = "bb.user.access";
pub const MFA_AUDIENCE: &str = "bb.user.mfa-temp";
pub const LEGACY_MCP_AUDIENCE: &str = "bb.oauth2.access";
pub const MCP_TOKEN_USE: &str = "mcp";

// Go RawURLEncoding accepts nonzero trailing bits but rejects padding.
const B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    Invalid,
    Expired,
    Mcp,
    AccessAudience(Vec<String>),
    Audience,
}
impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "failed to parse claim",
            Self::Expired => "access token expired",
            Self::Mcp => "MCP tokens are only accepted at /mcp; use a service account for the API",
            Self::AccessAudience(aud) => {
                let values=aud.iter().map(|v|format!("{v:?}")).collect::<Vec<_>>().join(" ");
                return write!(f,"invalid access token, audience mismatch, got [{values}], expected {ACCESS_AUDIENCE:?}");
            }
            Self::Audience => "invalid MFA temp token, audience mismatch",
        })
    }
}
impl std::error::Error for TokenError {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Actor {
    pub iss: String,
    pub sub: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedClaims {
    pub subject: String,
    pub workspace_id: String,
    pub audience: Vec<String>,
    pub token_use: String,
    pub login_method: String,
    pub actor: Option<Actor>,
    pub expires_at: Option<f64>,
    pub not_before: Option<f64>,
}

pub enum TokenKind<'a> {
    Web,
    Api,
    Mfa {
        login_method: &'a str,
    },
    Workload {
        actor: &'a Actor,
    },
    OAuth2 {
        client_id: &'a str,
        audience: &'a str,
        scope: &'a str,
    },
}

/// `now` and `duration` are seconds; callers supply their clock. API/workload live one hour.
pub fn mint(
    subject: &str,
    workspace: &str,
    secret: &[u8],
    now: i64,
    duration: i64,
    kind: TokenKind<'_>,
) -> Result<String, TokenError> {
    let duration = if matches!(kind, TokenKind::Api | TokenKind::Workload { .. }) {
        3600
    } else {
        duration
    };
    let exp = now.checked_add(duration).ok_or(TokenError::Invalid)?;
    let mut claims =
        json!({"iss":"bytebase", "sub":subject,"aud":[ACCESS_AUDIENCE],"iat":now,"exp":exp});
    if !workspace.is_empty() {
        claims["workspace_id"] = json!(workspace);
    }
    match kind {
        TokenKind::Web | TokenKind::Api => {}
        TokenKind::Mfa { login_method } => {
            claims.as_object_mut().unwrap().remove("workspace_id");
            claims["aud"] = json!([MFA_AUDIENCE]);
            if !login_method.is_empty() {
                claims["login_method"] = json!(login_method);
            }
        }
        TokenKind::Workload { actor } => claims["act"] = json!(actor),
        TokenKind::OAuth2 {
            client_id,
            audience,
            scope,
        } => {
            claims["aud"] = json!([audience]);
            claims["token_use"] = json!(MCP_TOKEN_USE);
            if !client_id.is_empty() {
                claims["client_id"] = json!(client_id);
            }
            if !scope.is_empty() {
                claims["scope"] = json!(scope);
            }
        }
    }
    // Go's RegisteredClaims omits an empty subject.
    if subject.is_empty() {
        claims.as_object_mut().unwrap().remove("sub");
    }
    let header = B64.encode(br#"{"alg":"HS256","kid":"v1","typ":"JWT"}"#);
    let payload = B64.encode(serde_json::to_vec(&claims).map_err(|_| TokenError::Invalid)?);
    let signed = format!("{header}.{payload}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let signature = B64.encode(hmac::sign(&key, signed.as_bytes()).as_ref());
    Ok(format!("{signed}.{signature}"))
}

/// Like Go ExtractClaimsFromExpiredToken: signature checked; time, audience and kid are not admission checks here.
pub fn extract_for_refresh(token: &str, secret: &[u8]) -> Result<VerifiedClaims, TokenError> {
    decode(token, secret, false)
}

/// Verifies an MFA credential, including expiry/nbf, v1 kid and audience, without resolving a user.
pub fn verify_mfa(token: &str, secret: &[u8], now: f64) -> Result<(String, String), TokenError> {
    if !now.is_finite() {
        return Err(TokenError::Invalid);
    }
    let claims = decode(token, secret, true)?;
    if claims.expires_at.is_some_and(|exp| now >= exp) {
        return Err(TokenError::Invalid);
    }
    if claims.not_before.is_some_and(|nbf| now < nbf) {
        return Err(TokenError::Invalid);
    }
    if !claims.audience.iter().any(|aud| aud == MFA_AUDIENCE) {
        return Err(TokenError::Audience);
    }
    Ok((claims.subject, claims.login_method))
}

/// Verifies token admission to the general API. Live account/membership checks remain mandatory.
pub fn verify_for_general_api(
    token: &str,
    secret: &[u8],
    now: f64,
) -> Result<VerifiedClaims, TokenError> {
    if !now.is_finite() {
        return Err(TokenError::Invalid);
    }
    let claims = decode(token, secret, true)?;
    if claims.expires_at.is_some_and(|exp| now >= exp) {
        return Err(TokenError::Expired);
    }
    if claims.not_before.is_some_and(|nbf| now < nbf) {
        return Err(TokenError::Invalid);
    }
    if claims.token_use == MCP_TOKEN_USE
        || claims.audience.iter().any(|aud| aud == LEGACY_MCP_AUDIENCE)
    {
        return Err(TokenError::Mcp);
    }
    if !claims.audience.iter().any(|aud| aud == ACCESS_AUDIENCE) {
        return Err(TokenError::AccessAudience(claims.audience));
    }
    Ok(claims)
}

fn decode(token: &str, secret: &[u8], require_kid: bool) -> Result<VerifiedClaims, TokenError> {
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(TokenError::Invalid);
    }
    let header: Value =
        serde_json::from_slice(&B64.decode(parts[0]).map_err(|_| TokenError::Invalid)?)
            .map_err(|_| TokenError::Invalid)?;
    if header["alg"] != "HS256" || (require_kid && header["kid"] != "v1") {
        return Err(TokenError::Invalid);
    }
    let signature = B64.decode(parts[2]).map_err(|_| TokenError::Invalid)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let signed_length = parts[0].len() + 1 + parts[1].len();
    hmac::verify(&key, &token.as_bytes()[..signed_length], &signature)
        .map_err(|_| TokenError::Invalid)?;
    let claims: Value =
        serde_json::from_slice(&B64.decode(parts[1]).map_err(|_| TokenError::Invalid)?)
            .map_err(|_| TokenError::Invalid)?;
    if !claims.is_object() && !claims.is_null() {
        return Err(TokenError::Invalid);
    }
    // These fields are parsed by Go RegisteredClaims even when time validation is disabled.
    for field in [
        "iss",
        "sub",
        "jti",
        "workspace_id",
        "login_method",
        "token_use",
    ] {
        string_claim(&claims, field)?;
    }
    date_claim(&claims, "iat")?;
    let audience = match &claims["aud"] {
        Value::Null => vec![],
        Value::String(s) => vec![s.clone()],
        Value::Array(values) => values
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or(TokenError::Invalid))
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(TokenError::Invalid),
    };
    let actor = match &claims["act"] {
        Value::Null => None,
        value if value.is_object() => Some(Actor {
            iss: string_claim(value, "iss")?,
            sub: string_claim(value, "sub")?,
        }),
        _ => return Err(TokenError::Invalid),
    };
    Ok(VerifiedClaims {
        subject: string_claim(&claims, "sub")?,
        workspace_id: string_claim(&claims, "workspace_id")?,
        audience,
        token_use: string_claim(&claims, "token_use")?,
        login_method: string_claim(&claims, "login_method")?,
        actor,
        expires_at: date_claim(&claims, "exp")?,
        not_before: date_claim(&claims, "nbf")?,
    })
}

fn string_claim(value: &Value, field: &str) -> Result<String, TokenError> {
    match &value[field] {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        _ => Err(TokenError::Invalid),
    }
}
fn date_claim(value: &Value, field: &str) -> Result<Option<f64>, TokenError> {
    let date = match &value[field] {
        Value::Null => return Ok(None),
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse::<f64>().ok(),
        _ => None,
    }
    .filter(|n| n.is_finite())
    .ok_or(TokenError::Invalid)?;
    // golang-jwt defaults NumericDate precision to whole seconds, flooring pre-epoch times.
    Ok(Some(date.floor()))
}

pub fn generate_opaque_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(B64.encode(bytes))
}
pub fn hash_token(token: &str) -> String {
    B64.encode(Sha256::digest(token.as_bytes()))
}
