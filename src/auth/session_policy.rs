use crate::store::metadata_connection::Pool;
use crate::store::metadata_json;
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use prost_reflect::{DynamicMessage, Value as ProtoValue};
use ring::signature;
use serde::Serialize;
use serde_json::Value;
use spki::{SubjectPublicKeyInfoOwned, der::DecodePem};
use std::{
    sync::LazyLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);
static PLANS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../resources/license/plan.json"))
        .expect("pinned plan configuration")
});
pub const TOKEN_DURATION_FEATURE: &str = "FEATURE_TOKEN_DURATION_CONTROL";
pub const PASSWORD_FEATURE: &str = "FEATURE_PASSWORD_RESTRICTIONS";
#[derive(Clone, Copy)]
pub enum LicenseMode {
    Development,
    Production,
}
#[derive(Clone)]
pub struct LicenseVerifier {
    der: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Subscription {
    pub plan: String,
    pub active_instances: i32,
    pub instances: i32,
    pub seats: i32,
    pub expires: Option<f64>,
    pub trialing: bool,
    pub org_name: String,
    pub ha: bool,
}
impl Subscription {
    fn free(expires: Option<f64>) -> Self {
        Self {
            plan: "FREE".into(),
            active_instances: 0,
            instances: 0,
            seats: 0,
            expires,
            trialing: false,
            org_name: String::new(),
            ha: false,
        }
    }
    pub(crate) fn instance_limit(&self) -> i64 {
        if self.instances > 0 {
            i64::from(self.instances)
        } else {
            PLANS["plans"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["type"] == self.plan)
                .and_then(|p| p["maximumInstanceCount"].as_i64())
                .unwrap_or(0)
        }
    }
    pub(crate) fn unified_instances(&self) -> bool {
        let limit = self.instance_limit();
        self.active_instances < 0 || (limit >= 0 && limit <= i64::from(self.active_instances))
    }
    pub(super) fn user_limit(&self) -> usize {
        if self.seats > 0 {
            return self.seats as usize;
        }
        if self.plan != "FREE" {
            return usize::MAX;
        }
        PLANS["plans"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["type"] == "FREE")
            .unwrap()["maximumSeatCount"]
            .as_u64()
            .unwrap() as usize
    }

    pub fn feature_enabled(&self, feature: &str) -> bool {
        PLANS["plans"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["type"] == self.plan)
            .is_some_and(|p| {
                p["features"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == feature)
            })
    }
}
impl LicenseVerifier {
    pub fn source(mode: LicenseMode) -> Self {
        let pem = match mode {
            LicenseMode::Development => include_str!("../../resources/license/dev.pub.pem"),
            LicenseMode::Production => include_str!("../../resources/license/prod.pub.pem"),
        };
        Self::from_public_key_pem(pem).expect("pinned source public key")
    }
    /// Configuration injection, like the source Config.PublicKey; never supplied by a request/license claim.
    pub fn from_public_key_pem(pem: &str) -> Result<Self, String> {
        let key = SubjectPublicKeyInfoOwned::from_pem(pem).map_err(|e| e.to_string())?;
        if key.algorithm.oid.to_string() != "1.2.840.113549.1.1.1" {
            return Err("expected RSA public key".into());
        }
        Ok(Self {
            der: key
                .subject_public_key
                .as_bytes()
                .ok_or("invalid RSA bit string")?
                .to_vec(),
        })
    }
    pub fn parse(&self, license: &str, workspace: &str, now: f64) -> Result<Subscription, String> {
        let fail = || "invalid license".to_owned();
        let parts: Vec<_> = license.split('.').collect();
        if parts.len() != 3 || !now.is_finite() {
            return Err(fail());
        }
        let decode = |s: &str| B64.decode(s.replace(['\r', '\n'], "")).map_err(|_| fail());
        let header: Value = serde_json::from_slice(&decode(parts[0])?).map_err(|_| fail())?;
        if header["kid"] != "v1" {
            return Err(fail());
        }
        let algorithm = match header["alg"].as_str() {
            Some("RS256") => &signature::RSA_PKCS1_2048_8192_SHA256,
            Some("RS384") => &signature::RSA_PKCS1_2048_8192_SHA384,
            Some("RS512") => &signature::RSA_PKCS1_2048_8192_SHA512,
            _ => return Err(fail()),
        };
        let length = parts[0].len() + parts[1].len() + 1;
        signature::UnparsedPublicKey::new(algorithm, &self.der)
            .verify(&license.as_bytes()[..length], &decode(parts[2])?)
            .map_err(|_| fail())?;
        let value: Value = serde_json::from_slice(&decode(parts[1])?).map_err(|_| fail())?;
        let text = |field: &str| match &value[field] {
            Value::Null => Ok(String::new()),
            Value::String(s) => Ok(s.clone()),
            _ => Err(fail()),
        };
        let integer = |field: &str| match &value[field] {
            Value::Null => Ok(0),
            v => v.as_i64().ok_or_else(fail),
        };
        let boolean = |field: &str| match &value[field] {
            Value::Null => Ok(false),
            v => v.as_bool().ok_or_else(fail),
        };
        for field in ["sub", "jti"] {
            text(field)?;
        }
        date(&value, "iat")?;
        if date(&value, "nbf")?.is_some_and(|nbf| now < nbf) || text("iss")? != "bytebase" {
            return Err(fail());
        }
        let audience = match &value["aud"] {
            Value::String(s) => vec![s.as_str()],
            Value::Array(v) => v
                .iter()
                .map(|v| v.as_str().ok_or_else(fail))
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(fail()),
        };
        if !audience.contains(&"bb.license") {
            return Err(fail());
        }
        let plan = text("plan")?;
        if !["FREE", "TEAM", "ENTERPRISE"].contains(&plan.as_str()) {
            return Err(fail());
        }
        let bound = text("workspaceId")?;
        let trialing = boolean("trialing")?;
        if !bound.is_empty() && plan == "ENTERPRISE" && !trialing && bound != workspace {
            return Err(fail());
        }
        let expires = date(&value, "exp")?.filter(|v| *v != -62_135_596_800.0);
        Ok(Subscription {
            plan,
            active_instances: integer("instanceCount")? as i32,
            instances: integer("instance")? as i32,
            seats: integer("seat")? as i32,
            expires,
            trialing,
            org_name: text("orgName")?,
            ha: boolean("ha")?,
        })
    }
    pub fn effective(&self, license: &str, workspace: &str, now: f64) -> Subscription {
        if workspace.is_empty() {
            return Subscription::free(None);
        }
        match self.parse(license, workspace, now) {
            Ok(subscription) if subscription.expires.is_some_and(|expiry| expiry < now) => {
                Subscription::free(subscription.expires)
            }
            Ok(subscription) => subscription,
            Err(_) => Subscription::free(None),
        }
    }
}
fn date(value: &Value, field: &str) -> Result<Option<f64>, String> {
    let parsed = match &value[field] {
        Value::Null => return Ok(None),
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    };
    parsed
        .filter(|v| v.is_finite())
        .map(|v| Some(v.floor()))
        .ok_or_else(|| "invalid license date".into())
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct SessionDurations {
    pub access_ns: i64,
    pub refresh_ns: i64,
}
impl Default for SessionDurations {
    fn default() -> Self {
        Self {
            access_ns: 3_600_000_000_000,
            refresh_ns: 604_800_000_000_000,
        }
    }
}
#[derive(Clone)]
pub struct SessionPolicy {
    pub(super) pool: Pool,
    verifier: LicenseVerifier,
    pub(super) deadline: Option<std::time::Instant>,
}
impl SessionPolicy {
    pub fn new(pool: impl Into<Pool>, verifier: LicenseVerifier) -> Self {
        Self {
            pool: pool.into(),
            verifier,
            deadline: None,
        }
    }
    pub(crate) fn with_deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.deadline = deadline;
        self
    }
    pub async fn effective(&self, workspace: &str, now: f64) -> Subscription {
        if workspace.is_empty() {
            return Subscription::free(None);
        }
        let result = self
            .setting(workspace, "SYSTEM", "bytebase.store.SystemSetting")
            .await;
        let Ok(setting) = result else {
            return Subscription::free(None);
        };
        let license = setting
            .get_field_by_name("license")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        self.verifier.effective(&license, workspace, now)
    }
    pub async fn durations(&self, workspace: &str, now: f64) -> SessionDurations {
        let entitlement = self.effective(workspace, now).await;
        if !entitlement.feature_enabled(TOKEN_DURATION_FEATURE) {
            return SessionDurations::default();
        }
        let Ok(profile) = self
            .setting(
                workspace,
                "WORKSPACE_PROFILE",
                "bytebase.store.WorkspaceProfileSetting",
            )
            .await
        else {
            return SessionDurations::default();
        };
        resolve_durations(&profile, entitlement.feature_enabled(PASSWORD_FEATURE))
    }
    async fn setting(
        &self,
        workspace: &str,
        name: &str,
        message: &str,
    ) -> Result<DynamicMessage, String> {
        self.optional_setting(workspace, name, message)
            .await?
            .ok_or_else(|| "missing setting".into())
    }
    pub(crate) async fn optional_setting(
        &self,
        workspace: &str,
        name: &str,
        message: &str,
    ) -> Result<Option<DynamicMessage>, String> {
        let rows = crate::store::request::RequestDb::new(self.pool.clone(), self.deadline)
            .query(
                "SELECT value::text FROM setting WHERE workspace=$1 AND name=$2".into(),
                vec![Box::new(workspace.to_owned()), Box::new(name.to_owned())],
            )
            .await
            .map_err(|e| e.to_string())?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        metadata_json::decode(
            message,
            &row.try_get::<_, String>(0).map_err(|e| e.to_string())?,
        )
        .map(Some)
        .map_err(|e| {
            format!("failed to unmarshal setting {name}: {e}: the stored setting value is invalid")
        })
    }
}
pub(crate) fn duration(message: &DynamicMessage, field: &str) -> (i64, i64) {
    let value = message.get_field_by_name(field).unwrap();
    let ProtoValue::Message(inner) = value.as_ref() else {
        unreachable!()
    };
    let seconds = inner
        .get_field_by_name("seconds")
        .unwrap()
        .as_i64()
        .unwrap();
    let nanos = inner.get_field_by_name("nanos").unwrap().as_i32().unwrap();
    (
        seconds,
        (i128::from(seconds) * 1_000_000_000 + i128::from(nanos))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
    )
}
fn resolve_durations(profile: &DynamicMessage, password_enabled: bool) -> SessionDurations {
    let mut result = SessionDurations::default();
    let access = duration(profile, "access_token_duration");
    if access.0 > 0 {
        result.access_ns = access.1;
    }
    let refresh = duration(profile, "refresh_token_duration");
    if refresh.0 > 0 {
        result.refresh_ns = refresh.1;
    }
    if password_enabled {
        let restriction = profile.get_field_by_name("password_restriction").unwrap();
        let ProtoValue::Message(restriction) = restriction.as_ref() else {
            unreachable!()
        };
        let rotation = duration(restriction, "password_rotation");
        if rotation.0 > 0 {
            result.refresh_ns = result.refresh_ns.min(rotation.1);
        }
    }
    result
}
/// Cookie issuance receives a resolved policy duration; empty tokens always take the source clear branch.
pub fn access_cookie(origin: &str, token: &str, now: SystemTime, refresh_ns: i64) -> String {
    if token.is_empty() {
        return super::headers::CLEAR_ACCESS.into();
    }
    let delta = Duration::from_nanos(refresh_ns.unsigned_abs());
    let expiry = if refresh_ns >= 0 {
        now + delta
    } else {
        now - delta
    };
    format!(
        "access-token={token}; Path=/; Expires={}; HttpOnly{}; SameSite=Strict",
        httpdate::fmt_http_date(expiry),
        if origin.starts_with("https") {
            "; Secure"
        } else {
            ""
        }
    )
}
pub fn refresh_cookie(origin: &str, token: &str, duration_ns: i64) -> String {
    if token.is_empty() {
        return super::headers::CLEAR_REFRESH.into();
    }
    let max_age = (duration_ns as f64 / 1_000_000_000.0) as i64;
    let age = if max_age > 0 {
        format!("; Max-Age={max_age}")
    } else if max_age < 0 {
        "; Max-Age=0".into()
    } else {
        String::new()
    };
    format!(
        "refresh-token={token}; Path=/{age}; HttpOnly{}; SameSite=Strict",
        if origin.starts_with("https") {
            "; Secure"
        } else {
            ""
        }
    )
}
pub fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}
