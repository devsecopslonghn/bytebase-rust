use super::{
    principal::{Principal, PrincipalResolver},
    tokens,
};
use crate::store::metadata_connection::Pool;
use crate::store::{
    login_attempts::{AttemptKind, LoginAttempts},
    metadata_json,
};
use connectrpc::ConnectError;
use data_encoding::{Encoding, Specification};
use prost_reflect::Value;
use ring::hmac;
use std::{
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

static SECRET_ENCODING: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".into();
    spec.padding = Some('=');
    spec.check_trailing_bits = false;
    spec.ignore = "\r\n".into();
    spec.encoding().expect("source base32 alphabet")
});

fn otp_secret(secret: &str) -> Option<Vec<u8>> {
    let secret = secret.trim();
    let mut padded = secret.to_owned();
    let remainder = padded.len() % 8;
    if remainder != 0 {
        padded.extend(std::iter::repeat_n('=', 8 - remainder));
    }
    // Go uses simple uppercase; multi-character expansions must remain invalid base32.
    let upper: String = padded
        .chars()
        .map(|c| {
            let mut mapped = c.to_uppercase();
            let first = mapped.next().unwrap();
            if mapped.next().is_some() { c } else { first }
        })
        .collect();
    let mut padding = false;
    for byte in upper.bytes().filter(|b| !matches!(b, b'\r' | b'\n')) {
        if byte == b'=' {
            padding = true;
        } else if padding {
            return None;
        }
    }
    SECRET_ENCODING.decode(upper.as_bytes()).ok()
}

pub fn verify_otp(code: &str, secret: &str, unix_seconds: i64) -> bool {
    let code = code.trim();
    if code.len() != 6 {
        return false;
    }
    let Some(secret) = otp_secret(secret) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let counter = ((unix_seconds as f64) / 30.0).floor() as i64;
    for candidate in [counter, counter.wrapping_add(1), counter.wrapping_sub(1)] {
        let digest = hmac::sign(&key, &(candidate as u64).to_be_bytes());
        let bytes = digest.as_ref();
        let offset = (bytes[19] & 15) as usize;
        let number =
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        let expected = format!("{:06}", number % 1_000_000);
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginMethod {
    Password,
    Idp,
    EmailCode,
}
impl LoginMethod {
    pub fn name(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Idp => "idp",
            Self::EmailCode => "email_code",
        }
    }
    fn from_claim(method: &str) -> Self {
        match method {
            "idp" => Self::Idp,
            "email_code" => Self::EmailCode,
            _ => Self::Password,
        }
    }
}

#[derive(Clone)]
pub struct MfaCredentials {
    pool: Pool,
}
impl MfaCredentials {
    pub fn new(pool: impl Into<Pool>) -> Self {
        Self { pool: pool.into() }
    }
    /// Completes the credential challenge; workspace and final Login admission are still required.
    pub async fn complete(
        &self,
        token: &str,
        secret: &[u8],
        otp: Option<&str>,
        recovery: Option<&str>,
    ) -> Result<(Principal, LoginMethod), ConnectError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| ConnectError::internal(e.to_string()))?
            .as_secs_f64();
        let (email, method) = tokens::verify_mfa(token, secret, now)
            .map_err(|e| ConnectError::unauthenticated(e.to_string()))?;
        if otp.is_none() && recovery.is_none() {
            return Err(ConnectError::unauthenticated(
                "OTP or recovery code is required for MFA",
            ));
        }
        let attempts = self.claim(&email).await?;
        let resolver = PrincipalResolver::new(self.pool.clone());
        let mut user = resolver
            .user(&email)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find user: {e}")))?
            .ok_or_else(|| ConnectError::unauthenticated("invalid email or password"))?;
        self.verify_claimed(attempts, &email, &mut user, otp, recovery)
            .await?;
        Ok((user, LoginMethod::from_claim(&method)))
    }

    pub(super) async fn claim(&self, email: &str) -> Result<LoginAttempts, ConnectError> {
        let attempts = LoginAttempts::new(self.pool.clone(), None);
        if !attempts
            .claim(email, AttemptKind::MFA, 5, 600_000_000_000)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?
        {
            return Err(ConnectError::resource_exhausted(
                "too many failed MFA attempts, please try again later",
            ));
        }
        Ok(attempts)
    }

    pub(super) async fn verify_claimed(
        &self,
        attempts: LoginAttempts,
        email: &str,
        user: &mut Principal,
        otp: Option<&str>,
        recovery: Option<&str>,
    ) -> Result<(), ConnectError> {
        let resolver = PrincipalResolver::new(self.pool.clone());
        self.challenge(&resolver, user, otp, recovery, SystemTime::now())
            .await?;
        if let Err(first) = attempts.clear(email, AttemptKind::MFA).await
            && let Err(second) = attempts.clear(email, AttemptKind::MFA).await
        {
            eprintln!("login attempt clear failed: {first}; retry: {second}");
        }
        Ok(())
    }
    async fn challenge(
        &self,
        resolver: &PrincipalResolver,
        user: &mut Principal,
        otp: Option<&str>,
        recovery: Option<&str>,
        now: SystemTime,
    ) -> Result<(), ConnectError> {
        let secret = user
            .mfa
            .get_field_by_name("otp_secret")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        if let Some(code) = otp {
            let seconds = now
                .duration_since(UNIX_EPOCH)
                .map_err(|e| ConnectError::internal(e.to_string()))?
                .as_secs() as i64;
            return if verify_otp(code, &secret, seconds) {
                Ok(())
            } else {
                Err(ConnectError::unauthenticated("invalid MFA code"))
            };
        }
        let code = recovery.expect("a code was required before claiming a slot");
        let mut codes = user
            .mfa
            .get_field_by_name("recovery_codes")
            .unwrap()
            .as_list()
            .unwrap()
            .to_vec();
        let Some(index) = codes.iter().position(|stored| {
            bool::from(stored.as_str().unwrap().as_bytes().ct_eq(code.as_bytes()))
        }) else {
            return Err(ConnectError::unauthenticated("invalid recovery code"));
        };
        codes.remove(index);
        user.mfa
            .set_field_by_name("recovery_codes", Value::List(codes));
        let config = metadata_json::decode("bytebase.store.MFAConfig", &serde_json::json!({
            "otpSecret": secret,
            "recoveryCodes": user.mfa.get_field_by_name("recovery_codes").unwrap().as_list().unwrap().iter().map(|v|v.as_str().unwrap()).collect::<Vec<_>>()
        }).to_string()).map_err(|e|ConnectError::internal(e.to_string()))?;
        // Source Login replaces the live config from its read, unlike atomic recovery consumption elsewhere.
        resolver
            .replace_recovery_mfa(user, &config)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to update user: {e}")))
    }
}
