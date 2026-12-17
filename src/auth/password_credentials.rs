use super::principal::{Principal, PrincipalResolver};
use crate::store::login_attempts::{AttemptKind, LoginAttempts};
use crate::store::metadata_connection::Pool;
use base64::{
    Engine,
    alphabet::Alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use connectrpc::ConnectError;
use std::sync::{Arc, LazyLock};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

static PASSWORD_WORKERS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));

pub fn normalize_email(email: &str) -> String {
    lowercase_email(email.trim())
}
pub(crate) fn lowercase_email(email: &str) -> String {
    email
        .chars()
        .flat_map(|c| {
            if c == '\u{130}' {
                'i'.to_lowercase()
            } else {
                c.to_lowercase()
            }
        })
        .collect()
}
pub fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || !local.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || b".!#$%&'*+/=?^_`{|}~-".contains(&c)
        })
    {
        return false;
    }
    domain.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    })
}
static BCRYPT_BASE64: LazyLock<GeneralPurpose> = LazyLock::new(|| {
    GeneralPurpose::new(
        &Alphabet::new("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
            .expect("bcrypt alphabet"),
        GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    )
});
pub fn verify_password(password: &[u8], hash: &str) -> bool {
    // Go accepts historical version markers and ignores trailing hash bytes; preserve its parsing before the Rust crypto core.
    let encoded = hash.as_bytes();
    if encoded.len() < 59 || encoded[0] != b'$' || encoded[1] > b'2' {
        return false;
    }
    let offset = if encoded[2] == b'$' { 3 } else { 4 };
    let Some(cost) = std::str::from_utf8(&encoded[offset..offset + 2])
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|n| (4..=31).contains(n))
    else {
        return false;
    };
    let salt_start = offset + 3;
    let salt = &encoded[salt_start..salt_start + 22];
    let Ok(salt) = BCRYPT_BASE64.decode(salt) else {
        return false;
    };
    let Ok(salt) = <[u8; 16]>::try_from(salt) else {
        return false;
    };
    let mut key = [0u8; 72];
    let copied = password.len().min(72);
    key[..copied].copy_from_slice(&password[..copied]);
    let calculated = bcrypt::bcrypt(cost, salt, &key[..(copied + 1).min(72)]);
    let calculated = BCRYPT_BASE64.encode(&calculated[..23]);
    let expected = &encoded[salt_start + 22..];
    expected.len() >= 31 && bool::from(calculated.as_bytes().ct_eq(&expected[..31]))
}
pub fn hash_password(password: &[u8]) -> Result<String, bcrypt::BcryptError> {
    if password.len() > 72 {
        return Err(bcrypt::BcryptError::Truncation(password.len()));
    }
    bcrypt::hash(password, 10)
}

#[derive(Clone)]
pub struct PasswordCredentials {
    pool: Pool,
}
impl PasswordCredentials {
    pub fn new(pool: impl Into<Pool>) -> Self {
        Self { pool: pool.into() }
    }
    /// This is the credential stage, before web/type, workspace, restrictions, MFA and session issuance.
    pub async fn verify(&self, email: &str, password: &[u8]) -> Result<Principal, ConnectError> {
        let email = normalize_email(email);
        let denied = || ConnectError::unauthenticated("invalid email or password");
        if !valid_email(&email) {
            return Err(denied());
        }
        let attempts = LoginAttempts::new(self.pool.clone(), None);
        let granted = attempts
            .claim(&email, AttemptKind::PASSWORD, 5, 600_000_000_000)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?;
        if !granted {
            return Err(ConnectError::resource_exhausted(
                "too many failed login attempts, please try again later",
            ));
        }
        let resolver = PrincipalResolver::new(self.pool.clone());
        let account = resolver
            .account(&email)
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to get user by email {email:?}: {e}"))
            })?
            .ok_or_else(denied)?;
        let valid = password_matches(password, &account.password_hash).await?;
        if !valid {
            return Err(denied());
        }
        let account_email = account.email.clone();
        let user = resolver
            .as_user(account)
            .await
            .map_err(|e| {
                ConnectError::internal(format!(
                    "failed to resolve principal {account_email:?}: {e}"
                ))
            })?
            .ok_or_else(|| {
                ConnectError::unauthenticated(format!("user {account_email:?} not found"))
            })?;
        if let Err(first) = attempts.clear(&email, AttemptKind::PASSWORD).await
            && let Err(second) = attempts.clear(&email, AttemptKind::PASSWORD).await
        {
            eprintln!("login attempt clear failed: {first}; retry: {second}");
        }
        Ok(user)
    }
}

pub(super) fn random_string(length: usize) -> Result<String, getrandom::Error> {
    const LETTERS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut id = String::with_capacity(length);
    while id.len() < length {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)?;
        for b in bytes {
            if let Some(&c) = LETTERS.get((b & 63) as usize) {
                id.push(c as char);
                if id.len() == length {
                    break;
                }
            }
        }
    }
    Ok(id)
}

/// Passwordless onboarding generates a credential that is never disclosed.
pub(super) enum Onboarding {
    Signup(String),
    EmailCode,
    Provider,
}

pub(super) async fn onboarding_hash(source: Onboarding) -> Result<String, ConnectError> {
    let permit = PASSWORD_WORKERS
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| ConnectError::internal(e.to_string()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let email_code = matches!(source, Onboarding::EmailCode);
        let bytes = match source {
            Onboarding::Signup(password) => password.into_bytes(),
            Onboarding::EmailCode => {
                let mut bytes = vec![0u8; 32];
                getrandom::fill(&mut bytes).map_err(|e| {
                    ConnectError::internal(format!("failed to generate random password: {e}"))
                })?;
                bytes
            }
            Onboarding::Provider => random_string(20)
                .map_err(|_| ConnectError::internal("failed to generate random password"))?
                .into_bytes(),
        };
        bcrypt::hash_with_result(bytes, 10)
            .map(|hash| hash.format_for_version(bcrypt::Version::TwoA))
            .map_err(|e| match email_code {
                true => ConnectError::internal(format!("failed to hash password: {e}")),
                false => ConnectError::internal("failed to generate password hash"),
            })
    })
    .await
    .map_err(|e| ConnectError::internal(e.to_string()))?
}

pub(super) async fn password_matches(password: &[u8], hash: &str) -> Result<bool, ConnectError> {
    let permit = PASSWORD_WORKERS
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| ConnectError::internal(e.to_string()))?;
    let submitted = password.to_vec();
    let hash = hash.to_owned();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&submitted, &hash)
    })
    .await
    .map_err(|e| ConnectError::internal(e.to_string()))
}
