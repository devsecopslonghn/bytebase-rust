use super::{
    login_policy::LoginPolicy,
    login_workspace::{LoginWorkspaceResolver, ProvisionSettings},
    password_credentials::{Onboarding, normalize_email, onboarding_hash, valid_email},
    principal::{Principal, PrincipalKind, PrincipalResolver},
    service::AuthService,
    session_policy::SessionPolicy,
};
use crate::store::{
    login_attempts::{AttemptKind, LoginAttempts},
    metadata_json,
    request::RequestDb,
};
use connectrpc::ConnectError;
use ring::hmac;
use std::time::SystemTime;
use subtle::ConstantTimeEq;

impl AuthService {
    pub(super) async fn verify_email_code(
        &self,
        email: &str,
        code: &str,
        purpose: &str,
    ) -> Result<(), ConnectError> {
        let invalid = || ConnectError::unauthenticated("invalid or expired code");
        if !valid_email(email) {
            return Err(invalid());
        }
        let attempts = LoginAttempts::new(self.pool.clone(), None);
        if !attempts
            .claim(email, AttemptKind::EMAIL_CODE, 5, 600_000_000_000)
            .await
            .map_err(|e| ConnectError::internal(e.to_string()))?
        {
            return Err(ConnectError::resource_exhausted(
                "too many attempts, please try again later",
            ));
        }
        let db = RequestDb::new(self.pool.clone(), None);
        let lookup = "SELECT code_hash,expires_at FROM email_verification_code
                    WHERE email=$1 AND purpose=$2";
        let rows = db
            .query(
                lookup.into(),
                vec![Box::new(email.to_owned()), Box::new(purpose.to_owned())],
            )
            .await
            .map_err(|e| {
                let context = "failed to get email verification code";
                ConnectError::internal(format!("{context}: {context}: {e}"))
            })?;
        let row = rows.first().ok_or_else(invalid)?;
        let stored: String = row.get(0);
        let expired = SystemTime::now() > row.get::<_, SystemTime>(1);
        if !expired {
            let submitted = code_hash(self.secret.as_bytes(), code);
            if !bool::from(submitted.as_bytes().ct_eq(stored.as_bytes())) {
                return Err(invalid());
            }
        }
        // Match verifyEmailCode's best-effort conditional delete. Credential
        // changes use a separate atomic operation in the source.
        let delete = "DELETE FROM email_verification_code
                    WHERE email=$1 AND purpose=$3 AND code_hash=$2";
        let _ = db
            .query(
                delete.into(),
                vec![
                    Box::new(email.to_owned()),
                    Box::new(stored),
                    Box::new(purpose.to_owned()),
                ],
            )
            .await;
        if expired {
            return Err(invalid());
        }
        if let Err(first) = attempts.clear(email, AttemptKind::EMAIL_CODE).await
            && let Err(second) = attempts.clear(email, AttemptKind::EMAIL_CODE).await
        {
            eprintln!("email login attempt clear failed: {first}, retry: {second}");
        }
        Ok(())
    }

    pub(super) async fn authenticate_email_code(
        &self,
        email: &str,
        code: &str,
        preferred: &str,
        settings: &ProvisionSettings,
    ) -> Result<Principal, ConnectError> {
        let email = normalize_email(email);
        if email.is_empty() {
            return Err(ConnectError::invalid_argument("email is required"));
        }
        self.verify_email_code(&email, code, "LOGIN").await?;
        if let Some(user) = PrincipalResolver::new(self.pool.clone())
            .user(&email)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find user: {e}")))?
        {
            return Ok(user);
        }
        let workspaces = LoginWorkspaceResolver::new(self.pool.clone(), self.saas);
        let (target, member) = workspaces.target(&email, preferred).await.map_err(|e| {
            ConnectError::internal(format!("failed to resolve target workspace: {e}"))
        })?;
        let policy = LoginPolicy::new(
            SessionPolicy::new(self.pool.clone(), self.license.clone()),
            self.saas,
        );
        policy.validate_email(&email, &target).await?;
        let restriction = policy.restriction(&target, &settings.email_config).await?;
        if !restriction.allow_email_code_signin {
            return Err(ConnectError::failed_precondition(
                "email code login is not enabled for this workspace",
            ));
        }
        if !self.saas && restriction.disallow_signup {
            return Err(ConnectError::permission_denied(
                "sign up is disallowed for this workspace",
            ));
        }
        // Keep the invitation if the later principal write fails so a retry can find it.
        workspaces
            .provision(&email, target, member, settings)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to provision workspace: {e}")))?;
        let name = email.split_once('@').expect("validated email").0.to_owned();
        self.create_login_user(email, name, String::new(), Onboarding::EmailCode)
            .await
    }
    pub(super) async fn create_login_user(
        &self,
        email: String,
        name: String,
        phone: String,
        source: Onboarding,
    ) -> Result<Principal, ConnectError> {
        let password_hash = onboarding_hash(source).await?;
        let insert = "INSERT INTO principal(email,name,password_hash,phone,profile)
                    VALUES($1,$2,$3,$4,'{}') RETURNING id,created_at";
        let rows = RequestDb::new(self.pool.clone(), None)
            .query(
                insert.into(),
                vec![
                    Box::new(email.clone()),
                    Box::new(name.clone()),
                    Box::new(password_hash.clone()),
                    Box::new(phone.clone()),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to create user: {e}")))?;
        let row = rows.first().ok_or_else(|| {
            ConnectError::internal("failed to create user: sql: no rows in result set")
        })?;
        Ok(Principal {
            id: row.get(0),
            created_at: row.get(1),
            email,
            name,
            phone,
            password_hash,
            kind: PrincipalKind::EndUser,
            deleted: false,
            profile: metadata_json::decode("bytebase.store.UserProfile", "{}")
                .expect("empty profile"),
            mfa: metadata_json::decode("bytebase.store.MFAConfig", "{}").expect("empty MFA config"),
        })
    }
}

pub(super) fn code_hash(secret: &[u8], code: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    data_encoding::HEXLOWER.encode(hmac::sign(&key, code.as_bytes()).as_ref())
}
