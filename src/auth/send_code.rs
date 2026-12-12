//! Email-code delivery, with a deployment-wide login budget and per-purpose cooldown.
use super::{
    login::workspace_id,
    login_policy::{LoginPolicy, validate_end_user_email},
    login_workspace::ProvisionSettings,
    password_credentials::normalize_email,
    principal::{PrincipalKind, PrincipalResolver},
    reset::EmailAudit,
    service::AuthService,
    session_policy::SessionPolicy,
    smtp::Setting,
};
use crate::store::{
    login_attempts::{AttemptKind, LoginAttempts},
    metadata_json,
    workspaces::WorkspaceStore,
};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Purpose {
    Login,
    Reset,
}
impl Purpose {
    pub fn path(self) -> &'static str {
        match self {
            Self::Login => "/bytebase.v1.AuthService/SendEmailLoginCode",
            Self::Reset => "/bytebase.v1.AuthService/RequestPasswordReset",
        }
    }
}

impl AuthService {
    pub(super) async fn send_code(
        &self,
        ctx: RequestContext,
        raw: String,
        hint: Option<String>,
        purpose: Purpose,
    ) -> ServiceResult<Empty> {
        super::validation::send_code(&raw, hint.as_deref(), purpose)?;
        let caller = self.optional_caller(ctx.headers()).await?;
        let start = Instant::now();
        let email = normalize_email(&raw);
        if email.is_empty() {
            return Err(ConnectError::invalid_argument("email is required"));
        }
        let workspace = match hint.as_deref() {
            None | Some("") => "",
            Some(name) => workspace_id(name)?,
        };
        let eligible = if !workspace.is_empty() || purpose == Purpose::Reset {
            matches!(PrincipalResolver::new(self.pool.clone()).account(&email).await,Ok(Some(a)) if !a.deleted && a.kind==PrincipalKind::EndUser)
        } else {
            false
        };
        let audit = eligible
            && !workspace.is_empty()
            && matches!(
                WorkspaceStore::new(self.pool.clone())
                    .find(Some(workspace), &email, !self.saas)
                    .await,
                Ok(Some(_))
            );
        let result = if purpose == Purpose::Reset {
            if eligible && self.deliver_code(workspace, &email, purpose).await.is_err() {
                eprintln!("failed to send password reset email");
            }
            Ok(())
        } else {
            self.deliver_code(workspace, &email, purpose).await
        };
        if audit {
            EmailAudit {
                start,
                caller,
                email: &raw,
                hint: hint.as_deref(),
                method: purpose.path(),
            }
            .write(self, &ctx, workspace.to_owned(), &result)
            .await;
        }
        result?;
        Ok(Response::new(Empty::default()))
    }

    async fn deliver_code(
        &self,
        workspace: &str,
        email: &str,
        purpose: Purpose,
    ) -> Result<(), ConnectError> {
        let session = SessionPolicy::new(self.pool.clone(), self.license.clone());
        let env = ProvisionSettings::from_env().email_config;
        if purpose == Purpose::Login {
            let policy = LoginPolicy::new(session.clone(), self.saas);
            if workspace.is_empty() {
                validate_end_user_email(email)?;
            } else {
                policy.validate_email(email, workspace).await?;
            }
            if !policy
                .restriction(workspace, &env)
                .await?
                .allow_email_code_signin
            {
                return Err(ConnectError::failed_precondition(
                    "email code login is not enabled for this workspace",
                ));
            }
        }
        let setting = if workspace.is_empty() {
            metadata_json::decode("bytebase.store.EmailSetting", &env)
                .map_err(|_| ConnectError::internal("failed to parse EMAIL_CONFIG"))?
        } else {
            session
                .optional_setting(workspace, "EMAIL", "bytebase.store.EmailSetting")
                .await
                .map_err(ConnectError::internal)?
                .ok_or_else(|| {
                    ConnectError::internal(format!(
                        "cannot found email config for workspace {workspace}"
                    ))
                })?
        };
        if purpose == Purpose::Login
            && !LoginAttempts::new(self.pool.clone(), None)
                .claim(
                    "signin-code",
                    AttemptKind::EMAIL_CODE_SEND,
                    1000,
                    3_600_000_000_000,
                )
                .await
                .map_err(|e| ConnectError::internal(format!("failed to claim send budget: {e}")))?
        {
            return Err(ConnectError::resource_exhausted(
                "too many sign-in codes requested, please try again later",
            ));
        }
        let (key, subject, label) = match purpose {
            Purpose::Reset => (
                "PASSWORD_RESET",
                "[Bytebase] Reset your password",
                "password reset",
            ),
            Purpose::Login => ("LOGIN", "[Bytebase] Your sign-in code", "sign-in"),
        };
        let mut random = [0; 6];
        getrandom::fill(&mut random)
            .map_err(|_| ConnectError::internal("failed to generate code"))?;
        let code: String = random.iter().map(|b| char::from(b'0' + b % 10)).collect();
        let digest = super::email_login::code_hash(self.secret.as_bytes(), &code);
        let now = SystemTime::now();
        let expires = now + Duration::from_secs(600);
        let sent=self.pool.get().await.map_err(|e|ConnectError::internal(e.to_string()))?.query_opt(
        "INSERT INTO email_verification_code(email,purpose,code_hash,expires_at,last_sent_at) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT(email,purpose) DO UPDATE SET code_hash=EXCLUDED.code_hash,expires_at=EXCLUDED.expires_at,last_sent_at=EXCLUDED.last_sent_at
        WHERE email_verification_code.last_sent_at < EXCLUDED.last_sent_at - interval '60 seconds' RETURNING 1",
        &[&email,&key,&digest,&expires,&now]).await.map_err(|e|ConnectError::internal(format!("failed to upsert verification code: failed to upsert email verification code: {e}")))?;
        if sent.is_none() {
            return Ok(());
        }
        let config: Setting = serde_json::from_value(
            serde_json::to_value(setting)
                .map_err(|_| ConnectError::internal("invalid email setting"))?,
        )
        .map_err(|_| ConnectError::internal("invalid email setting"))?;
        if config.kind != "SMTP" {
            return Err(ConnectError::internal(
                "failed to create mail sender: unsupported email type: TYPE_UNSPECIFIED",
            ));
        }
        let smtp = config.smtp.as_ref().ok_or_else(|| {
            ConnectError::internal("failed to create mail sender: smtp config is nil")
        })?;
        let body = format!(
            "Hi,\n\nYour {label} code is: {code}\n\nThis code expires in 10 minutes. If you didn't request this, you can safely ignore this email.\n\n— Bytebase"
        );
        if let Err(error) = smtp.send(&config, email, subject, &body).await {
            if let Ok(client) = self.pool.get().await {
                let _=client.execute("DELETE FROM email_verification_code WHERE email=$1 AND purpose=$2 AND code_hash=$3",&[&email,&key,&digest]).await;
            }
            return Err(ConnectError::internal(format!(
                "failed to send email: {error}"
            )));
        }
        Ok(())
    }
}
