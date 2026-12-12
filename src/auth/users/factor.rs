//! The pending version is a compare-and-set key. Verification alone never promotes a secret.
use super::{
    AuthService, Principal, PrincipalKind, RequestDb, SessionPolicy, audit_user, email, headers,
    password::{Claim, redacted},
    require_self,
};
use crate::auth::{
    login_policy::LoginPolicy,
    mfa_credentials::verify_otp,
    password_credentials::random_string,
    principal::PrincipalResolver,
    project_create::ProjectAudit,
    session_policy::now_seconds,
    validation,
    wire::bytebase::v1::{self, credential_proof::Proof},
};
use crate::store::login_attempts::LoginAttempts;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

struct Input<'a> {
    method: &'static str,
    name: &'a str,
    otp: &'a str,
    version: Option<&'a Timestamp>,
    credential: Option<&'a v1::CredentialProof>,
}

fn superseded() -> ConnectError {
    ConnectError::failed_precondition(
        "the pending MFA state has been superseded; restart from the mint step",
    )
}
fn update_error(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(format!("failed to update user: {e}"))
}

impl AuthService {
    async fn factor_request<T: serde::de::DeserializeOwned>(
        &self,
        ctx: RequestContext,
        input: Input<'_>,
    ) -> ServiceResult<T> {
        validation::factor(
            input.method,
            input.name,
            input.otp,
            input.version.is_some(),
            input.credential,
        )?;
        let started = std::time::Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (caller, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let mut request = json!({});
        if !input.name.is_empty() {
            request["name"] = json!(input.name);
        }
        if let Some(version) = input.version {
            request["pendingVersion"] = json!(version);
        }
        if let Some(credential) = input.credential {
            request["credential"] = redacted(credential);
        }
        let outcome = self.factor_operation(&ctx, &caller, ws, &input).await;
        let audit = outcome
            .as_ref()
            .map(|response| response.1.clone())
            .map_err(Clone::clone);
        ProjectAudit {
            started,
            method: input.method,
            parent: format!("workspaces/{ws}"),
            resource: input.name.to_owned(),
            request,
        }
        .write(self, &ctx, &caller, claims, &audit)
        .await;
        serde_json::from_value(outcome?.0)
            .map(Response::new)
            .map_err(super::conversion)
    }

    async fn factor_operation(
        &self,
        ctx: &RequestContext,
        caller: &Principal,
        ws: &str,
        input: &Input<'_>,
    ) -> Result<(Value, Value), ConnectError> {
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let updated;
        let user = if input.method == DISABLE {
            updated = self.disable_target(ctx, caller, ws, input).await?;
            &updated
        } else {
            require_self(caller, input.name)?;
            let config = serde_json::to_value(&caller.mfa).map_err(super::conversion)?;
            let live = config["otpSecret"].as_str().unwrap_or_default();
            if matches!(input.method, START | REGENERATE) {
                if input.method == REGENERATE && live.is_empty() {
                    return Err(ConnectError::failed_precondition("MFA is not enabled"));
                }
                return mint(&db, caller.id, input.method == START).await;
            }
            let pending = config["tempOtpSecret"].as_str().unwrap_or_default();
            let version = input
                .version
                .ok_or_else(|| ConnectError::invalid_argument("pending_version is required"))?;
            if config["tempOtpSecretCreatedTime"] != json!(version) {
                return Err(superseded());
            }
            let first = live.is_empty();
            let confirm = input.method == CONFIRM;
            if confirm {
                if config["tempRecoveryCodes"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
                {
                    return Err(ConnectError::failed_precondition(
                        "no pending recovery codes to confirm",
                    ));
                }
                if !first && !input.otp.is_empty() {
                    return Err(ConnectError::invalid_argument(
                        "otp_code is only for first-time enrollment; use credential to prove the existing factor",
                    ));
                }
                if first && input.otp.is_empty() {
                    return Err(ConnectError::invalid_argument(
                        "otp_code is required to complete first-time enrollment",
                    ));
                }
            }
            if pending.is_empty() && (!confirm || first) {
                return Err(ConnectError::failed_precondition(
                    "no MFA enrollment in progress, call StartMFAEnrollment first",
                ));
            }
            if !pending.is_empty()
                && now_seconds() > version.seconds as f64 + f64::from(version.nanos) / 1e9 + 300.0
            {
                return Err(ConnectError::invalid_argument(
                    "MFA setup has expired, please restart the enrollment",
                ));
            }
            self.factor_proof(ctx, caller, input, first, pending)
                .await?;
            if confirm {
                let secret = if pending.is_empty() { live } else { pending };
                let replacement =
                    json!({"otpSecret":secret,"recoveryCodes":config["tempRecoveryCodes"]});
                updated = write_factor(&db, caller.id, replacement, Some(version)).await?;
                &updated
            } else {
                caller
            }
        };
        let rendered = self
            .render_users(ctx, ws, vec![user])
            .await?
            .pop()
            .ok_or_else(|| ConnectError::internal("missing user"))?;
        Ok((json!(rendered), audit_user(&rendered)))
    }

    async fn factor_proof(
        &self,
        ctx: &RequestContext,
        user: &Principal,
        input: &Input<'_>,
        first: bool,
        pending: &str,
    ) -> Result<(), ConnectError> {
        let credential = input.credential.and_then(|c| c.proof.as_ref());
        if input.method == ENABLE && first && self.saas {
            if input.credential.is_some() {
                return Err(ConnectError::invalid_argument(
                    "credential must be omitted for first-time enrollment on an account without a password",
                ));
            }
        } else if input.credential.is_none() {
            return Err(if input.method == ENABLE {
                ConnectError::failed_precondition(
                    "enrolling MFA requires your current password; if you sign in through SSO and never chose one, ask a workspace admin to reset your password, then enroll with it",
                )
            } else {
                ConnectError::invalid_argument("credential is required")
            });
        } else if !first {
            if !matches!(credential, Some(Proof::OtpCode(_) | Proof::RecoveryCode(_))) {
                return Err(ConnectError::invalid_argument(
                    "changing the MFA factor requires an OTP or recovery code, not the password",
                ));
            }
        } else if !self.saas {
            if !matches!(credential, Some(Proof::CurrentPassword(_))) {
                return Err(ConnectError::invalid_argument(
                    "this account has no MFA factor; prove it with your current password",
                ));
            }
        } else if !matches!(credential, Some(Proof::EmailCode(_))) {
            return Err(ConnectError::invalid_argument(
                "this account has no MFA factor or password; prove it with an emailed code",
            ));
        }
        let claim = Claim::new(
            LoginAttempts::new(self.pool.clone(), ctx.deadline()),
            &user.email,
            credential,
        )
        .await?;
        if let Some(proof) = credential {
            self.verify_proof(ctx,user,proof,true).await.map_err(|err|{
                if first&&matches!(proof,Proof::CurrentPassword(_))&&err.code==connectrpc::ErrorCode::Unauthenticated{
                    ConnectError::unauthenticated("invalid password; if you sign in through SSO and never chose a password, ask a workspace admin to reset your password, then enroll with it")
                }else{err}
            })?;
            claim.clear().await;
        } else {
            check_pending_otp(input.otp, pending)?;
            claim.clear().await;
            return Ok(());
        }
        if input.method == ENABLE || first {
            check_pending_otp(input.otp, pending)?;
        }
        Ok(())
    }

    async fn disable_target(
        &self,
        ctx: &RequestContext,
        caller: &Principal,
        ws: &str,
        input: &Input<'_>,
    ) -> Result<Principal, ConnectError> {
        let address = email(input.name)?;
        let resolver = PrincipalResolver::new(self.pool.clone());
        let target = resolver
            .user(address)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get user: {e}")))?
            .filter(|u| !u.deleted)
            .ok_or_else(|| ConnectError::not_found(format!("user {address:?} not found")))?;
        let own = caller.kind == PrincipalKind::EndUser && caller.id == target.id;
        if !own {
            if self.saas {
                return Err(ConnectError::permission_denied(
                    super::update::SAAS_SELF_ONLY,
                ));
            }
            if !resolver
                .check_workspace_permission(ws, caller, false, "bb.users.update")
                .await
                .map_err(|e| {
                    ConnectError::internal(format!("failed to check permission with error: {e}"))
                })?
            {
                return Err(ConnectError::permission_denied(
                    "user does not have permission \"bb.users.update\"",
                ));
            }
        }
        let policy = LoginPolicy::new(
            SessionPolicy::new(self.pool.clone(), self.license.clone()),
            self.saas,
        );
        let settings = policy
            .profile(ws)
            .await
            .map_err(|_| ConnectError::internal("failed to find workspace setting"))?;
        if settings.get_field_by_name("require_2fa").unwrap().as_bool() == Some(true) {
            let mut iam = resolver
                .iam_policy(ws)
                .await
                .map_err(|_| ConnectError::internal("failed to check user roles"))?;
            if let Some(bindings) = iam["bindings"].as_array_mut() {
                bindings.retain(|b| b["role"] == "roles/workspaceAdmin");
            }
            let member = format!("users/{}", caller.email);
            if !resolver.has_active_binding(ws, &member, &iam).await {
                return Err(ConnectError::invalid_argument(
                    "2FA is required and cannot be disabled",
                ));
            }
        }
        if own
            && target
                .mfa
                .get_field_by_name("otp_secret")
                .unwrap()
                .as_str()
                .is_some_and(|v| !v.is_empty())
        {
            self.factor_proof(ctx, &target, input, false, "").await?;
        }
        write_factor(
            &RequestDb::new(self.pool.clone(), ctx.deadline()),
            target.id,
            json!({}),
            None,
        )
        .await
    }
}

fn check_pending_otp(code: &str, secret: &str) -> Result<(), ConnectError> {
    if !verify_otp(code, secret, now_seconds() as i64) {
        return Err(ConnectError::invalid_argument("invalid OTP code"));
    }
    Ok(())
}

async fn mint(db: &RequestDb, id: i32, enrolling: bool) -> Result<(Value, Value), ConnectError> {
    let secret = if enrolling {
        let mut bytes = [0; 20];
        getrandom::fill(&mut bytes)
            .map_err(|e| ConnectError::internal(format!("failed to generate MFA secret: {e}")))?;
        data_encoding::BASE32_NOPAD.encode(&bytes)
    } else {
        String::new()
    };
    let codes = (0..10)
        .map(|_| random_string(10))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ConnectError::internal(format!("failed to generate recovery codes: {e}")))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut version = Timestamp {
        seconds: now.as_secs() as i64,
        nanos: (now.subsec_micros() * 1000) as i32,
        ..Default::default()
    };
    let mut audit = json!({"pendingVersion":version});
    let mut response = json!({"pendingVersion":version,"recoveryCodes":codes});
    let patch = json!({"tempOtpSecret":secret,"tempRecoveryCodes":codes,"tempOtpSecretCreatedTime":version});
    if enrolling {
        version.seconds += 300;
        response["otpSecret"] = json!(secret);
        response["expireTime"] = json!(version);
        audit["expireTime"] = json!(version);
    }
    let rows=db.query("UPDATE principal SET mfa_config=mfa_config || $2::text::jsonb WHERE id=$1 RETURNING id".into(),
        vec![Box::new(id),Box::new(patch.to_string())]).await
        .map_err(|e|update_error(format!("failed to set pending mfa state: {e}")))?;
    if rows.is_empty() {
        return Err(update_error(
            "failed to set pending mfa state: sql: no rows in result set",
        ));
    }
    Ok((response, audit))
}

async fn write_factor(
    db: &RequestDb,
    id: i32,
    replacement: Value,
    version: Option<&Timestamp>,
) -> Result<Principal, ConnectError> {
    let expected = version.map(|t| json!(t).as_str().unwrap().to_owned());
    let config = replacement.to_string();
    let update="UPDATE principal SET mfa_config=$2::text::jsonb WHERE id=$1
        AND ($3::text IS NULL OR (mfa_config->>'tempOtpSecretCreatedTime')::timestamptz=$3::text::timestamptz)
        RETURNING id,email,name,phone,deleted,profile::text,mfa_config::text,created_at";
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            let row = tx.query_opt(update, &[&id, &config, &expected]).await?;
            let user = row
                .as_ref()
                .map(super::principal)
                .transpose()
                .map_err(|e| crate::store::request::Error::Other(e.to_string()))?;
            tx.commit().await?;
            Ok(user)
        })
    })
    .await
    .map_err(update_error)?
    .ok_or_else(superseded)
}
pub(in crate::auth) const START: &str = "/bytebase.v1.UserService/StartMFAEnrollment";
impl AuthService {
    pub(in crate::auth) async fn start_mfa(
        &self,
        ctx: RequestContext,
        req: v1::StartMFAEnrollmentRequest,
    ) -> ServiceResult<v1::StartMFAEnrollmentResponse> {
        self.factor_request(
            ctx,
            Input {
                method: START,
                name: &req.name,
                credential: None,
                version: None,
                otp: "",
            },
        )
        .await
    }
}
pub(in crate::auth) const ENABLE: &str = "/bytebase.v1.UserService/EnableMFA";
impl AuthService {
    pub(in crate::auth) async fn enable_mfa(
        &self,
        ctx: RequestContext,
        req: v1::EnableMFARequest,
    ) -> ServiceResult<v1::User> {
        self.factor_request(
            ctx,
            Input {
                method: ENABLE,
                name: &req.name,
                credential: req.credential.as_option(),
                version: req.pending_version.as_option(),
                otp: &req.otp_code,
            },
        )
        .await
    }
}
pub(in crate::auth) const DISABLE: &str = "/bytebase.v1.UserService/DisableMFA";
impl AuthService {
    pub(in crate::auth) async fn disable_mfa(
        &self,
        ctx: RequestContext,
        req: v1::DisableMFARequest,
    ) -> ServiceResult<v1::User> {
        self.factor_request(
            ctx,
            Input {
                method: DISABLE,
                name: &req.name,
                credential: req.credential.as_option(),
                version: None,
                otp: "",
            },
        )
        .await
    }
}
pub(in crate::auth) const REGENERATE: &str = "/bytebase.v1.UserService/RegenerateRecoveryCodes";
impl AuthService {
    pub(in crate::auth) async fn regenerate_codes(
        &self,
        ctx: RequestContext,
        req: v1::RegenerateRecoveryCodesRequest,
    ) -> ServiceResult<v1::RegenerateRecoveryCodesResponse> {
        self.factor_request(
            ctx,
            Input {
                method: REGENERATE,
                name: &req.name,
                credential: None,
                version: None,
                otp: "",
            },
        )
        .await
    }
}
pub(in crate::auth) const CONFIRM: &str = "/bytebase.v1.UserService/ConfirmRecoveryCodes";
impl AuthService {
    pub(in crate::auth) async fn confirm_codes(
        &self,
        ctx: RequestContext,
        req: v1::ConfirmRecoveryCodesRequest,
    ) -> ServiceResult<v1::User> {
        self.factor_request(
            ctx,
            Input {
                method: CONFIRM,
                name: &req.name,
                credential: req.credential.as_option(),
                version: req.pending_version.as_option(),
                otp: &req.otp_code,
            },
        )
        .await
    }
}
