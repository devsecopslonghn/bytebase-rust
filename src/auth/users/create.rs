use super::{AuthService, SessionPolicy, User, audit_user};
use crate::auth::{
    login_policy::LoginPolicy, login_workspace::ProvisionSettings,
    password_credentials::Onboarding, principal::PrincipalResolver, project_create::ProjectAudit,
    signup::validate_password, validation, wire::bytebase::v1::CreateUserRequest,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;

pub(in crate::auth) const CREATE: &str = "/bytebase.v1.UserService/CreateUser";

pub(super) fn validate_phone(phone: &str, field: &str) -> Result<(), ConnectError> {
    if phone.is_empty() {
        return Ok(());
    }
    let reason = match phonenumber::parse(None, phone) {
        Ok(number) if number.is_valid() => return Ok(()),
        Ok(_) => "invalid phone number",
        Err(phonenumber::ParseError::NoNumber) => "the phone number supplied is not a number",
        Err(phonenumber::ParseError::InvalidCountryCode) => "invalid country code",
        Err(phonenumber::ParseError::TooShortAfterIdd) => "phone number is too short after IDD",
        Err(phonenumber::ParseError::TooShortNsn) => {
            "the string supplied is too short to be a phone number"
        }
        Err(_) => "the string supplied is too long to be a phone number",
    };
    Err(ConnectError::invalid_argument(format!(
        "invalid {field} {phone:?}: {reason}"
    )))
}

impl AuthService {
    pub(in crate::auth) async fn create_user(
        &self,
        ctx: RequestContext,
        req: CreateUserRequest,
    ) -> ServiceResult<User> {
        validation::create_user(&req)?;
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(&ctx, CREATE, "bb.users.create", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let input = req.user.as_option();
        let outcome = self.create_account(&ctx, ws, input).await;
        let audit = outcome.as_ref().map(audit_user).map_err(Clone::clone);
        ProjectAudit {
            started,
            method: CREATE,
            parent: format!("workspaces/{ws}"),
            resource: input.map(|u| u.name.clone()).unwrap_or_default(),
            request: input
                .map(|u| json!({"user":audit_user(u)}))
                .unwrap_or_else(|| json!({})),
        }
        .write(self, &ctx, &access.user, access.claims, &audit)
        .await;
        outcome.map(Response::new)
    }

    pub(super) async fn create_account(
        &self,
        ctx: &RequestContext,
        ws: &str,
        input: Option<&User>,
    ) -> Result<User, ConnectError> {
        if self.saas {
            return Err(ConnectError::unimplemented(
                "CreateUser is not available in SaaS mode, add users via workspace IAM policy instead",
            ));
        }
        let user = input.ok_or_else(|| ConnectError::invalid_argument("user must be set"))?;
        if user.email.is_empty() {
            return Err(ConnectError::invalid_argument("email must be set"));
        }
        if user.title.is_empty() {
            return Err(ConnectError::invalid_argument("user title must be set"));
        }
        validate_phone(&user.phone, "phone")?;
        let policy = LoginPolicy::new(
            SessionPolicy::new(self.pool.clone(), self.license.clone()),
            false,
        );
        policy.validate_email(&user.email, ws).await?;
        let resolver = PrincipalResolver::new(self.pool.clone());
        if resolver
            .account(&user.email)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to find user by email: {e}")))?
            .is_some()
        {
            return Err(ConnectError::already_exists(format!(
                "email {} exists",
                user.email
            )));
        }
        let password = if user.password.is_empty() {
            Onboarding::Provider
        } else {
            let restriction = policy
                .restriction(ws, &ProvisionSettings::from_env().email_config)
                .await?;
            validate_password(&user.password, restriction.password_restriction.as_ref())?;
            Onboarding::Signup(user.password.clone())
        };
        let iam = resolver.iam_policy(ws).await.map_err(|e| {
            ConnectError::internal(format!("failed to get workspace IAM policy: {e}"))
        })?;
        if iam["bindings"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|b| b["members"].as_array().into_iter().flatten())
            .any(|member| member == "allUsers")
        {
            self.guard_seats(ws).await?;
        }
        let account = self
            .create_login_user(
                user.email.clone(),
                user.title.clone(),
                user.phone.clone(),
                password,
            )
            .await?;
        self.render_users(ctx, ws, vec![&account])
            .await?
            .pop()
            .ok_or_else(|| ConnectError::internal("missing created user"))
    }
}
