use super::{
    headers,
    login_policy::validate_end_user_email,
    password_credentials::lowercase_email,
    principal::{Principal, PrincipalKind},
    service::AuthService,
    session_policy::SessionPolicy,
    wire::bytebase::v1::{BatchGetUsersRequest, BatchGetUsersResponse, GetUserRequest, User},
};
use crate::store::{metadata_json, request::RequestDb};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use std::collections::{HashMap, HashSet};

pub(super) const GET: &str = "/bytebase.v1.UserService/GetUser";
pub(super) const CURRENT: &str = "/bytebase.v1.UserService/GetCurrentUser";
pub(super) const BATCH: &str = "/bytebase.v1.UserService/BatchGetUsers";

fn email(name: &str) -> Result<&str, ConnectError> {
    if name.split('/').count() != 2 {
        return Err(ConnectError::invalid_argument(format!(
            "invalid request {name:?}"
        )));
    }
    let email = name
        .strip_prefix("users/")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!("invalid prefix \"users/\" in request {name:?}"))
        })?;
    validate_end_user_email(email)?;
    Ok(email)
}

fn principal(row: &tokio_postgres::Row) -> Result<Principal, serde_json::Error> {
    Ok(Principal {
        id: row.get(0),
        email: row.get(1),
        name: row.get(2),
        phone: row.get(3),
        deleted: row.get(4),
        profile: metadata_json::decode("bytebase.store.UserProfile", row.get(5))?,
        mfa: metadata_json::decode("bytebase.store.MFAConfig", row.get(6))?,
        created_at: row.get(7),
        kind: PrincipalKind::EndUser,
        password_hash: String::new(),
    })
}

fn conversion(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(format!("failed to convert user: {e}"))
}

impl AuthService {
    pub(super) async fn current_user(&self, ctx: RequestContext, _: Empty) -> ServiceResult<User> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self
            .authenticate_access(&token)
            .await
            .map_err(|_| ConnectError::unauthenticated("authenticated user not found"))?;
        let ws = &claims.workspace_id;
        let value = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .login_user(&user, ws, ws)
            .await
            .map_err(conversion)?;
        serde_json::from_value(value)
            .map(Response::new)
            .map_err(conversion)
    }
    pub(super) async fn get_user(
        &self,
        ctx: RequestContext,
        req: GetUserRequest,
    ) -> ServiceResult<User> {
        self.users_by_name(ctx, GET, &[req.name])
            .await?
            .pop()
            .map(Response::new)
            .ok_or_else(|| ConnectError::internal("missing user result"))
    }
    pub(super) async fn batch_users(
        &self,
        ctx: RequestContext,
        req: BatchGetUsersRequest,
    ) -> ServiceResult<BatchGetUsersResponse> {
        let users = self.users_by_name(ctx, BATCH, &req.names).await?;
        Ok(Response::new(BatchGetUsersResponse {
            users,
            ..Default::default()
        }))
    }

    async fn users_by_name(
        &self,
        ctx: RequestContext,
        method: &str,
        names: &[String],
    ) -> Result<Vec<User>, ConnectError> {
        let access = self
            .authorize_projects(&ctx, method, "bb.users.get", &[])
            .await?;
        if names.is_empty() {
            return Ok(vec![]);
        }
        let ws = access.claims.workspace_id;
        let emails = names
            .iter()
            .map(|name| email(name).map(lowercase_email))
            .collect::<Result<Vec<_>, _>>()?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let action = if method == GET {
            "get user"
        } else {
            "batch get users"
        };
        // The pinned SaaS lookup checks direct and allUsers bindings. It does
        // not expand group membership or evaluate binding conditions here.
        let rows = db
            .query(
                "SELECT id,email,name,phone,deleted,profile::text,mfa_config::text,created_at
            FROM principal p WHERE email=ANY($1) AND ($2::text IS NULL OR EXISTS (
                SELECT 1 FROM policy pol,
                jsonb_array_elements(pol.payload->'bindings') binding,
                jsonb_array_elements_text(binding->'members') member
                WHERE pol.workspace=$2 AND pol.resource_type='WORKSPACE' AND pol.type='IAM'
                AND (member='users/'||p.email OR member='allUsers')
            )) ORDER BY created_at"
                    .into(),
                vec![
                    Box::new(emails.clone()),
                    Box::new(self.saas.then(|| ws.clone())),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to {action}: {e}")))?;
        let mut found = HashMap::new();
        for row in &rows {
            let user = principal(row)
                .map_err(|e| ConnectError::internal(format!("failed to {action}: {e}")))?;
            found.insert(user.email.clone(), user);
        }
        let requested: HashSet<_> = found.keys().map(String::as_str).collect();
        let groups = if requested.is_empty() {
            HashMap::new()
        } else {
            SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .user_groups(&ws, &requested)
                .await
                .map_err(conversion)?
        };
        names
            .iter()
            .zip(emails)
            .map(|(name, key)| {
                let user = found.get(&key).ok_or_else(|| {
                    let missing = if method == GET {
                        &name["users/".len()..]
                    } else {
                        name
                    };
                    ConnectError::not_found(format!("user {missing:?} not found"))
                })?;
                let value = SessionPolicy::public_user(
                    user,
                    &ws,
                    groups.get(&key).map(Vec::as_slice).unwrap_or_default(),
                )
                .map_err(conversion)?;
                serde_json::from_value(value).map_err(conversion)
            })
            .collect()
    }
}
