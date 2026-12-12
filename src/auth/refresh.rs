use super::{
    headers,
    principal::PrincipalResolver,
    service::AuthService,
    session_policy::{self, SessionPolicy},
    tokens,
};
use crate::store::{request::RequestDb, workspaces::WorkspaceStore};
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const REFRESH_PATH: &str = "/bytebase.v1.AuthService/Refresh";
#[derive(Clone)]
pub(crate) struct RefreshDeadline(pub Instant);
impl AuthService {
    pub(super) async fn consume_session(
        &self,
        refresh: &str,
        deadline: Option<Instant>,
    ) -> Result<Option<(String, SystemTime)>, String> {
        let mut rows = RequestDb::new(self.pool.clone(), deadline)
            .query(
                "DELETE FROM web_refresh_token WHERE token_hash=$1 RETURNING user_email,expires_at"
                    .into(),
                vec![Box::new(tokens::hash_token(refresh))],
            )
            .await
            .map_err(|e| format!("failed to get and delete web refresh token: {e}"))?;
        rows.pop()
            .map(|row| {
                Ok((
                    row.try_get(0).map_err(|e| e.to_string())?,
                    row.try_get(1).map_err(|e| e.to_string())?,
                ))
            })
            .transpose()
    }

    pub(super) async fn refresh(&self, ctx: RequestContext, _: Empty) -> ServiceResult<Empty> {
        // Source authentication rejects malformed headers before dispatch, even for anonymous methods.
        let access = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let refresh = headers::refresh_token(ctx.headers());
        if refresh.is_empty() {
            return Err(ConnectError::unauthenticated("refresh token not found"));
        }
        let deadline = ctx
            .extensions()
            .get::<RefreshDeadline>()
            .map(|v| v.0)
            .or_else(|| ctx.deadline());
        let (email, expires) = self
            .consume_session(&refresh, deadline)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get refresh token: {e}")))?
            .ok_or_else(|| ConnectError::unauthenticated("invalid refresh token"))?;
        if SystemTime::now() > expires {
            return Err(ConnectError::unauthenticated("refresh token expired"));
        }
        let user = PrincipalResolver::new(self.pool.clone())
            .user_for_refresh(&email, deadline)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get user: {e}")))?;
        let Some(user) = user.filter(|u| !u.deleted) else {
            return Err(ConnectError::unauthenticated("user not found"));
        };
        if access.is_empty() {
            return Err(ConnectError::unauthenticated(
                "access token cookie required for refresh",
            ));
        }
        let claims =
            tokens::extract_for_refresh(&access, self.secret.as_bytes()).map_err(|_| {
                ConnectError::unauthenticated("failed to extract workspace from access token")
            })?;
        if claims.workspace_id.is_empty() {
            return Err(ConnectError::unauthenticated(
                "failed to extract workspace from access token",
            ));
        }
        if claims.subject != email {
            return Err(ConnectError::unauthenticated(
                "access token does not match refresh token",
            ));
        }
        let workspace = claims.workspace_id;
        let workspaces = WorkspaceStore::new(self.pool.clone())
            .list_until(Some(&workspace), &user.email, !self.saas, deadline)
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to verify workspace membership: {e}"))
            })?;
        if workspaces.is_empty() {
            return Err(ConnectError::unauthenticated(format!(
                "user {:?} is no longer a member of workspace {:?}",
                user.email, workspace
            )));
        }
        let policy =
            SessionPolicy::new(self.pool.clone(), self.license.clone()).with_deadline(deadline);
        let durations = policy
            .durations(&workspace, session_policy::now_seconds())
            .await;
        let expiration = SystemTime::now()
            .checked_add(Duration::from_nanos(durations.access_ns as u64))
            .ok_or_else(|| ConnectError::internal("failed to generate access token"))?;
        let exp = expiration
            .duration_since(UNIX_EPOCH)
            .map_err(|e| ConnectError::internal(e.to_string()))?
            .as_secs() as i64;
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| ConnectError::internal(e.to_string()))?
            .as_secs() as i64;
        let access = tokens::mint(
            &email,
            &workspace,
            self.secret.as_bytes(),
            issued,
            exp - issued,
            tokens::TokenKind::Web,
        )
        .map_err(|e| ConnectError::internal(format!("failed to generate access token: {e}")))?;
        let origin = ctx
            .header("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let [access_cookie, refresh_cookie] = policy
            .issue_session_cookies(origin, &email, &workspace, &access, expires)
            .await?;
        Ok(Response::new(Empty::default())
            .with_header("set-cookie", access_cookie)
            .with_header("set-cookie", refresh_cookie))
    }
}

impl SessionPolicy {
    pub(super) async fn issue_session_cookies(
        &self,
        origin: &str,
        email: &str,
        workspace: &str,
        access: &str,
        expires: SystemTime,
    ) -> Result<[String; 2], ConnectError> {
        let cookie_duration = self
            .durations(workspace, session_policy::now_seconds())
            .await
            .refresh_ns;
        let access_cookie =
            session_policy::access_cookie(origin, access, SystemTime::now(), cookie_duration);
        let new_refresh = tokens::generate_opaque_token().map_err(|e| {
            ConnectError::internal(format!("failed to generate refresh token: {e}"))
        })?;
        RequestDb::new(self.pool.clone(), self.deadline).query("INSERT INTO web_refresh_token (token_hash,user_email,expires_at) VALUES ($1,$2,$3) RETURNING token_hash".into(),vec![Box::new(tokens::hash_token(&new_refresh)),Box::new(email.to_owned()),Box::new(expires)]).await
            .map_err(|e|ConnectError::internal(format!("failed to create refresh token: failed to create web refresh token: {e}")))?;
        let remaining = match expires.duration_since(SystemTime::now()) {
            Ok(d) => d.as_nanos().min(i64::MAX as u128) as i64,
            Err(e) => -(e.duration().as_nanos().min(i64::MAX as u128) as i64),
        };
        Ok([
            access_cookie,
            session_policy::refresh_cookie(origin, &new_refresh, remaining),
        ])
    }
}
