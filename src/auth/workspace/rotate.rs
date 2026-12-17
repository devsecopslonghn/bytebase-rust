use super::{
    AuthService, ProjectAudit, ROTATE, RequestDb, SessionPolicy, now_seconds, parse_workspace_name,
};
use crate::auth::wire::bytebase::v1::{
    RotateDirectorySyncTokenRequest, RotateDirectorySyncTokenResponse,
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use sha2::{Digest, Sha256};

// Only the RPC response can serialize the plaintext. The audit sees {}.
#[derive(serde::Serialize)]
struct IssuedToken {
    #[serde(skip)]
    value: String,
}

impl AuthService {
    pub(in crate::auth) async fn rotate(
        &self,
        ctx: RequestContext,
        req: RotateDirectorySyncTokenRequest,
    ) -> ServiceResult<RotateDirectorySyncTokenResponse> {
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                ROTATE,
                "bb.workspaces.rotateDirectorySyncToken",
                std::slice::from_ref(&req.name),
            )
            .await?;
        let ws = &access.claims.workspace_id;
        let outcome = self.issue_token(&ctx, ws, &req.name).await;
        ProjectAudit {
            started,
            method: ROTATE,
            parent: format!("workspaces/{ws}"),
            resource: req.name.clone(),
            request: serde_json::json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &outcome)
        .await;
        Ok(Response::new(RotateDirectorySyncTokenResponse {
            token: outcome?.value,
            ..Default::default()
        }))
    }

    async fn issue_token(
        &self,
        ctx: &RequestContext,
        ws: &str,
        name: &str,
    ) -> Result<IssuedToken, ConnectError> {
        let id = parse_workspace_name(name).map_err(|e| {
            ConnectError::invalid_argument(format!("invalid workspace name {name:?}: {e}"))
        })?;
        if id != ws {
            return Err(ConnectError::permission_denied("workspace mismatch"));
        }
        let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline())
            .effective(ws, now_seconds())
            .await;
        if !plan.feature_enabled("FEATURE_DIRECTORY_SYNC") {
            return Err(ConnectError::permission_denied(
                "feature FEATURE_DIRECTORY_SYNC is a ENTERPRISE feature, please upgrade to access it",
            ));
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|_| ConnectError::internal("failed to generate directory sync token"))?;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let h = data_encoding::HEXLOWER.encode(&bytes);
        let value = format!(
            "{}-{}-{}-{}-{}",
            &h[..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..]
        );
        let hash = data_encoding::HEXLOWER.encode(&Sha256::digest(value.as_bytes()));
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        crate::store::directory_sync::store_hash(&db, ws.to_owned(), hash)
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to store directory sync token: {e}"))
            })?;
        Ok(IssuedToken { value })
    }
}
