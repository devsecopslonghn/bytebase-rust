use super::{
    headers,
    project_create::ProjectAudit,
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{
        ExportVCSProviderUsersRequest, ExportVCSProviderUsersResponse, GetSubscriptionRequest,
        PlanType, Subscription, UploadLicenseRequest,
    },
};
use crate::store::request::RequestDb;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(super) const GET: &str = "/bytebase.v1.SubscriptionService/GetSubscription";
pub(super) const EXPORT: &str = "/bytebase.v1.SubscriptionService/ExportVCSProviderUsers";

impl AuthService {
    pub(super) async fn get_subscription(
        &self,
        ctx: RequestContext,
        _req: GetSubscriptionRequest,
    ) -> ServiceResult<Subscription> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (_, claims) = self.authenticate_access(&token).await?;
        let ws = claims.workspace_id;
        Ok(Response::new(
            self.effective_subscription(&ctx, ws, true).await,
        ))
    }
    async fn effective_subscription(
        &self,
        ctx: &RequestContext,
        ws: String,
        etag: bool,
    ) -> Subscription {
        let policy = SessionPolicy::new(self.pool.clone(), self.license.clone())
            .with_deadline(ctx.deadline());
        let sub = policy.effective(&ws, now_seconds()).await;
        let plan = match sub.plan.as_str() {
            "TEAM" => PlanType::TEAM,
            "ENTERPRISE" => PlanType::ENTERPRISE,
            _ => PlanType::FREE,
        };
        let mut result = Subscription {
            plan: plan.into(),
            seats: sub.seats,
            instances: sub.instances,
            active_instances: sub.active_instances,
            org_name: sub.org_name,
            ha: sub.ha,
            trialing: sub.trialing,
            ..Default::default()
        };
        if let Some(time) = sub.expires {
            result.expires_time = Timestamp {
                seconds: time as i64,
                ..Default::default()
            }
            .into();
        }
        if etag && plan != PlanType::FREE {
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            let sql = "SELECT floor(extract(epoch FROM updated_at)*1000)::bigint::text FROM subscription WHERE workspace=$1";
            if let Ok(rows) = db.query(sql.into(), vec![Box::new(ws)]).await
                && let Some(row) = rows.first()
            {
                result.etag = row.get(0)
            }
        }
        result
    }
    pub(super) async fn export_vcs_users(
        &self,
        ctx: RequestContext,
        _req: ExportVCSProviderUsersRequest,
    ) -> ServiceResult<ExportVCSProviderUsersResponse> {
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(&ctx, EXPORT, "bb.subscription.manage", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let result = csv(RequestDb::new(self.pool.clone(), ctx.deadline()), ws).await;
        let audit = result.as_ref().map(|_| json!({})).map_err(Clone::clone);
        ProjectAudit {
            started,
            method: EXPORT,
            parent: format!("workspaces/{ws}"),
            resource: String::new(),
            request: json!({}),
        }
        .write(self, &ctx, &access.user, access.claims, &audit)
        .await;
        result.map(|content| {
            Response::new(ExportVCSProviderUsersResponse {
                content,
                ..Default::default()
            })
        })
    }
}

fn field(out: &mut String, text: &str) {
    let formula = matches!(
        text.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r' | b'\n')
    );
    let quote = text.contains([',', '"', '\r', '\n'])
        || text == "\\."
        || (!formula && text.starts_with(char::is_whitespace));
    if quote {
        out.push('"')
    }
    if formula {
        out.push('\'')
    }
    for c in text.chars() {
        if c == '"' {
            out.push(c)
        }
        out.push(c)
    }
    if quote {
        out.push('"')
    }
}

async fn csv(db: RequestDb, workspace: &str) -> Result<Vec<u8>, ConnectError> {
    let sql = r#"SELECT vcs_type,user_id,payload::text,
        to_char(last_seen_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')
        FROM vcs_provider_user WHERE workspace=$1 AND last_seen_at>=now()-interval '2160 hours'
        ORDER BY last_seen_at DESC"#;
    let error = |e: String| {
        ConnectError::internal(format!("failed to list active VCS provider users: {e}"))
    };
    let rows = db
        .query(sql.into(), vec![Box::new(workspace.to_owned())])
        .await
        .map_err(|e| error(e.to_string()))?;
    let mut out = "vcs_type,user_id,user_name,display_name,last_seen_at\n".to_string();
    for row in rows {
        let provider: &str = row.get(0);
        if !matches!(
            provider,
            "VCS_TYPE_UNSPECIFIED" | "GITHUB" | "GITLAB" | "BITBUCKET" | "AZURE_DEVOPS"
        ) {
            return Err(error(format!("unknown VCS type {provider:?}")));
        }
        let payload: Value = serde_json::from_str(row.get(2)).map_err(|e| error(e.to_string()))?;
        out.push_str(provider);
        for text in [
            row.get(1),
            payload["userName"].as_str().unwrap_or_default(),
            payload["displayName"].as_str().unwrap_or_default(),
            row.get(3),
        ] {
            out.push(',');
            field(&mut out, text)
        }
        out.push('\n')
    }
    Ok(out.into_bytes())
}

pub(super) const UPLOAD: &str = "/bytebase.v1.SubscriptionService/UploadLicense";
impl AuthService {
    pub(super) async fn upload_license(
        &self,
        ctx: RequestContext,
        req: UploadLicenseRequest,
    ) -> ServiceResult<Subscription> {
        let started = std::time::Instant::now();
        let access = self
            .authorize_projects(&ctx, UPLOAD, "bb.subscription.manage", &[])
            .await?;
        let ws = &access.claims.workspace_id;
        let result = self.store_license(&ctx, ws, req.license).await;
        ProjectAudit {
            started,
            method: UPLOAD,
            parent: format!("workspaces/{ws}"),
            resource: String::new(),
            request: json!({}),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
    async fn store_license(
        &self,
        ctx: &RequestContext,
        ws: &str,
        license: String,
    ) -> Result<Subscription, ConnectError> {
        if self.saas {
            return Err(ConnectError::unimplemented(
                "use purchase APIs in SaaS mode",
            ));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let now = now_seconds();
        if !license.is_empty() {
            if license.split('.').count() != 3 {
                return Err(ConnectError::invalid_argument(
                    "token is malformed: token contains an invalid number of segments",
                ));
            }
            let sub = self
                .license
                .parse(&license, ws, now)
                .map_err(ConnectError::invalid_argument)?;
            if let Some(exp) = sub.expires.filter(|v| *v < now) {
                let sql = "SELECT to_char(to_timestamp($1) AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') || ' +0000 UTC'";
                let row = db
                    .query(sql.into(), vec![Box::new(exp)])
                    .await
                    .map_err(|e| ConnectError::internal(e.to_string()))?
                    .remove(0);
                return Err(ConnectError::invalid_argument(format!(
                    "license has expired at {}",
                    row.get::<_, &str>(0)
                )));
            }
        }
        let sql = "UPDATE setting SET value=CASE WHEN $2::text='' THEN value-'license' ELSE jsonb_set(value,'{license}',to_jsonb($2::text)) END WHERE workspace=$1 AND name='SYSTEM' RETURNING 1";
        let rows = db
            .query(sql.into(), vec![Box::new(ws.to_owned()), Box::new(license)])
            .await
            .map_err(|_| {
                ConnectError::internal("failed to store license: failed to upsert system setting")
            })?;
        if rows.is_empty() {
            return Err(ConnectError::internal(
                "failed to store license: system setting not found",
            ));
        }
        Ok(self.effective_subscription(ctx, ws.to_owned(), false).await)
    }
}
