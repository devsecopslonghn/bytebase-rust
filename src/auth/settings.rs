pub(super) mod update;
use super::{
    headers, permissions,
    principal::PrincipalResolver,
    service::AuthService,
    wire::bytebase::v1::{GetSettingRequest, ListSettingsRequest, ListSettingsResponse, Setting},
};
use crate::store::{metadata_json, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(super) const LIST: &str = "/bytebase.v1.SettingService/ListSettings";
pub(super) const GET: &str = "/bytebase.v1.SettingService/GetSetting";

fn mapping(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "WORKSPACE_PROFILE" => ("WorkspaceProfileSetting", "workspaceProfile"),
        "WORKSPACE_APPROVAL" => ("WorkspaceApprovalSetting", "workspaceApproval"),
        "MCP" => ("MCPSetting", "mcp"),
        "ENVIRONMENT" => ("EnvironmentSetting", "environment"),
        "SEMANTIC_TYPES" => ("SemanticTypeSetting", "semanticType"),
        "DATA_CLASSIFICATION" => ("DataClassificationSetting", "dataClassification"),
        "EMAIL" => ("EmailSetting", "email"),
        "AI" => ("AISetting", "ai"),
        "APP_IM" => ("AppIMSetting", "appIm"),
        "EXPORT" => ("ExportSetting", "export"),
        _ => return None,
    })
}

fn configured(data: &Value, key: &str) -> bool {
    data[key].as_str().is_some_and(|s| !s.is_empty())
}
fn project(data: &Value, keys: &[&str]) -> Value {
    let mut value = json!({});
    for key in keys {
        if let Some(v) = data.get(*key) {
            value[*key] = v.clone()
        }
    }
    value
}

// Normalize aliases through the storage descriptor before projecting public fields.
fn render(name: &str, raw: &str) -> Result<Setting, ConnectError> {
    let (message, field) =
        mapping(name).ok_or_else(|| ConnectError::invalid_argument("unknown setting"))?;
    let data = metadata_json::decode(&format!("bytebase.store.{message}"), raw)
        .map_err(|_| ConnectError::internal(format!("failed to unmarshal setting {name}")))?;
    let data = json!(data);
    let value = match name {
        "WORKSPACE_PROFILE" => {
            let mut v = project(
                &data,
                &[
                    "externalUrl",
                    "disallowSignup",
                    "refreshTokenDuration",
                    "accessTokenDuration",
                    "inactiveSessionTimeout",
                    "maximumRoleExpiration",
                    "maximumRequestExpiration",
                    "domains",
                    "enforceIdentityDomain",
                    "databaseChangeMode",
                    "disallowPasswordSignin",
                    "allowEmailCodeSignin",
                    "enableMetricCollection",
                    "enableAuditLogStdout",
                    "watermark",
                    "passwordRestriction",
                    "announcement",
                    "enableDebug",
                    "sqlResultSize",
                    "queryTimeout",
                    "sqlEditorThemeId",
                    "sqlEditorCustomTheme",
                ],
            );
            v["requireMfa"] = json!(data["require2fa"] == true);
            v["directorySyncTokenConfigured"] = json!(configured(&data, "directorySyncTokenHash"));
            v
        }
        "APP_IM" => {
            let settings = data["settings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|item| {
                    let mut v = project(item, &["type"]);
                    if let Some(
                        t @ ("SLACK" | "FEISHU" | "WECOM" | "LARK" | "DINGTALK" | "TEAMS"),
                    ) = item["type"].as_str()
                    {
                        v[t.to_ascii_lowercase()] = json!({})
                    }
                    v
                })
                .collect::<Vec<_>>();
            json!({"settings":settings})
        }
        "AI" => project(
            &data,
            &[
                "enabled",
                "provider",
                "endpoint",
                "model",
                "version",
                "sqlReviewEnabled",
            ],
        ),
        "EMAIL" => {
            let mut v = project(&data, &["from", "fromName", "type"]);
            if let Some(config) = data.get("smtp") {
                v["smtp"] = project(
                    config,
                    &["host", "port", "username", "encryption", "authentication"],
                )
            }
            v
        }
        "EXPORT" => {
            let mut v = json!({});
            if let Some(config) = data.get("sharepoint") {
                v["sharepoint"] = project(config, &["clientId", "tenantId"]);
                v["sharepoint"]["clientSecretSet"] = json!(configured(config, "clientSecret"));
            }
            v
        }
        "ENVIRONMENT" => {
            let mut v = data;
            if let Some(envs) = v["environments"].as_array_mut() {
                for e in envs {
                    e["name"] = json!(format!(
                        "environments/{}",
                        e["id"].as_str().unwrap_or_default()
                    ))
                }
            }
            v
        }
        "WORKSPACE_APPROVAL" => {
            let mut v = data;
            if let Some(rules) = v["rules"].as_array_mut() {
                rules.retain(|r| r["source"] != "EXPORT_DATA")
            }
            v
        }
        _ => data,
    };
    serde_json::from_value(json!({"name":format!("settings/{name}"),"value":{(field):value}}))
        .map_err(|_| ConnectError::internal(format!("failed to convert setting {name}")))
}

impl AuthService {
    pub(super) async fn list_settings(
        &self,
        ctx: RequestContext,
        _req: ListSettingsRequest,
    ) -> ServiceResult<ListSettingsResponse> {
        let access = self
            .authorize_projects(&ctx, LIST, "bb.settings.list", &[])
            .await?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let rows = db
            .query(
                "SELECT name,value::text FROM setting WHERE workspace=$1 AND name<>'SYSTEM'".into(),
                vec![Box::new(access.claims.workspace_id)],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to list settings: {e}")))?;
        let settings = rows
            .iter()
            .filter(|r| mapping(r.get(0)).is_some())
            .map(|r| render(r.get(0), r.get(1)))
            .collect::<Result<_, _>>()?;
        Ok(Response::new(ListSettingsResponse {
            settings,
            ..Default::default()
        }))
    }
    pub(super) async fn get_setting(
        &self,
        ctx: RequestContext,
        req: GetSettingRequest,
    ) -> ServiceResult<Setting> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let name = req
            .name
            .strip_prefix("settings/")
            .filter(|n| !n.contains('/'))
            .ok_or_else(|| {
                ConnectError::invalid_argument(format!(
                    "setting name is invalid: invalid request {:?}",
                    req.name
                ))
            })?;
        if name.is_empty() {
            return Err(ConnectError::invalid_argument("setting name is empty"));
        }
        if mapping(name).is_none() && name != "SETTING_NAME_UNSPECIFIED" {
            return Err(ConnectError::invalid_argument(format!(
                "invalid setting name: invalid setting name: {name}"
            )));
        }
        let permission = match name {
            "ENVIRONMENT" => "bb.settings.getEnvironment",
            "WORKSPACE_PROFILE" => "bb.settings.getWorkspaceProfile",
            _ => "bb.settings.get",
        };
        if !PrincipalResolver::new(self.pool.clone())
            .check_workspace_permission(&claims.workspace_id, &user, self.saas, permission)
            .await
            .map_err(|e| {
                ConnectError::internal(format!("failed to check permission with error: {e}"))
            })?
        {
            return Err(permissions::denied_detail(
                ConnectError::permission_denied(format!(
                    "user does not have permission {permission:?}"
                )),
                GET,
                &[permission],
                &[],
            ));
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let row = db
            .query(
                "SELECT value::text FROM setting WHERE workspace=$1 AND name=$2".into(),
                vec![Box::new(claims.workspace_id), Box::new(name.to_owned())],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get setting: {e}")))?
            .pop()
            .ok_or_else(|| ConnectError::not_found(format!("setting {name} not found")))?;
        render(name, row.get(0)).map(Response::new)
    }
}

pub(super) const TEST_EMAIL: &str = "/bytebase.v1.SettingService/TestEmailSetting";
use super::{
    session_policy::SessionPolicy,
    smtp,
    wire::bytebase::v1::{TestEmailSettingRequest, TestEmailSettingResponse},
};
impl AuthService {
    pub(super) async fn test_email_setting(
        &self,
        ctx: RequestContext,
        req: TestEmailSettingRequest,
    ) -> ServiceResult<TestEmailSettingResponse> {
        let access = self
            .authorize_projects(
                &ctx,
                TEST_EMAIL,
                "bb.settings.set",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let email = req
            .email_setting
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("email_setting is required"))?;
        let mut value = json!(email);
        if value["smtp"].is_object() && !configured(&value["smtp"], "password") {
            let policy = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline());
            if let Ok(Some(stored)) = policy
                .optional_setting(
                    &access.claims.workspace_id,
                    "EMAIL",
                    "bytebase.store.EmailSetting",
                )
                .await
            {
                let stored = json!(stored);
                if let Some(password) = stored["smtp"]["password"].as_str() {
                    value["smtp"]["password"] = json!(password)
                }
            }
        }
        let config: smtp::Setting = serde_json::from_value(value)
            .map_err(|_| ConnectError::invalid_argument("invalid email setting"))?;
        let result =
            match (&config.kind[..], &config.smtp) {
                ("SMTP", Some(sender)) => sender
                    .send(
                        &config,
                        &req.to,
                        "Bytebase email config test",
                        "This is a test email from Bytebase to verify your email configuration.",
                    )
                    .await,
                ("SMTP", None) => Err("smtp config is nil".into()),
                _ => Err("unsupported email type: TYPE_UNSPECIFIED".into()),
            };
        Ok(Response::new(TestEmailSettingResponse {
            success: result.is_ok(),
            error: result.err().unwrap_or_default(),
            ..Default::default()
        }))
    }
}
