mod approval;
pub(in crate::auth) use approval::environment as approval_environment;
mod classification;
mod environment;
mod im;
mod profile;
mod semantic;
use super::{configured, mapping, render};
use crate::auth::{
    headers, permissions,
    principal::PrincipalResolver,
    project_create::{AuditDetail, ProjectAudit},
    service::AuthService,
    session_policy::{SessionPolicy, now_seconds},
    wire::bytebase::v1::{Setting, UpdateSettingRequest},
};
use crate::store::{metadata_json, request::RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};

pub(in crate::auth) const UPDATE: &str = "/bytebase.v1.SettingService/UpdateSetting";
fn bad(s: impl Into<String>) -> ConnectError {
    ConnectError::invalid_argument(s.into())
}

fn set(dest: &mut Value, source: &Value, key: &str) {
    if let Some(value) = source.get(key) {
        dest[key] = value.clone()
    } else if let Some(obj) = dest.as_object_mut() {
        obj.remove(key);
    }
}

fn merge(
    name: &str,
    mut current: Value,
    input: &Value,
    paths: &[String],
) -> Result<Value, ConnectError> {
    match name {
        "MCP" => {
            if !input.is_object() {
                return Err(bad("mcp setting is required"));
            }
            current = json!({});
            for p in paths {
                if p != "value.mcp.capability" {
                    return Err(bad(format!("invalid update mask path {p:?}")));
                }
                set(&mut current, input, "capability");
            }
            if current["capability"].is_null() {
                return Err(bad("capability must be specified"));
            }
            if current["capability"].is_number() {
                return Err(bad(format!(
                    "unknown capability value {}",
                    current["capability"]
                )));
            }
        }
        "AI" => {
            for p in paths {
                let key = match p.as_str() {
                    "value.ai.enabled" => "enabled",
                    "value.ai.endpoint" => "endpoint",
                    "value.ai.provider" => "provider",
                    "value.ai.api_key" => "apiKey",
                    "value.ai.model" => "model",
                    "value.ai.sql_review_enabled" => "sqlReviewEnabled",
                    _ => return Err(bad(format!("invalid update mask path {p}"))),
                };
                set(&mut current, input, key)
            }
            if current["enabled"] == true {
                if !configured(&current, "endpoint") || !configured(&current, "model") {
                    return Err(bad("API endpoint and model are required"));
                }
                if !configured(&current, "apiKey") {
                    return Err(bad("API key is required"));
                }
            }
        }
        "EXPORT" => {
            let mut sp = current
                .get("sharepoint")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let app = &input["sharepoint"];
            for p in paths {
                match p.as_str() {
                    "value.export.sharepoint.tenant_id" => {
                        sp["tenantId"] = json!(app["tenantId"].as_str().unwrap_or_default().trim())
                    }
                    "value.export.sharepoint.client_id" => {
                        sp["clientId"] = json!(app["clientId"].as_str().unwrap_or_default().trim())
                    }
                    "value.export.sharepoint.client_secret" => {
                        if configured(app, "clientSecret") {
                            set(&mut sp, app, "clientSecret")
                        }
                    }
                    _ => return Err(bad(format!("invalid update mask path {p}"))),
                }
            }
            if !configured(&sp, "tenantId") && !configured(&sp, "clientId") {
                return Ok(json!({}));
            }
            if !["clientId", "tenantId", "clientSecret"]
                .iter()
                .all(|k| configured(&sp, k))
            {
                return Err(bad(
                    "tenant ID, client ID, and client secret are all required",
                ));
            }
            current["sharepoint"] = sp;
        }
        "EMAIL" => {
            if !input.is_object() {
                return Err(bad("email setting is required"));
            }
            for p in paths {
                match p.as_str() {
                    "value.email.from" => set(&mut current, input, "from"),
                    "value.email.from_name" => set(&mut current, input, "fromName"),
                    "value.email.type" => set(&mut current, input, "type"),
                    "value.email.smtp" => {
                        let mut smtp = input
                            .get("smtp")
                            .cloned()
                            .ok_or_else(|| bad("smtp config is required when updating smtp"))?;
                        if !configured(&smtp, "password") {
                            set(&mut smtp, &current["smtp"], "password")
                        }
                        current["smtp"] = smtp
                    }
                    _ => return Err(bad(format!("invalid update mask path {p}"))),
                }
            }
            if !configured(&current, "from") {
                return Err(bad("from address is required"));
            }
            if current["type"] != "SMTP" {
                return Err(bad("unsupported email type: TYPE_UNSPECIFIED"));
            }
            let smtp = &current["smtp"];
            if smtp.is_null() {
                return Err(bad("smtp config is required when type is SMTP"));
            }
            if !configured(smtp, "host") {
                return Err(bad("smtp host is required"));
            }
            if smtp["port"].as_i64().unwrap_or_default() <= 0 {
                return Err(bad("smtp port must be positive"));
            }
        }
        _ => {
            return Err(ConnectError::unimplemented(
                "setting update is not implemented",
            ));
        }
    }
    Ok(current)
}

// Serialize through the JSON writer so float32 channels retain their
// shortest decimal representation in stored settings and audit events.
fn wire_json(message: &impl serde::Serialize) -> Result<Value, ConnectError> {
    serde_json::to_vec(message)
        .and_then(|b| serde_json::from_slice(&b))
        .map_err(|_| ConnectError::internal("failed to serialize setting"))
}

fn redacted(req: &UpdateSettingRequest) -> Result<Value, ConnectError> {
    let mut request = wire_json(req)?;
    for (pointer, key) in [
        ("/setting/value/ai", "apiKey"),
        ("/setting/value/email/smtp", "password"),
        ("/setting/value/export/sharepoint", "clientSecret"),
    ] {
        if let Some(map) = request.pointer_mut(pointer).and_then(Value::as_object_mut) {
            map.remove(key);
        }
    }
    if let Some(map) = request
        .pointer_mut("/setting/value")
        .and_then(Value::as_object_mut)
    {
        if let Some(data) = map.get_mut("appIm") {
            im::redact(data);
        }
        if let Some(data) = map.get_mut("semanticType") {
            semantic::redact(data);
        }
        map.retain(|k, _| {
            matches!(
                k.as_str(),
                "ai" | "email"
                    | "export"
                    | "mcp"
                    | "environment"
                    | "dataClassification"
                    | "workspaceProfile"
                    | "appIm"
                    | "workspaceApproval"
                    | "semanticType"
            )
        });
    }
    Ok(request)
}

fn apply(
    req: &UpdateSettingRequest,
    name: &str,
    old: Option<&str>,
    enterprise: bool,
    saas: bool,
) -> Result<(Setting, String), ConnectError> {
    if old.is_none() && !req.allow_missing {
        return Err(ConnectError::not_found(format!("setting {name} not found")));
    }
    if name == "SEMANTIC_TYPES" {
        return semantic::prepare(req, old.unwrap_or("{}"));
    }
    if name == "WORKSPACE_APPROVAL" {
        return approval::prepare(req, enterprise);
    }
    if name == "ENVIRONMENT" {
        return environment::prepare(req, enterprise);
    }
    if name == "DATA_CLASSIFICATION" {
        return classification::prepare(req, enterprise);
    }
    let (message, key) = mapping(name).ok_or_else(|| bad("unknown setting"))?;
    let feature = |name: &str| {
        ConnectError::permission_denied(format!(
            "feature {name} is a ENTERPRISE feature, please upgrade to access it"
        ))
    };
    if name == "EXPORT" {
        if saas {
            return Err(bad("SharePoint export is not available in Bytebase Cloud"));
        }
        if !enterprise {
            return Err(feature("FEATURE_SHAREPOINT_EXPORT"));
        }
    }
    if name == "EMAIL" && saas {
        return Err(bad("email setting cannot be changed in SaaS mode"));
    }
    let mask = req
        .update_mask
        .as_option()
        .ok_or_else(|| bad("update mask is required"))?;
    let value = json!(req.setting.value);
    let input = &value[key];
    if name == "AI" {
        if saas && mask.paths != ["value.ai.sql_review_enabled"] {
            return Err(bad("only the AI SQL review can be changed in SaaS mode"));
        }
        if !enterprise
            && input["sqlReviewEnabled"] == true
            && mask
                .paths
                .iter()
                .any(|p| p == "value.ai.sql_review_enabled")
        {
            return Err(feature("FEATURE_AI_SQL_REVIEW"));
        }
    }
    let normalize = |text: &str| {
        metadata_json::decode(&format!("bytebase.store.{message}"), text)
            .map(|v| json!(v))
            .map_err(|_| ConnectError::internal(format!("failed to decode setting {name}")))
    };
    let current = normalize(old.unwrap_or("{}"))?;
    let merged = merge(name, current, input, &mask.paths)?;
    let raw = normalize(&merged.to_string())?.to_string();
    let response = if req.validate_only && name != "EXPORT" {
        req.setting
            .as_option()
            .ok_or_else(|| bad("setting is required"))?
            .clone()
    } else {
        render(name, &raw)?
    };
    Ok((response, raw))
}

impl AuthService {
    pub(in crate::auth) async fn update_setting(
        &self,
        ctx: RequestContext,
        req: UpdateSettingRequest,
    ) -> ServiceResult<Setting> {
        let started = std::time::Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = claims.workspace_id.clone();
        let resource = req.setting.name.clone();
        let name = resource
            .strip_prefix("settings/")
            .unwrap_or_default()
            .to_owned();
        let permission = match name.as_str() {
            "ENVIRONMENT" => "bb.settings.setEnvironment",
            "WORKSPACE_PROFILE" => "bb.settings.setWorkspaceProfile",
            _ => "bb.settings.set",
        };
        let preview = req.validate_only;
        let request = redacted(&req)?;
        let mut audit = None;
        let result = async {
            if name.is_empty() {
                return Err(bad("setting name is empty"));
            }
            if mapping(&name).is_none() {
                return Err(bad(format!(
                    "invalid setting name: invalid setting name: {name}"
                )));
            }
            let saas = self.saas;
            if !PrincipalResolver::new(self.pool.clone())
                .check_workspace_permission(&ws, &user, saas, permission)
                .await
                .map_err(|e| ConnectError::internal(e.to_string()))?
            {
                audit = Some(AuditDetail::PolicyDenial(permission));
                return Err(permissions::denied_detail(
                    ConnectError::permission_denied(format!(
                        "user does not have permission {permission:?}"
                    )),
                    UPDATE,
                    &[permission],
                    &[],
                ));
            }
            if !matches!(
                name.as_str(),
                "MCP"
                    | "AI"
                    | "EMAIL"
                    | "EXPORT"
                    | "ENVIRONMENT"
                    | "DATA_CLASSIFICATION"
                    | "WORKSPACE_PROFILE"
                    | "APP_IM"
                    | "WORKSPACE_APPROVAL"
                    | "SEMANTIC_TYPES"
            ) {
                return Err(ConnectError::unimplemented(
                    "setting update is not implemented",
                ));
            }
            let plan = SessionPolicy::new(self.pool.clone(), self.license.clone())
                .with_deadline(ctx.deadline())
                .effective(&ws, now_seconds())
                .await;
            let licensed = plan.feature_enabled(if name == "WORKSPACE_APPROVAL" {
                "FEATURE_APPROVAL_WORKFLOW"
            } else if name == "DATA_CLASSIFICATION" {
                "FEATURE_DATA_CLASSIFICATION"
            } else if name == "ENVIRONMENT" {
                "FEATURE_ENVIRONMENT_TIERS"
            } else if name == "EXPORT" {
                "FEATURE_SHAREPOINT_EXPORT"
            } else {
                "FEATURE_AI_SQL_REVIEW"
            });
            let db = RequestDb::new(self.pool.clone(), ctx.deadline());
            // Provider requests must complete before the row lock is taken.
            let messaging = if name == "APP_IM" {
                let row = db
                    .query(
                        "SELECT value::text FROM setting WHERE workspace=$1 AND name='APP_IM'"
                            .into(),
                        vec![Box::new(ws.clone())],
                    )
                    .await
                    .map_err(|_| ConnectError::internal("failed to read APP_IM"))?
                    .pop();
                if let Some(row) = row {
                    let mut value = wire_json(&render("APP_IM", row.get(0))?)?;
                    value["@type"] = json!("type.googleapis.com/bytebase.v1.Setting");
                    audit = Some(AuditDetail::ServiceData(value));
                } else if !req.allow_missing {
                    return Err(ConnectError::not_found("setting APP_IM not found"));
                }
                Some(im::Changes::preflight(&req, &user.email, &user.phone).await?)
            } else {
                None
            };
            let (before, outcome) = persist(
                db,
                ws.clone(),
                name,
                req,
                licensed,
                messaging,
                profile::Policy {
                    plan,
                    saas,
                    managed_url: self.external_url.is_some(),
                },
            )
            .await?;
            audit = before.map(AuditDetail::ServiceData);
            outcome
        }
        .await;
        if !preview {
            let event = ProjectAudit {
                started,
                method: UPDATE,
                parent: format!("workspaces/{ws}"),
                resource,
                request,
            };
            if let Ok(setting) = &result
                && setting.name == "settings/SEMANTIC_TYPES"
            {
                let mut response = wire_json(setting)?;
                if let Some(data) = response.pointer_mut("/value/semanticType") {
                    semantic::redact(data);
                }
                event
                    .write_with_data(self, &ctx, &user, claims, &Ok(response), audit)
                    .await;
            } else {
                event
                    .write_with_data(self, &ctx, &user, claims, &result, audit)
                    .await;
            }
        }
        result.map(Response::new)
    }
}
async fn persist(
    db: RequestDb,
    workspace: String,
    name: String,
    req: UpdateSettingRequest,
    licensed: bool,
    messaging: Option<im::Changes>,
    policy: profile::Policy,
) -> Result<(Option<Value>, Result<Setting, ConnectError>), ConnectError> {
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            // The unique key serializes concurrent first writers. A failed
            // validation rolls the provisional row back with this transaction.
            let inserted = if !req.validate_only && req.allow_missing {
                let insert = "INSERT INTO setting(workspace,name,value)
                VALUES($1,$2,'{}') ON CONFLICT(workspace,name) DO NOTHING";
                tx.execute(insert, &[&workspace, &name]).await? == 1
            } else {
                false
            };
            let select =
                "SELECT value::text FROM setting WHERE workspace=$1 AND name=$2 FOR UPDATE";
            let row = tx.query_opt(select, &[&workspace, &name]).await?;
            let old = row
                .as_ref()
                .filter(|_| !inserted)
                .map(|r| r.get::<_, &str>(0));
            let before = old
                .and_then(|text| render(&name, text).ok())
                .and_then(|setting| {
                    let mut value = wire_json(&setting).ok()?;
                    if let Some(data) = value.pointer_mut("/value/semanticType") {
                        semantic::redact(data);
                    }
                    value["@type"] = json!("type.googleapis.com/bytebase.v1.Setting");
                    Some(value)
                });
            let prepared = if let Some(changes) = messaging {
                match old {
                    Some(raw) => changes.merge(raw),
                    None if req.validate_only => {
                        Err(ConnectError::internal("cannot find setting APP_IM"))
                    }
                    None => Err(ConnectError::not_found("setting APP_IM not found")),
                }
            } else if name == "WORKSPACE_PROFILE" {
                let dependencies = "SELECT
                    EXISTS(SELECT FROM setting WHERE workspace=$1 AND name='EMAIL'),
                    EXISTS(SELECT FROM idp WHERE workspace=$1)";
                let row = tx.query_one(dependencies, &[&workspace]).await?;
                match old {
                    Some(raw) => profile::prepare(&req, raw, &policy, row.get(0), row.get(1)),
                    None => Err(ConnectError::not_found(
                        "setting WORKSPACE_PROFILE not found",
                    )),
                }
            } else {
                apply(&req, &name, old, licensed, policy.saas)
            };
            let (response, raw) = match prepared {
                Ok(v) => v,
                Err(e) => {
                    tx.rollback().await?;
                    return Ok((before, Err(e)));
                }
            };
            if !req.validate_only {
                if name == "ENVIRONMENT" {
                    environment::detach(&tx, &workspace, old.unwrap_or("{}"), &raw).await?;
                }
                if name == "DATA_CLASSIFICATION" {
                    classification::assign(&tx, &workspace, &raw).await?;
                }
                let update =
                    "UPDATE setting SET value=$3::text::jsonb WHERE workspace=$1 AND name=$2";
                tx.execute(update, &[&workspace, &name, &raw]).await?;
            }
            tx.commit().await?;
            Ok((before, Ok(response)))
        })
    })
    .await
    .map_err(|_| ConnectError::internal("failed to set setting"))
}
