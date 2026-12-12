use super::{bad, configured, render, wire_json};
use crate::auth::{
    session_policy::Subscription,
    wire::bytebase::v1::{Setting, UpdateSettingRequest},
};
use crate::store::metadata_json;
use connectrpc::ConnectError;
use serde_json::{Value, json};
use std::sync::LazyLock;

pub(super) struct Policy {
    pub plan: Subscription,
    pub saas: bool,
    pub managed_url: bool,
}

fn external_url(raw: &str) -> Result<String, ConnectError> {
    let error = |why: &str| bad(format!("invalid external url: {raw} {why}"));
    let text = raw.trim();
    if !matches!(
        text.split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "http" | "https"
    ) {
        return Err(error("must start with http:// or https://"));
    }
    let host = text
        .split_once("://")
        .map(|(_, s)| s.split(['/', '?', '#']).next().unwrap_or_default())
        .unwrap_or_default();
    if host.is_empty() {
        return Err(error("must name a host"));
    }
    let url = reqwest::Url::parse(text).map_err(|_| error("malformed"))?;
    if host.contains('@') || !url.username().is_empty() || url.password().is_some() {
        return Err(error("must not carry userinfo"));
    }
    if url.query().is_some() {
        return Err(error("must not carry a query string"));
    }
    if url.fragment().is_some() {
        return Err(error("must not carry a fragment"));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn domains(value: &Value) -> Result<(), ConnectError> {
    static VALID: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$").unwrap()
    });
    const BLOCKED: &[&str] = &[
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "yahoo.com",
        "ymail.com",
        "rocketmail.com",
        "aol.com",
        "aim.com",
        "protonmail.com",
        "pm.me",
        "zoho.com",
        "mail.com",
        "gmx.com",
        "gmx.net",
        "163.com",
        "126.com",
        "qq.com",
        "yeah.net",
    ];
    for item in value.as_array().into_iter().flatten() {
        let s = item.as_str().unwrap_or_default();
        if !VALID.is_match(s) {
            return Err(bad(format!("invalid domains, error invalid domain {s:?}")));
        }
        if BLOCKED.contains(&s) {
            return Err(bad(format!(
                "invalid domains, error domain {s:?} is not allowed"
            )));
        }
    }
    Ok(())
}

fn theme(v: &Value) -> Result<(), ConnectError> {
    if v.is_null() {
        return Ok(());
    }
    for (key, field) in [
        ("id", "id"),
        ("name", "name"),
        ("monacoBase", "monaco_base"),
    ] {
        if !configured(v, key) {
            return Err(bad(format!("sql_editor_custom_theme.{field} is required")));
        }
    }
    let tokens = v["tokens"]
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| bad("sql_editor_custom_theme.tokens is required"))?;
    for (key, color) in tokens {
        if !super::environment::opaque(color) {
            return Err(bad(format!("sql_editor_custom_theme token {key} invalid")));
        }
    }
    Ok(())
}

fn seconds(v: &Value) -> i64 {
    v.as_str()
        .and_then(|s| s.trim_end_matches('s').split('.').next()?.parse().ok())
        .unwrap_or_default()
}

impl Policy {
    fn preflight(
        &self,
        field: &str,
        v: &Value,
        email: bool,
        idp: bool,
    ) -> Result<(), ConnectError> {
        if self.saas {
            match field {
                "allow_email_code_signin" => {
                    return Err(bad(
                        "allow_email_code_signin cannot be changed in SaaS mode",
                    ));
                }
                "enable_debug"
                | "disallow_signup"
                | "external_url"
                | "disallow_password_signin"
                | "enable_audit_log_stdout" => {
                    return Err(bad(format!("the {field} cannot be changed in SaaS mode")));
                }
                _ => {}
            }
        }
        let feature = match field {
            "require_mfa" => "FEATURE_TWO_FA",
            "access_token_duration" | "refresh_token_duration" | "inactive_session_timeout" => {
                "FEATURE_TOKEN_DURATION_CONTROL"
            }
            "announcement" => "FEATURE_DASHBOARD_ANNOUNCEMENT",
            "password_restriction" => "FEATURE_PASSWORD_RESTRICTIONS",
            "directory_sync_token" => "FEATURE_DIRECTORY_SYNC",
            "enable_audit_log_stdout" if v == true => "FEATURE_AUDIT_LOG",
            "disallow_signup" if v == true => "FEATURE_DISALLOW_SELF_SERVICE_SIGNUP",
            "enforce_identity_domain" if v == true => "FEATURE_USER_EMAIL_DOMAIN_RESTRICTION",
            "disallow_password_signin" if v == true => "FEATURE_DISALLOW_PASSWORD_SIGNIN",
            "watermark" if v == true => "FEATURE_WATERMARK",
            _ => "",
        };
        if !feature.is_empty() && !self.plan.feature_enabled(feature) {
            let tier = match feature {
                "FEATURE_AUDIT_LOG" | "FEATURE_DISALLOW_SELF_SERVICE_SIGNUP" => "TEAM",
                _ => "ENTERPRISE",
            };
            return Err(ConnectError::permission_denied(format!(
                "feature {feature} is a {tier} feature, please upgrade to access it"
            )));
        }
        match field {
            "external_url" if self.managed_url => {
                return Err(bad(
                    "external URL is managed via --external-url command-line flag and cannot be changed through the UI",
                ));
            }
            "access_token_duration" if (1..60).contains(&seconds(v)) => {
                return Err(bad("access token duration should be at least one minute"));
            }
            "refresh_token_duration" if (1..3600).contains(&seconds(v)) => {
                return Err(bad("refresh token duration should be at least one hour"));
            }
            "password_restriction"
                if !v.is_null() && v["minLength"].as_i64().unwrap_or_default() < 8 =>
            {
                return Err(bad("invalid password minimum length: must be at least 8"));
            }
            "allow_email_code_signin" if v == true && !email => {
                return Err(ConnectError::failed_precondition(
                    "cannot enable email code signin without an EMAIL setting",
                ));
            }
            "disallow_password_signin" if v == true && !idp => {
                return Err(bad(
                    "cannot disallow password signin when no identity provider is set",
                ));
            }
            "announcement" if !v["theme"].is_null() => {
                for key in ["background", "text"] {
                    if !super::environment::opaque(&v["theme"][key]) {
                        return Err(bad(format!("announcement theme {key} invalid")));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub(super) fn prepare(
    req: &UpdateSettingRequest,
    old: &str,
    policy: &Policy,
    email: bool,
    idp: bool,
) -> Result<(Setting, String), ConnectError> {
    let paths = &req
        .update_mask
        .as_option()
        .ok_or_else(|| bad("update mask is required"))?
        .paths;
    let message = wire_json(&req.setting.value)?;
    let payload = &message["workspaceProfile"];
    let mut edits = Vec::new();
    for path in paths {
        let field = path
            .strip_prefix("value.workspace_profile.")
            .unwrap_or_default();
        let key = match field {
            "enable_debug" => "enableDebug",
            "disallow_signup" => "disallowSignup",
            "external_url" => "externalUrl",
            "require_mfa" => "requireMfa",
            "access_token_duration" => "accessTokenDuration",
            "refresh_token_duration" => "refreshTokenDuration",
            "inactive_session_timeout" => "inactiveSessionTimeout",
            "announcement" => "announcement",
            "maximum_request_expiration" => "maximumRequestExpiration",
            "maximum_role_expiration" => "maximumRoleExpiration",
            "domains" => "domains",
            "enforce_identity_domain" => "enforceIdentityDomain",
            "database_change_mode" => "databaseChangeMode",
            "allow_email_code_signin" => "allowEmailCodeSignin",
            "disallow_password_signin" => "disallowPasswordSignin",
            "enable_metric_collection" => "enableMetricCollection",
            "enable_audit_log_stdout" => "enableAuditLogStdout",
            "watermark" => "watermark",
            "password_restriction" => "passwordRestriction",
            "sql_result_size" => "sqlResultSize",
            "query_timeout" => "queryTimeout",
            "sql_editor_theme_id" => "sqlEditorThemeId",
            "sql_editor_custom_theme" => "sqlEditorCustomTheme",
            _ => "",
        };
        let mut value = payload[key].clone();
        policy.preflight(field, &value, email, idp)?;
        if field == "external_url"
            && let Some(raw) = value.as_str().filter(|s| !s.is_empty())
        {
            value = json!(external_url(raw)?);
        }
        edits.push((path, key, value));
    }
    let normalize = |raw: &str| {
        let data = metadata_json::decode("bytebase.store.WorkspaceProfileSetting", raw)
            .map_err(|_| ConnectError::internal("failed to decode workspace profile"))?;
        wire_json(&data)
    };
    let mut current = normalize(old)?;
    for (path, key, mut value) in edits {
        match key {
            "" => return Err(bad(format!("invalid update mask path {path}"))),
            "domains" => domains(&value)?,
            "sqlEditorCustomTheme" => theme(&value)?,
            "maximumRoleExpiration" | "maximumRequestExpiration" if seconds(&value) <= 0 => {
                value = Value::Null
            }
            _ => {}
        }
        let store_key = if key == "requireMfa" {
            "require2fa"
        } else {
            key
        };
        if value.is_null() {
            if let Some(map) = current.as_object_mut() {
                map.remove(store_key);
            }
        } else {
            current[store_key] = value;
        }
    }
    if current["enforceIdentityDomain"] == true
        && current["domains"].as_array().is_none_or(Vec::is_empty)
    {
        return Err(bad(
            "identity domain can be enforced only when workspace domains are set",
        ));
    }
    let raw = normalize(&current.to_string())?.to_string();
    let response = if req.validate_only {
        req.setting
            .as_option()
            .ok_or_else(|| bad("setting is required"))?
            .clone()
    } else {
        render("WORKSPACE_PROFILE", &raw)?
    };
    Ok((response, raw))
}
