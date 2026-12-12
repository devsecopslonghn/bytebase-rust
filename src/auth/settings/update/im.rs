use super::{bad, render, wire_json};
use crate::auth::wire::bytebase::v1::{Setting, UpdateSettingRequest};
use crate::store::metadata_json;
use connectrpc::ConnectError;
use serde_json::{Value, json};
use std::time::Duration;

const PROVIDERS: [(&str, &str); 6] = [
    ("value.app_im.slack", "SLACK"),
    ("value.app_im.feishu", "FEISHU"),
    ("value.app_im.wecom", "WECOM"),
    ("value.app_im.lark", "LARK"),
    ("value.app_im.dingtalk", "DINGTALK"),
    ("value.app_im_setting_value.teams", "TEAMS"),
];

pub(super) fn redact(value: &mut Value) {
    for item in value
        .get_mut("settings")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        for (provider, key) in [
            ("slack", "token"),
            ("feishu", "appSecret"),
            ("lark", "appSecret"),
            ("wecom", "secret"),
            ("dingtalk", "clientSecret"),
            ("teams", "clientSecret"),
        ] {
            if let Some(obj) = item.get_mut(provider).and_then(Value::as_object_mut) {
                obj.remove(key);
            }
        }
    }
}

fn endpoint(host: &str, path: &str) -> Result<String, ConnectError> {
    #[cfg(not(test))]
    {
        Ok(format!("https://{host}{path}"))
    }
    #[cfg(test)]
    {
        let _ = host;
        let port = std::env::var("BB_TEST_IM_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .ok_or_else(|| ConnectError::internal("missing loopback fixture"))?;
        Ok(format!("http://127.0.0.1:{port}{path}"))
    }
}

fn client() -> Result<reqwest::Client, ConnectError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| ConnectError::internal("failed to create messaging client"))
}

async fn read_body(mut response: reqwest::Response, prefix: &str) -> Result<Value, ConnectError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| bad(format!("{prefix}failed to read body")))?
    {
        if bytes.len() + chunk.len() > 1024 * 1024 {
            return Err(bad(format!("{prefix}response too large")));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| bad(format!("{prefix}failed to unmarshal")))
}

fn field<'a>(data: &'a Value, key: &str) -> &'a str {
    data[key].as_str().unwrap_or_default()
}

async fn validate_wecom(data: &Value) -> Result<(), ConnectError> {
    let agent = field(data, "agentId");
    if let Err(e) = agent.parse::<i64>() {
        let reason = match e.kind() {
            std::num::IntErrorKind::PosOverflow | std::num::IntErrorKind::NegOverflow => {
                "value out of range"
            }
            _ => "invalid syntax",
        };
        return Err(bad(format!(
            "validation failed: failed to convert agentID {agent} to int: strconv.Atoi: parsing {agent:?}: {reason}"
        )));
    }
    let prefix = "validation failed: failed to refresh token: ";
    let mut url = reqwest::Url::parse(&endpoint("qyapi.weixin.qq.com", "/cgi-bin/gettoken")?)
        .map_err(|_| ConnectError::internal("invalid WeCom endpoint"))?;
    url.query_pairs_mut()
        .append_pair("corpid", field(data, "corpId"))
        .append_pair("corpsecret", field(data, "secret"));
    // Never include the request URL in diagnostics because it contains the secret.
    let response = client()?
        .get(url)
        .send()
        .await
        .map_err(|_| bad(format!("{prefix}failed to send request")))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(bad(format!(
            "{prefix}received non-200 HTTP status code {}",
            response.status().as_u16()
        )));
    }
    let body = read_body(response, prefix).await?;
    let code = body["errcode"].as_i64().unwrap_or_default();
    if code != 0 {
        return Err(bad(format!(
            "{prefix}response errcode {code}, errmsg {}",
            field(&body, "errmsg")
        )));
    }
    Ok(())
}

async fn validate_slack(token: &str) -> Result<(), ConnectError> {
    let endpoint = endpoint("slack.com", "/api/auth.test")?;
    let client = client()?;
    let response = client
        .post(endpoint)
        .bearer_auth(token)
        .header("content-type", "application/x-www-form-urlencoded")
        .send()
        .await
        .map_err(|_| bad("validation failed: failed to send request"))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(bad(format!(
            "validation failed: received non-200 status code {}",
            response.status().as_u16()
        )));
    }
    let scopes = response
        .headers()
        .get("x-oauth-scopes")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = read_body(response, "validation failed: ").await?;
    if body["ok"] != true {
        let code = body["error"].as_str().unwrap_or_default();
        return Err(bad(format!(
            "validation failed: failed to test auth, error: {code}"
        )));
    }
    let missing = [
        "users:read",
        "users:read.email",
        "channels:manage",
        "groups:write",
        "im:write",
        "chat:write",
        "mpim:write",
    ]
    .into_iter()
    .filter(|k| !scopes.split(',').any(|v| v == *k))
    .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(bad(format!(
            "validation failed: missing the following scopes: {}",
            missing.join(",")
        )));
    }
    Ok(())
}

pub(super) struct Changes(Vec<(&'static str, Option<Value>)>);

impl Changes {
    pub(super) async fn preflight(
        req: &UpdateSettingRequest,
        email: &str,
        phone: &str,
    ) -> Result<Self, ConnectError> {
        let paths = &req
            .update_mask
            .as_option()
            .ok_or_else(|| bad("update mask is required"))?
            .paths;
        let value = wire_json(&req.setting.value)?;
        let mut by_type = std::collections::HashMap::new();
        for item in value["appIm"]["settings"].as_array().into_iter().flatten() {
            let name = item["type"].as_str().unwrap_or("WEBHOOK_TYPE_UNSPECIFIED");
            if !PROVIDERS.iter().any(|(_, p)| *p == name) {
                return Err(bad(format!("unsupported im type {name}")));
            }
            if by_type.insert(name, item).is_some() {
                return Err(bad(format!("duplicate im type {name}")));
            }
        }
        let mut changes = Vec::new();
        for path in paths {
            let &(_, name) = PROVIDERS
                .iter()
                .find(|(key, _)| key == path)
                .ok_or_else(|| bad(format!("invalid update mask path {path}")))?;
            let update = if let Some(item) = by_type.get(name) {
                let key = name.to_ascii_lowercase();
                let config = item.get(&key).cloned().unwrap_or_else(|| json!({}));
                match name {
                    "SLACK" => validate_slack(field(&config, "token")).await?,
                    "WECOM" => validate_wecom(&config).await?,
                    "DINGTALK" => validate_ding(&config, phone).await?,
                    "TEAMS" => validate_teams(&config, email).await?,
                    "FEISHU" | "LARK" => validate_feishu(name, &config, email).await?,
                    _ => {
                        return Err(ConnectError::unimplemented(
                            "messaging provider validation is not implemented",
                        ));
                    }
                }
                Some(json!({"type":name,(key):config}))
            } else {
                None
            };
            changes.push((name, update));
        }
        Ok(Self(changes))
    }

    pub(super) fn merge(self, raw: &str) -> Result<(Setting, String), ConnectError> {
        let data = metadata_json::decode("bytebase.store.AppIMSetting", raw)
            .map_err(|_| ConnectError::internal("invalid setting value type for APP_IM"))?;
        let mut entries = json!(data)["settings"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for (name, update) in self.0 {
            if let Some(new) = update {
                if let Some(entry) = entries.iter_mut().find(|item| item["type"] == name) {
                    *entry = new;
                } else {
                    entries.push(new);
                }
            } else {
                entries.retain(|item| item["type"] != name);
            }
        }
        let value = if entries.is_empty() {
            json!({})
        } else {
            json!({"settings":entries})
        };
        let raw = value.to_string();
        Ok((render("APP_IM", &raw)?, raw))
    }
}

async fn validate_feishu(name: &str, data: &Value, email: &str) -> Result<(), ConnectError> {
    let host = if name == "FEISHU" {
        "open.feishu.cn"
    } else {
        "open.larksuite.com"
    };
    let prefix = "validation failed: failed to refresh token: ";
    let http = client()?;
    let token_url = endpoint(host, "/open-apis/auth/v3/tenant_access_token/internal")?;
    let lookup_url = endpoint(host, "/open-apis/contact/v3/users/batch_get_id")?;
    let payload = json!({"app_id":field(data,"appId"),"app_secret":field(data,"appSecret")});
    for attempt in 0..2 {
        let response = http
            .post(&token_url)
            .header("content-type", "application/json")
            .body(payload.to_string())
            .send()
            .await
            .map_err(|_| bad(format!("{prefix}failed to send request")))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(bad(format!(
                "{prefix}non-200 POST status code {}",
                response.status().as_u16()
            )));
        }
        let body = read_body(response, prefix).await?;
        let code = body["code"].as_i64().unwrap_or_default();
        if code != 0 {
            return Err(bad(format!(
                "{prefix}failed to get tenant access token, code {code}, msg {}",
                field(&body, "msg")
            )));
        }
        let token = field(&body, "tenant_access_token");
        if token.is_empty() {
            return Err(bad(format!("{prefix}empty tenant access token")));
        }
        let lookup = format!("validation failed: failed to get id for user {email}: ");
        let response = http
            .post(&lookup_url)
            .bearer_auth(token)
            .header("content-type", "application/json; charset=utf-8")
            .body(json!({"emails":[email]}).to_string())
            .send()
            .await
            .map_err(|_| bad(format!("{lookup}failed to get user id by email")))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(bad(format!(
                "{lookup}failed to get user id by email: received non-200 HTTP code {}",
                response.status().as_u16()
            )));
        }
        let result = read_body(response, &lookup).await?;
        let code = result["code"].as_i64().unwrap_or_default();
        if matches!(code, 99991661 | 99991663) && attempt == 0 {
            continue;
        }
        if code != 0 {
            return Err(bad(format!(
                "{lookup}failed to get id by email, code {code}, msg {}",
                field(&result, "msg")
            )));
        }
        return Ok(());
    }
    Err(bad("validation failed: token refresh failed"))
}
async fn validate_teams(config: &Value, email: &str) -> Result<(), ConnectError> {
    let tenant = field(config, "tenantId").trim();
    if tenant.is_empty()
        || !tenant
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.'))
        || matches!(tenant, "." | "..")
    {
        return Err(bad("validation failed: invalid Teams tenant ID"));
    }
    let token_url = endpoint(
        "login.microsoftonline.com",
        &format!("/{tenant}/oauth2/v2.0/token"),
    )?;
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", field(config, "clientId").trim())
        .append_pair("client_secret", field(config, "clientSecret").trim())
        .append_pair("scope", "https://graph.microsoft.com/.default")
        .append_pair("grant_type", "client_credentials")
        .finish();
    let http = client()?;
    let prefix = "validation failed: failed to get Graph API token: ";
    let response = http
        .post(token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|_| bad(format!("{prefix}failed to send request")))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(bad(format!(
            "{prefix}token request failed (status {})",
            response.status().as_u16()
        )));
    }
    let body = read_body(response, prefix).await?;
    let token = field(&body, "access_token");
    if token.is_empty() {
        return Err(bad(format!("{prefix}empty access token")));
    }
    // The source treats user discovery as best effort after token validation.
    let email = email.trim();
    let base = endpoint("graph.microsoft.com", "/v1.0/users")?;
    let mut url =
        reqwest::Url::parse(&base).map_err(|_| ConnectError::internal("invalid Graph endpoint"))?;
    url.path_segments_mut()
        .map_err(|_| ConnectError::internal("invalid Graph endpoint"))?
        .push(email);
    if let Ok(response) = http.get(url).bearer_auth(token).send().await
        && response.status().is_success()
        && let Ok(user) = read_body(response, "").await
        && !field(&user, "id").is_empty()
    {
        return Ok(());
    }
    let mut filter =
        reqwest::Url::parse(&base).map_err(|_| ConnectError::internal("invalid Graph endpoint"))?;
    filter.query_pairs_mut().append_pair(
        "$filter",
        &format!("mail eq '{}'", email.replace('\'', "''")),
    );
    let _ = http.get(filter).bearer_auth(token).send().await;
    Ok(())
}
async fn validate_ding(config: &Value, phone: &str) -> Result<(), ConnectError> {
    let http = client()?;
    let prefix = "validation failed: failed to refresh token: ";
    let token_url = endpoint("api.dingtalk.com", "/v1.0/oauth2/accessToken")?;
    let payload =
        json!({"appKey":field(config,"clientId"),"appSecret":field(config,"clientSecret")});
    let response = http
        .post(token_url)
        .header("content-type", "application/json")
        .body(payload.to_string())
        .send()
        .await
        .map_err(|_| bad(format!("{prefix}failed to send request")))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(bad(format!(
            "{prefix}non-200 POST status code {}",
            response.status().as_u16()
        )));
    }
    let body = read_body(response, prefix).await?;
    let token = field(&body, "accessToken");
    if token.is_empty() {
        return Err(bad(format!("{prefix}empty access token")));
    }
    let mobile = if phone.is_empty() {
        String::new()
    } else {
        phonenumber::parse(None, phone)
            .map_err(|_| bad("validation failed: failed to parse phone number"))?
            .national()
            .value()
            .to_string()
    };
    let mut url = reqwest::Url::parse(&endpoint(
        "oapi.dingtalk.com",
        "/topapi/v2/user/getbymobile",
    )?)
    .map_err(|_| ConnectError::internal("invalid DingTalk endpoint"))?;
    url.query_pairs_mut().append_pair("access_token", token);
    let lookup = "validation failed: failed to get user id by phone: ";
    let response = http
        .post(url)
        .header("content-type", "application/json; charset=utf-8")
        .body(json!({"mobile":mobile}).to_string())
        .send()
        .await
        .map_err(|_| bad(format!("{lookup}failed to get id by phone")))?;
    if !response.status().is_success() {
        return Err(bad(format!("{lookup}failed to get id by phone")));
    }
    let result = read_body(response, lookup).await?;
    let code = result["errcode"].as_i64().unwrap_or_default();
    if code != 0 && code != 60121 {
        return Err(bad(format!(
            "{lookup}failed to get id by phone, errcode: {code}, errmsg: {}",
            field(&result, "errmsg")
        )));
    }
    let user = field(&result["result"], "userid");
    let url = endpoint("api.dingtalk.com", "/v1.0/robot/oToMessages/batchSend")?;
    let payload = json!({"robotCode":field(config,"robotCode"),"userIds":[user],"msgKey":"sampleMarkdown","msgParam":r#"{"title":"test","text":"test"}"#});
    let send = "validation failed: failed to send test message: failed to send text message";
    let response = http
        .post(url)
        .header("content-type", "application/json; charset=utf-8")
        .header("x-acs-dingtalk-access-token", token)
        .body(payload.to_string())
        .send()
        .await
        .map_err(|_| bad(send))?;
    if !response.status().is_success() {
        return Err(bad(send));
    }
    read_body(response, send).await?;
    Ok(())
}
