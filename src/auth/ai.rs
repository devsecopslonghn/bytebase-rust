mod claude;
mod gemini;
mod responses;
use super::{
    headers,
    service::AuthService,
    validation::POOL,
    wire::bytebase::v1::{AIChatRequest, AIChatResponse},
};
use crate::store::{metadata_json, request::RequestDb};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use connectrpc::{ConnectError, ErrorDetail, RequestContext, Response, ServiceResult};
use prost_reflect::{DynamicMessage, prost::Message};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

pub(super) const CHAT: &str = "/bytebase.v1.AIService/Chat";

fn detail(error: ConnectError, name: &str, debug: Value) -> ConnectError {
    let Some(desc) = POOL.get_message_by_name(name) else {
        return error;
    };
    let Ok(msg) = DynamicMessage::deserialize(desc, &debug) else {
        return error;
    };
    error.with_detail(ErrorDetail {
        type_url: name.into(),
        value: Some(STANDARD_NO_PAD.encode(msg.encode_to_vec())),
        debug: Some(debug),
    })
}
fn decimal(value: &str, digits: usize) -> Option<u64> {
    let (whole, fraction) = value.trim().split_once('.').unwrap_or((value.trim(), ""));
    if value.trim().ends_with('.')
        || whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|v| v.is_ascii_digit())
    {
        return None;
    }
    let base = whole
        .parse::<u64>()
        .unwrap_or(u64::MAX)
        .saturating_mul(10u64.pow(digits as u32));
    let fraction = format!("{fraction:0<digits$}");
    Some(
        base.saturating_add(fraction[..digits].parse::<u64>().ok()?)
            .min(i64::MAX as u64),
    )
}
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let value = |key: &str| headers.get(key).and_then(|v| v.to_str().ok());
    if let Some(n) = value("retry-after-ms").and_then(|s| decimal(s, 6)) {
        return Some(n);
    }
    let seconds = value("retry-after")?;
    decimal(seconds, 9).or_else(|| {
        let time = httpdate::parse_http_date(seconds).ok()?;
        Some(
            time.duration_since(SystemTime::now())
                .ok()?
                .as_nanos()
                .min(i64::MAX as u128) as u64,
        )
    })
}

fn error_info(message: String, retry: bool, status: Option<u16>) -> ConnectError {
    let mut metadata = json!({"retryable":retry.to_string()});
    if let Some(status) = status {
        metadata["httpStatus"] = json!(status.to_string());
    }
    detail(
        ConnectError::unknown(message),
        "google.rpc.ErrorInfo",
        json!({"domain":"bytebase.com","reason":"AI_PROVIDER_ERROR","metadata":metadata}),
    )
}
fn failure(
    vendor: &str,
    status: u16,
    headers: &reqwest::header::HeaderMap,
    body: &str,
) -> ConnectError {
    let payload: Value = serde_json::from_str(body).unwrap_or_default();
    let e = &payload["error"];
    let param = field(e, "param");
    let refuses = status == 400
        && matches!(
            field(e, "code"),
            "unsupported_parameter" | "unsupported_value" | "invalid_value"
        )
        && (param == "tools" || param.starts_with("tools["));
    let permanent = match vendor {
        "OpenAI" => {
            refuses || e["code"] == "insufficient_quota" || e["type"] == "insufficient_quota"
        }
        "Claude" => e["details"]["error_code"] == "enforced_spend_limit_reached",
        _ => false,
    };
    let retry = !permanent
        && headers
            .get("x-should-retry")
            .and_then(|v| v.to_str().ok()?.parse::<bool>().ok())
            .unwrap_or(matches!(status, 408 | 409 | 429 | 500..=599));
    let error = error_info(
        format!("{vendor} API returned status {status}: {body}"),
        retry,
        Some(status),
    );
    let mut delay = retry_after(headers);
    if vendor == "Gemini" {
        for d in array(&e["details"]) {
            if d["@type"] == "type.googleapis.com/google.rpc.RetryInfo"
                && let Some(seconds) = field(d, "retryDelay").strip_suffix('s')
            {
                delay = delay.max(decimal(seconds, 9));
            }
        }
    }
    let Some(nanos) = delay.filter(|n| *n > 0) else {
        return error;
    };
    let seconds = nanos / 1_000_000_000;
    let rem = nanos % 1_000_000_000;
    let delay = if rem == 0 {
        format!("{seconds}s")
    } else if rem.is_multiple_of(1_000_000) {
        format!("{seconds}.{:03}s", rem / 1_000_000)
    } else if rem.is_multiple_of(1_000) {
        format!("{seconds}.{:06}s", rem / 1_000)
    } else {
        format!("{seconds}.{rem:09}s")
    };
    detail(error, "google.rpc.RetryInfo", json!({"retryDelay":delay}))
}
fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn tool_call(call: &Value) -> Value {
    if let Ok(meta) = serde_json::from_str::<Value>(field(call, "metadata")) {
        if let Some(raw) = meta.get("openAIToolCall") {
            return raw.clone();
        }
        if !["geminiThoughtSignature", "responsesOutput", "claudeContent"]
            .iter()
            .any(|k| meta.get(k).is_some())
        {
            return meta;
        }
    }
    json!({"id":field(call,"id"),"type":"function","function":{"name":field(call,"name"),"arguments":field(call,"arguments")}})
}
fn completions(req: &Value, model: &str) -> Result<Value, ConnectError> {
    let mut payload = json!({"model":model,"messages":null});
    let mut messages = Vec::new();
    for m in array(&req["messages"]) {
        let role = match field(m, "role") {
            "AI_CHAT_MESSAGE_ROLE_SYSTEM" => "system",
            "AI_CHAT_MESSAGE_ROLE_ASSISTANT" => "assistant",
            "AI_CHAT_MESSAGE_ROLE_TOOL" => "tool",
            _ => "user",
        };
        let mut msg = json!({"role":role,"content":m["content"]});
        if !field(m, "toolCallId").is_empty() {
            msg["tool_call_id"] = m["toolCallId"].clone();
        }
        let calls = array(&m["toolCalls"]);
        if !calls.is_empty() {
            msg["tool_calls"] = json!(calls.iter().map(tool_call).collect::<Vec<_>>());
        }
        messages.push(msg);
    }
    if !messages.is_empty() {
        payload["messages"] = Value::Array(messages);
    }
    add_tools(req, &mut payload, false)?;
    Ok(payload)
}

fn definitions(req: &Value, key: &str) -> Result<Vec<Value>, ConnectError> {
    let mut tools = Vec::new();
    for t in array(&req["toolDefinitions"]) {
        let name = field(t, "name");
        let params: Value = serde_json::from_str(field(t, "parametersSchema")).map_err(|e| {
            ConnectError::unknown(format!(
                "failed to parse parameters schema for tool {name}: {e}"
            ))
        })?;
        tools.push(json!({"name":name,"description":field(t,"description"),(key):params}));
    }
    Ok(tools)
}
fn add_tools(req: &Value, payload: &mut Value, responses: bool) -> Result<(), ConnectError> {
    let mut tools = Vec::new();
    for mut def in definitions(req, "parameters")? {
        if responses {
            def["type"] = json!("function");
            def["strict"] = json!(false);
            tools.push(def);
        } else {
            tools.push(json!({"type":"function","function":def}));
        }
    }
    if !tools.is_empty() {
        payload["tools"] = Value::Array(tools);
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct Reply {
    choices: Option<Vec<Choice>>,
    usage: Option<Value>,
}
#[derive(serde::Deserialize)]
struct Choice {
    message: Option<Assistant>,
    finish_reason: Option<String>,
}
#[derive(serde::Deserialize, Default)]
struct Assistant {
    content: Option<String>,
    refusal: Option<String>,
    tool_calls: Option<Vec<Box<serde_json::value::RawValue>>>,
}
fn parse(body: &str) -> Result<AIChatResponse, ConnectError> {
    let reply: Reply = serde_json::from_str(body)
        .map_err(|e| ConnectError::unknown(format!("failed to unmarshal OpenAI response: {e}")))?;
    let mut out = json!({});
    if let Some(usage) = reply.usage
        && !usage["total_tokens"].is_null()
    {
        out["usage"] = json!({"totalTokens":usage["total_tokens"],"inputTokens":usage["prompt_tokens"],"outputTokens":usage["completion_tokens"],"cachedInputTokens":usage["prompt_tokens_details"]["cached_tokens"]});
    }
    if let Some(choice) = reply.choices.unwrap_or_default().into_iter().next() {
        let msg = choice.message.unwrap_or_default();
        let stop = if !msg.refusal.unwrap_or_default().is_empty() {
            "BLOCKED"
        } else {
            match choice.finish_reason.as_deref().unwrap_or_default() {
                "stop" | "tool_calls" | "function_call" => "TURN_COMPLETED",
                "length" => "TOKEN_LIMIT",
                "content_filter" => "BLOCKED",
                "" => "STOP_REASON_UNSPECIFIED",
                _ => "OTHER",
            }
        };
        out["stopReason"] = json!(stop);
        if let Some(content) = msg.content {
            out["content"] = json!(content);
        }
        let mut calls = Vec::new();
        for raw in msg.tool_calls.unwrap_or_default() {
            let call: Value = serde_json::from_str(raw.get())
                .map_err(|_| ConnectError::unknown("failed to parse tool call"))?;
            let mut meta = format!(r#"{{"openAIToolCall":{}"#, raw.get());
            if let Some(signature) = call
                .pointer("/extra_content/google/thought_signature")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                meta.push_str(&format!(
                    r#","geminiThoughtSignature":{}"#,
                    json!(signature)
                ));
            }
            meta.push('}');
            calls.push(json!({"id":field(&call,"id"),"name":field(&call["function"],"name"),"arguments":field(&call["function"],"arguments"),"metadata":meta}));
        }
        out["toolCalls"] = Value::Array(calls);
    }
    serde_json::from_value(out)
        .map_err(|_| ConnectError::unknown("failed to decode OpenAI response"))
}

impl AuthService {
    pub(super) async fn ai_chat(
        &self,
        ctx: RequestContext,
        req: AIChatRequest,
    ) -> ServiceResult<AIChatResponse> {
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (_, claims) = self.authenticate_access(&token).await?;
        let row = RequestDb::new(self.pool.clone(), ctx.deadline())
            .query(
                "SELECT value::text FROM setting WHERE workspace=$1 AND name='AI'".into(),
                vec![Box::new(claims.workspace_id)],
            )
            .await
            .map_err(|_| ConnectError::internal("failed to get AI setting"))?
            .pop();
        let data = metadata_json::decode(
            "bytebase.store.AISetting",
            row.as_ref().map(|row| row.get(0)).unwrap_or("{}"),
        )
        .map_err(|_| ConnectError::internal("invalid AI setting"))?;
        let setting = json!(data);
        if setting["enabled"] != true {
            return Err(ConnectError::failed_precondition("AI is not enabled"));
        }
        let provider = field(&setting, "provider");
        let vendor = match provider {
            "OPEN_AI" | "AZURE_OPENAI" => "OpenAI",
            "GEMINI" => "Gemini",
            "CLAUDE" => "Claude",
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "unsupported AI provider {}",
                    setting
                        .get("provider")
                        .and_then(Value::as_str)
                        .unwrap_or("PROVIDER_UNSPECIFIED")
                )));
            }
        };
        let mut url = reqwest::Url::parse(field(&setting, "endpoint"))
            .map_err(|_| ConnectError::unknown("failed to create HTTP request"))?;
        let responses = url.path().trim_end_matches('/').ends_with("/responses");
        let input = json!(req);
        let model = field(&setting, "model");
        let payload = if provider == "CLAUDE" {
            claude::payload(&input, model)?
        } else if provider == "GEMINI" {
            url.path_segments_mut()
                .map_err(|_| ConnectError::unknown("failed to build Gemini request URL"))?
                .pop_if_empty()
                .push("models")
                .push(&format!("{model}:generateContent"));
            gemini::payload(&input)?
        } else if responses {
            responses::payload(&input, model)?
        } else {
            completions(&input, model)?
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ConnectError::internal("failed to initialize AI client"))?;
        let request = client
            .post(url)
            .header("content-type", "application/json")
            .body(payload.to_string());
        let key = field(&setting, "apiKey");
        let request = if provider == "CLAUDE" {
            let version = field(&setting, "version");
            request.header("x-api-key", key).header(
                "anthropic-version",
                if version.is_empty() {
                    "2023-06-01"
                } else {
                    version
                },
            )
        } else if provider == "GEMINI" {
            request.header("x-goog-api-key", key)
        } else if provider == "AZURE_OPENAI" {
            request.header("api-key", key)
        } else {
            request.bearer_auth(key)
        };
        let mut response = request.send().await.map_err(|_| {
            error_info(
                format!("failed to send HTTP request to {vendor}"),
                true,
                None,
            )
        })?;
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| error_info(format!("failed to read {vendor} response body"), true, None))?
        {
            if bytes.len() + chunk.len() > 16 * 1024 * 1024 {
                return Err(ConnectError::resource_exhausted(
                    "AI response exceeds 16 MiB",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&bytes);
        if status != 200 {
            return Err(failure(vendor, status, response.headers(), &text));
        }
        if provider == "CLAUDE" {
            claude::parse(&text)
        } else if provider == "GEMINI" {
            gemini::parse(&text)
        } else if responses {
            responses::parse(&text)
        } else {
            parse(&text)
        }
        .map(Response::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_delays_truncate_at_nanoseconds_and_saturate() {
        assert_eq!(decimal("0.1234567899", 9), Some(123_456_789));
        assert_eq!(decimal("7.25", 6), Some(7_250_000));
        assert_eq!(
            decimal("1234567890123456789012345", 9),
            Some(i64::MAX as u64)
        );
        for invalid in [".1", "1.", "+2", "-2", "1.5.1", "1e3", "", "0.01秒"] {
            assert_eq!(decimal(invalid, 9), None);
        }
    }

    #[test]
    fn millisecond_retry_header_has_precedence_even_at_zero() {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("retry-after", "3".parse().unwrap());
        h.insert("retry-after-ms", "0".parse().unwrap());
        assert_eq!(retry_after(&h), Some(0));
        h.insert("retry-after-ms", "invalid".parse().unwrap());
        assert_eq!(retry_after(&h), Some(3_000_000_000));
    }
}
