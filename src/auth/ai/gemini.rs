use super::{AIChatResponse, ConnectError, array, field};
use serde_json::{Value, json};

fn signature(raw: &str) -> String {
    let Ok(meta) = serde_json::from_str::<Value>(raw) else {
        return raw.trim().to_owned();
    };
    meta["geminiThoughtSignature"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            meta.get("openAIToolCall")
                .unwrap_or(&meta)
                .pointer("/extra_content/google/thought_signature")?
                .as_str()
        })
        .unwrap_or_default()
        .to_owned()
}
pub(super) fn payload(req: &Value) -> Result<Value, ConnectError> {
    let mut payload = json!({"contents":null});
    let mut contents: Vec<Value> = Vec::new();
    let mut system = Vec::new();
    let mut names = std::collections::HashMap::new();
    for m in array(&req["messages"]) {
        for call in array(&m["toolCalls"]) {
            names
                .entry(field(call, "id"))
                .or_insert(field(call, "name"));
        }
    }
    for m in array(&req["messages"]) {
        let text = field(m, "content");
        let mut parts = Vec::new();
        let role = match field(m, "role") {
            "AI_CHAT_MESSAGE_ROLE_SYSTEM" => {
                if !text.is_empty() {
                    system.push(json!({"text":text}));
                }
                continue;
            }
            "AI_CHAT_MESSAGE_ROLE_USER" => {
                parts.push(if text.is_empty() {
                    json!({})
                } else {
                    json!({"text":text})
                });
                "user"
            }
            "AI_CHAT_MESSAGE_ROLE_ASSISTANT" => {
                if !text.is_empty() {
                    parts.push(json!({"text":text}));
                }
                for call in array(&m["toolCalls"]) {
                    let args = field(call, "arguments");
                    let value = serde_json::from_str::<Value>(args).unwrap_or_else(|_| json!(args));
                    let mut part = json!({"functionCall":{"name":field(call,"name"),"args":value}});
                    let sig = signature(field(call, "metadata"));
                    if !sig.is_empty() {
                        part["thoughtSignature"] = json!(sig);
                    }
                    parts.push(part);
                }
                "model"
            }
            "AI_CHAT_MESSAGE_ROLE_TOOL" => {
                let id = field(m, "toolCallId");
                let name = names.get(id).copied().unwrap_or(id);
                let mut result =
                    serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!(text));
                if !result.is_object() {
                    result = json!({"result":result});
                }
                parts.push(json!({"functionResponse":{"name":name,"response":result}}));
                "user"
            }
            _ => continue,
        };
        if let Some(last) = contents.last_mut().filter(|item| item["role"] == role) {
            if let Some(items) = last["parts"].as_array_mut() {
                items.extend(parts);
            } else if !parts.is_empty() {
                last["parts"] = Value::Array(parts);
            }
        } else {
            let parts = if parts.is_empty() {
                Value::Null
            } else {
                Value::Array(parts)
            };
            contents.push(json!({"role":role,"parts":parts}));
        }
    }
    if !system.is_empty() {
        if contents.is_empty() {
            contents.push(json!({"role":"user","parts":system}));
        } else {
            payload["systemInstruction"] = json!({"parts":system});
        }
    }
    if !contents.is_empty() {
        payload["contents"] = Value::Array(contents);
    }
    let tools = super::definitions(req, "parametersJsonSchema")?;
    if !tools.is_empty() {
        payload["tools"] = json!([{"functionDeclarations":tools}]);
    }
    Ok(payload)
}
fn id(name: &str) -> Result<String, ConnectError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| ConnectError::internal("failed to generate tool ID"))?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let h = data_encoding::HEXLOWER.encode(&bytes);
    Ok(format!(
        "call_{name}_{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}
fn stop_reason(resp: &Value) -> &'static str {
    if let Some(first) = array(&resp["candidates"]).first() {
        match field(first, "finishReason") {
            "" | "FINISH_REASON_UNSPECIFIED" => "STOP_REASON_UNSPECIFIED",
            "STOP" => "TURN_COMPLETED",
            "MAX_TOKENS" | "CONTINUATION" => "TOKEN_LIMIT",
            "SAFETY"
            | "RECITATION"
            | "LANGUAGE"
            | "BLOCKLIST"
            | "PROHIBITED_CONTENT"
            | "SPII"
            | "IMAGE_SAFETY"
            | "IMAGE_PROHIBITED_CONTENT"
            | "IMAGE_RECITATION"
            | "ESCALATION"
            | "PUP_LIMITED_DISABLED" => "BLOCKED",
            "MALFORMED_FUNCTION_CALL" => "MALFORMED_TOOL_CALL",
            _ => "OTHER",
        }
    } else {
        match field(&resp["promptFeedback"], "blockReason") {
            "" | "BLOCK_REASON_UNSPECIFIED" => "STOP_REASON_UNSPECIFIED",
            "SAFETY" | "OTHER" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "IMAGE_SAFETY" => "BLOCKED",
            _ => "OTHER",
        }
    }
}
pub(super) fn parse(body: &str) -> Result<AIChatResponse, ConnectError> {
    let resp: Value = serde_json::from_str(body)
        .map_err(|e| ConnectError::unknown(format!("failed to unmarshal Gemini response: {e}")))?;
    let mut out = json!({"stopReason":stop_reason(&resp)});
    let usage = &resp["usageMetadata"];
    if !usage["totalTokenCount"].is_null() {
        let count = |key: &str, extra: &str| {
            usage[key]
                .as_i64()
                .map(|v| v.saturating_add(usage[extra].as_i64().unwrap_or_default()))
        };
        out["usage"] = json!({"totalTokens":usage["totalTokenCount"],"inputTokens":count("promptTokenCount","toolUsePromptTokenCount"),"outputTokens":count("candidatesTokenCount","thoughtsTokenCount"),"cachedInputTokens":usage["cachedContentTokenCount"]});
    }
    let mut calls = Vec::new();
    let mut text = String::new();
    for part in array(&resp["candidates"][0]["content"]["parts"]) {
        text.push_str(field(part, "text"));
        if let Some(function) = part.get("functionCall").filter(|v| v.is_object()) {
            let name = field(function, "name");
            let mut call =
                json!({"id":id(name)?,"name":name,"arguments":function["args"].to_string()});
            let signature = field(part, "thoughtSignature");
            if !signature.is_empty() {
                call["metadata"] = json!(json!({"geminiThoughtSignature":signature}).to_string());
            }
            calls.push(call);
        }
    }
    if !text.is_empty() {
        out["content"] = json!(text);
    }
    out["toolCalls"] = Value::Array(calls);
    serde_json::from_value(out)
        .map_err(|_| ConnectError::unknown("failed to decode Gemini response"))
}
