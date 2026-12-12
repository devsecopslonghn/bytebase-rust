use super::{AIChatResponse, ConnectError, array, field};
use serde_json::{Value, json, value::RawValue};

fn assistant(message: &Value) -> (Value, bool) {
    let calls = array(&message["toolCalls"]);
    for call in calls {
        if let Ok(mut meta) = serde_json::from_str::<Value>(field(call, "metadata"))
            && !array(&meta["claudeContent"]).is_empty()
        {
            return (meta["claudeContent"].take(), true);
        }
    }
    let mut blocks = Vec::new();
    if !field(message, "content").is_empty() {
        blocks.push(json!({"type":"text","text":message["content"]}));
    }
    for call in calls {
        let raw = field(call, "arguments");
        let input = serde_json::from_str::<Value>(raw).unwrap_or_else(|_| json!(raw));
        let mut block = json!({"type":"tool_use","id":field(call,"id"),"name":field(call,"name"),"input":input});
        if let Some(obj) = block.as_object_mut() {
            obj.retain(|k, v| !v.is_null() && (k == "input" || v != ""));
        }
        blocks.push(block);
    }
    (
        if blocks.is_empty() {
            Value::Null
        } else {
            Value::Array(blocks)
        },
        false,
    )
}
pub(super) fn payload(req: &Value, model: &str) -> Result<Value, ConnectError> {
    let mut payload = json!({"model":model,"max_tokens":4096,"messages":null});
    let cache = json!({"type":"ephemeral"});
    let mut messages: Vec<Value> = Vec::new();
    let mut replay = false;
    for m in array(&req["messages"]) {
        let text = field(m, "content");
        match field(m, "role") {
            "AI_CHAT_MESSAGE_ROLE_SYSTEM" => {
                if text.trim().is_empty() {
                    if let Some(obj) = payload.as_object_mut() {
                        obj.remove("system");
                    }
                } else {
                    payload["system"] = json!([{"type":"text","text":text,"cache_control":cache}]);
                }
            }
            "AI_CHAT_MESSAGE_ROLE_USER" => {
                replay = false;
                messages.push(json!({"role":"user","content":text}));
            }
            "AI_CHAT_MESSAGE_ROLE_ASSISTANT" => {
                let (content, raw) = assistant(m);
                replay = raw;
                messages.push(json!({"role":"assistant","content":content}));
            }
            "AI_CHAT_MESSAGE_ROLE_TOOL" => {
                replay = false;
                let mut result = json!({"type":"tool_result","tool_use_id":field(m,"toolCallId"),"content":text});
                if let Some(obj) = result.as_object_mut() {
                    obj.retain(|_, v| v != "");
                }
                if let Some(last) = messages.last_mut()
                    && last["role"] == "user"
                    && let Some(results) = last["content"].as_array_mut()
                {
                    results.push(result);
                } else {
                    messages.push(json!({"role":"user","content":[result]}));
                }
            }
            _ => {}
        }
    }
    let tools = super::definitions(req, "input_schema")?;
    if !replay
        && (!tools.is_empty() || messages.len() > 1)
        && let Some(last) = messages.last_mut()
    {
        if let Some(s) = last["content"].as_str().filter(|s| !s.trim().is_empty()) {
            last["content"] = json!([{"type":"text","text":s,"cache_control":cache}]);
        } else if let Some(block) = last["content"].as_array_mut().and_then(|a| a.last_mut())
            && (block["type"] != "text" || !field(block, "text").trim().is_empty())
        {
            block["cache_control"] = cache;
        }
    }
    if !tools.is_empty() {
        payload["tools"] = Value::Array(tools);
    }
    if !messages.is_empty() {
        payload["messages"] = Value::Array(messages);
    }
    Ok(payload)
}

#[derive(serde::Deserialize)]
struct Reply {
    content: Option<Vec<Box<RawValue>>>,
    usage: Option<Value>,
    stop_reason: Option<String>,
}

pub(super) fn parse(body: &str) -> Result<AIChatResponse, ConnectError> {
    let reply: Reply = serde_json::from_str(body)
        .map_err(|e| ConnectError::unknown(format!("failed to unmarshal Claude response: {e}")))?;
    let stop = match reply.stop_reason.as_deref().unwrap_or_default() {
        "" => "STOP_REASON_UNSPECIFIED",
        "end_turn" | "stop_sequence" | "tool_use" => "TURN_COMPLETED",
        "max_tokens" | "model_context_window_exceeded" => "TOKEN_LIMIT",
        "refusal" => "BLOCKED",
        _ => "OTHER",
    };
    let mut out = json!({"stopReason":stop});
    if let Some(usage) = reply.usage
        && let Some(input) = usage["input_tokens"].as_i64()
        && let Some(output) = usage["output_tokens"].as_i64()
    {
        let input = input
            .saturating_add(
                usage["cache_creation_input_tokens"]
                    .as_i64()
                    .unwrap_or_default(),
            )
            .saturating_add(
                usage["cache_read_input_tokens"]
                    .as_i64()
                    .unwrap_or_default(),
            );
        out["usage"] = json!({"inputTokens":input,"outputTokens":output,"totalTokens":input.saturating_add(output),"cachedInputTokens":usage["cache_read_input_tokens"]});
    }
    let blocks = reply.content.unwrap_or_default();
    let mut calls = Vec::new();
    let mut text = String::new();
    for raw in &blocks {
        let part: Value = serde_json::from_str(raw.get())
            .map_err(|_| ConnectError::unknown("failed to parse Claude response content block"))?;
        match field(&part,"type"){
            "text"=>text.push_str(field(&part,"text")),
            "tool_use"=>calls.push(json!({"id":field(&part,"id"),"name":field(&part,"name"),"arguments":part["input"].to_string()})),
            _=>{}
        }
    }
    if !calls.is_empty() {
        let raw = serde_json::to_string(&blocks)
            .map_err(|_| ConnectError::unknown("failed to encode Claude tool metadata"))?;
        let meta = format!(r#"{{"claudeContent":{raw}}}"#);
        if meta.len().saturating_mul(calls.len()) > 16 * 1024 * 1024 {
            return Err(ConnectError::resource_exhausted(
                "AI tool metadata exceeds 16 MiB",
            ));
        }
        for call in &mut calls {
            call["metadata"] = json!(meta);
        }
        out["toolCalls"] = Value::Array(calls);
    }
    if !text.is_empty() {
        out["content"] = json!(text);
    }
    serde_json::from_value(out)
        .map_err(|_| ConnectError::unknown("failed to decode Claude response"))
}
