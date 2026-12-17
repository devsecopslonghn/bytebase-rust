use super::{AIChatResponse, ConnectError, array, field};
use serde_json::{Value, json, value::RawValue};

fn append_message(m: &Value, items: &mut Vec<Value>) -> Result<(), ConnectError> {
    let role = match field(m, "role") {
        "AI_CHAT_MESSAGE_ROLE_TOOL" => {
            let id = field(m, "toolCallId");
            if id.is_empty() {
                return Err(ConnectError::unknown(
                    "OpenAI Responses tool result is missing a tool call ID",
                ));
            }
            items.push(
                json!({"type":"function_call_output","call_id":id,"output":field(m,"content")}),
            );
            return Ok(());
        }
        "AI_CHAT_MESSAGE_ROLE_ASSISTANT" => "assistant",
        "AI_CHAT_MESSAGE_ROLE_SYSTEM" => "developer",
        _ => "user",
    };
    if role == "assistant" {
        for call in array(&m["toolCalls"]) {
            if let Ok(meta) = serde_json::from_str::<Value>(field(call, "metadata"))
                && let Some(output) = meta["responsesOutput"].as_array().filter(|v| !v.is_empty())
            {
                items.extend_from_slice(output);
                return Ok(());
            }
        }
    }
    if let Some(content) = m.get("content") {
        if role == "assistant" {
            items.push(json!({"type":"message","role":role,"status":"completed","content":[{"type":"output_text","text":content}]}));
        } else {
            items.push(json!({"role":role,"content":content}));
        }
    }
    if role == "assistant" {
        for call in array(&m["toolCalls"]) {
            items.push(json!({"type":"function_call","call_id":field(call,"id"),"name":field(call,"name"),"arguments":field(call,"arguments")}));
        }
    }
    Ok(())
}

pub(super) fn payload(req: &Value, model: &str) -> Result<Value, ConnectError> {
    let mut input = Vec::new();
    for message in array(&req["messages"]) {
        append_message(message, &mut input)?;
    }
    let mut payload =
        json!({"model":model,"input":null,"store":false,"include":["reasoning.encrypted_content"]});
    if !input.is_empty() {
        payload["input"] = Value::Array(input);
    }
    super::add_tools(req, &mut payload, true)?;
    Ok(payload)
}

#[derive(serde::Deserialize)]
struct Reply {
    status: Option<String>,
    usage: Option<Value>,
    error: Option<Value>,
    incomplete_details: Option<Value>,
    output: Option<Vec<Box<RawValue>>>,
}

pub(super) fn parse(body: &str) -> Result<AIChatResponse, ConnectError> {
    let reply: Reply = serde_json::from_str(body).map_err(|e| {
        ConnectError::unknown(format!(
            "failed to unmarshal OpenAI Responses response: {e}"
        ))
    })?;
    if let Some(error) = reply.error {
        return Err(ConnectError::unknown(format!(
            "OpenAI Responses API returned error: {}",
            field(&error, "message")
        )));
    }
    let mut stop = match reply.status.as_deref().unwrap_or_default() {
        "incomplete" => {
            return Err(ConnectError::unknown(format!(
                "OpenAI Responses API returned an incomplete response: {}",
                field(&reply.incomplete_details.unwrap_or_default(), "reason")
            )));
        }
        "completed" => "TURN_COMPLETED",
        "" => "STOP_REASON_UNSPECIFIED",
        _ => "OTHER",
    };
    let mut content = String::new();
    let mut calls = Vec::new();
    let items = reply.output.unwrap_or_default();
    for raw in &items {
        let item: Value = serde_json::from_str(raw.get())
            .map_err(|_| ConnectError::unknown("failed to parse OpenAI Responses output item"))?;
        match field(&item,"type"){
            "message"=>for part in array(&item["content"]){
                match field(part,"type"){
                    "output_text"=>content.push_str(field(part,"text")),
                    "refusal"=>{content.push_str(field(part,"refusal"));stop="BLOCKED";}
                    _=>{}
                }
            },
            "function_call"=>calls.push(json!({"id":field(&item,"call_id"),"name":field(&item,"name"),"arguments":field(&item,"arguments")})),
            _=>{}
        }
    }
    if let Some(first) = calls.first_mut() {
        let raw = serde_json::to_string(&items).map_err(|_| {
            ConnectError::unknown("failed to encode OpenAI Responses tool metadata")
        })?;
        first["metadata"] = json!(format!(r#"{{"responsesOutput":{raw}}}"#));
    }
    let mut out = json!({"toolCalls":calls,"stopReason":stop});
    if !content.is_empty() {
        out["content"] = json!(content);
    }
    if let Some(usage) = reply.usage
        && !usage["total_tokens"].is_null()
    {
        out["usage"] = json!({"totalTokens":usage["total_tokens"],"inputTokens":usage["input_tokens"],"outputTokens":usage["output_tokens"],"cachedInputTokens":usage["input_tokens_details"]["cached_tokens"]});
    }
    serde_json::from_value(out)
        .map_err(|_| ConnectError::unknown("failed to decode OpenAI Responses response"))
}
