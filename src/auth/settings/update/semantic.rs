use super::{bad, render};
use crate::auth::wire::bytebase::v1::{Setting, UpdateSettingRequest};
use crate::store::metadata_json;
use connectrpc::ConnectError;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

const BUILTINS: &[&str] = &[
    "bb.default",
    "bb.default-partial",
    "bb.email",
    "bb.phone",
    "bb.person_name",
    "bb.address",
    "bb.birth_date",
    "bb.national_id",
    "bb.credit_card",
    "bb.bank_account",
    "bb.ip_address",
    "bb.secret",
    "bb.sensitive",
];

pub(super) fn redact(data: &mut Value) {
    if let Some(types) = data.get_mut("types").and_then(Value::as_array_mut) {
        for item in types {
            if let Some(mask) = item
                .pointer_mut("/algorithm/md5Mask")
                .and_then(Value::as_object_mut)
            {
                mask.remove("salt");
            }
        }
    }
}

pub(super) fn prepare(
    req: &UpdateSettingRequest,
    old: &str,
) -> Result<(Setting, String), ConnectError> {
    let stored = metadata_json::decode("bytebase.store.SemanticTypeSetting", old)
        .map_err(|_| ConnectError::internal("failed to decode semantic types"))?;
    let previous = json!(stored);
    let algorithms: HashMap<_, _> = previous["types"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| Some((t["id"].as_str()?, t.get("algorithm")?)))
        .collect();
    let input = json!(req.setting.value);
    let mut data = input
        .get("semanticType")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut ids = HashSet::new();
    for item in data
        .get_mut("types")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let id = item["id"].as_str().unwrap_or_default();
        let title = item["title"].as_str().unwrap_or_default();
        if id.is_empty() {
            return Err(bad(format!("semantic type id cannot be empty: {title}")));
        }
        if title.is_empty() {
            return Err(bad(format!("category title cannot be empty: {id}")));
        }
        if BUILTINS.contains(&id) {
            return Err(bad(format!(
                "semantic type id {id:?} is reserved for built-in semantic types"
            )));
        }
        if !ids.insert(id.to_owned()) {
            return Err(bad(format!("duplicate semantic type id: {id}")));
        }
        if let Some(algorithm) = item.get("algorithm") {
            if algorithm.as_object().is_some_and(|obj| obj.is_empty()) {
                if let Some(obj) = item.as_object_mut() {
                    obj.remove("algorithm");
                }
            } else if algorithms.get(id).copied() != Some(algorithm) {
                // Keep legacy algorithms readable and editable until the mask itself changes.
                crate::auth::masking::algorithm(algorithm).map_err(bad)?;
            }
        }
    }
    let raw = data.to_string();
    let response = if req.validate_only {
        req.setting
            .as_option()
            .ok_or_else(|| bad("setting is required"))?
            .clone()
    } else {
        render("SEMANTIC_TYPES", &raw)?
    };
    Ok((response, raw))
}
