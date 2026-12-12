use serde_json::Value;
fn entries(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn string(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}
fn number(value: &Value) -> i64 {
    value.as_i64().unwrap_or_default()
}
pub(super) fn algorithm(a: &Value) -> Result<(), String> {
    if let Some(full) = a.get("fullMask") {
        if string(&full["substitution"]).len() > 16 {
            return Err(String::from(
                "fullMask.substitution exceeds the 16-byte limit",
            ));
        }
    } else if let Some(range) = a.get("rangeMask") {
        let slices = entries(&range["slices"]);
        if slices.is_empty() {
            return Err(String::from("rangeMask has no slices"));
        }
        for (i, slice) in slices.iter().enumerate() {
            let (start, end) = (number(&slice["start"]), number(&slice["end"]));
            if (start >= 0) == (end >= 0) && start >= end {
                return Err(format!(
                    "rangeMask slice {} must have start ({start}) less than end ({end})",
                    i + 1
                ));
            }
            if start < 0 && end >= 0 {
                return Err(format!(
                    "rangeMask slice {} cannot have negative start ({start}) with non-negative end ({end})",
                    i + 1
                ));
            }
        }
    } else if let Some(io) = a.get("innerOuterMask") {
        let (prefix, suffix) = (number(&io["prefixLen"]), number(&io["suffixLen"]));
        let kind = string(&io["type"]);
        if !matches!(kind, "INNER" | "OUTER") {
            return Err(String::from("innerOuterMask.type must be INNER or OUTER"));
        }
        if prefix < 0 || suffix < 0 {
            return Err(String::from(
                "innerOuterMask prefixLen and suffixLen must be non-negative",
            ));
        }
        if kind == "OUTER" && prefix == 0 && suffix == 0 {
            return Err(String::from(
                "outer innerOuterMask requires prefixLen or suffixLen greater than 0",
            ));
        }
        match string(&io["substitution"]).len() {
            0 => return Err(String::from("innerOuterMask.substitution cannot be empty")),
            17.. => {
                return Err(String::from(
                    "innerOuterMask.substitution exceeds the 16-byte limit",
                ));
            }
            _ => {}
        }
    } else if a["md5Mask"].is_null() && a["sha256Mask"].is_null() {
        return Err(String::from("has no algorithm"));
    }
    Ok(())
}
