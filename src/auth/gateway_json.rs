//! Strict REST JSON for the singular string, integer, boolean and message fields in
//! Login, Logout and Refresh. Connect's JSON codec accepts unknown fields.
use super::validation::POOL;
use connectrpc::ConnectError;
use prost_reflect::{DynamicMessage, Kind, MessageDescriptor, Value, prost::Message};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::collections::HashSet;

fn distance(input: &[u8], candidate: &[u8]) -> usize {
    let mut row: Vec<_> = (0..=candidate.len()).collect();
    for (i, a) in input.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in candidate.iter().enumerate() {
            let next = (row[j].min(row[j + 1]) + 1).min(diagonal + usize::from(a != b));
            diagonal = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[candidate.len()]
}

fn suggestion(root: &MessageDescriptor, key: &str) -> String {
    let key = key.to_lowercase();
    let mut choices = Vec::new();
    let mut names = Vec::new();
    for field in root.fields() {
        let name = field.json_name().to_owned();
        let threshold = key.len().max(name.len()) / 2 + 1;
        if name.len().abs_diff(key.len()) <= threshold {
            let score = distance(key.as_bytes(), name.to_lowercase().as_bytes());
            if score <= threshold {
                choices.push((score, format!("{name:?}")));
            }
        }
        names.push(name);
    }
    if choices.is_empty() {
        return format!("valid fields: {}", names.join(", "));
    }
    choices.sort_by_key(|v| v.0);
    let names: Vec<_> = choices.into_iter().take(3).map(|v| v.1).collect();
    format!("did you mean: {}?", names.join(", "))
}

// Retain source order, duplicate keys and value spans for protojson diagnostics.
struct Fields(usize);
impl<'de> Visitor<'de> for Fields {
    type Value = Vec<(String, &'de RawValue)>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = Vec::new();
        while let Some(pair) = map.next_entry()? {
            fields.push(pair);
            // These messages have no maps. At least one key must be invalid
            // once the number of keys exceeds the descriptor field count.
            if fields.len() > self.0 {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                break;
            }
        }
        Ok(fields)
    }
}

fn location(source: &str, offset: usize) -> String {
    let prefix = &source[..offset];
    let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
    let column = prefix.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    format!("(line {line}:{column})")
}

fn object(
    source: &str,
    raw: &RawValue,
    root: &MessageDescriptor,
    desc: MessageDescriptor,
) -> Result<DynamicMessage, String> {
    use serde::Deserializer;
    let text = raw.get();
    let start = text.as_ptr() as usize - source.as_ptr() as usize;
    if !text.starts_with('{') {
        let token = if text.starts_with('[') { "[" } else { text };
        return Err(format!(
            "proto: syntax error {}: unexpected token {token}",
            location(source, start)
        ));
    }
    let fields = (&mut serde_json::Deserializer::from_str(text))
        .deserialize_map(Fields(desc.fields().len()))
        .map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();
    let mut result = DynamicMessage::new(desc.clone());
    let mut cursor = start;
    for (key, raw) in fields {
        let value = raw.get();
        let pos = value.as_ptr() as usize - source.as_ptr() as usize;
        let field_start = cursor + source[cursor..pos].find('"').ok_or("missing field name")?;
        cursor = pos + value.len();
        let at = || location(source, field_start);
        let Some(field) = desc
            .get_field_by_json_name(&key)
            .or_else(|| desc.get_field_by_name(&key))
        else {
            return Err(format!(
                "{}: proto: {}: unknown field {key:?}",
                suggestion(root, &key),
                at()
            ));
        };
        if !seen.insert(field.number()) {
            return Err(format!("proto: {}: duplicate field {key:?}", at()));
        }
        if value == "null" {
            continue;
        }
        if let Some(oneof) = field.containing_oneof()
            && oneof.fields().any(|f| result.has_field(&f))
        {
            return Err(format!(
                "proto: {}: error parsing {key:?}, oneof {} is already set",
                at(),
                oneof.full_name()
            ));
        }
        let token = if value.starts_with(['{', '[']) {
            &value[..1]
        } else {
            value
        };
        let invalid = |kind: &str| {
            format!(
                "proto: {}: invalid value for {kind} field {key}: {token}",
                location(source, pos)
            )
        };
        let parsed = match field.kind() {
            Kind::Message(child)
                if field.is_list() || child.full_name() == "google.protobuf.Timestamp" =>
            {
                let obj = format!("{{{key:?}:{value}}}");
                let mut data = serde_json::Deserializer::from_str(&obj);
                let tmp = DynamicMessage::deserialize(desc.clone(), &mut data)
                    .map_err(|_| invalid("message"))?;
                tmp.get_field(&field).into_owned()
            }
            Kind::Message(child) => Value::Message(object(source, raw, root, child)?),
            Kind::String if field.is_list() => Value::List(
                serde_json::from_str::<Vec<String>>(value)
                    .map_err(|_| invalid("string"))?
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
            Kind::String => {
                Value::String(serde_json::from_str(value).map_err(|_| invalid("string"))?)
            }
            Kind::Int32 => {
                let obj = format!("{{{key:?}:{value}}}");
                let mut data = serde_json::Deserializer::from_str(&obj);
                let tmp = DynamicMessage::deserialize(desc.clone(), &mut data)
                    .map_err(|_| invalid("int32"))?;
                tmp.get_field(&field).into_owned()
            }
            Kind::Bool => Value::Bool(serde_json::from_str(value).map_err(|_| invalid("bool"))?),
            _ => return Err("unsupported authentication field".into()),
        };
        result.set_field(&field, parsed);
    }
    Ok(result)
}

pub(super) fn decode<T: buffa::Message + Default>(
    name: &str,
    body: &[u8],
) -> Result<T, ConnectError> {
    let source =
        std::str::from_utf8(body).map_err(|_| ConnectError::invalid_argument("invalid UTF-8"))?;
    let mut stream = serde_json::Deserializer::from_str(source).into_iter::<&RawValue>();
    let Some(first) = stream.next() else {
        return Ok(T::default());
    };
    let raw = first.map_err(|e| {
        ConnectError::invalid_argument(if e.is_eof() {
            "unexpected EOF".into()
        } else {
            e.to_string()
        })
    })?;
    let root = POOL.get_message_by_name(name).expect("pinned REST message");
    let message =
        object(source, raw, &root, root.clone()).map_err(ConnectError::invalid_argument)?;
    T::decode_from_slice(&message.encode_to_vec())
        .map_err(|_| ConnectError::internal("invalid gateway message"))
}

pub(super) fn project(body: &[u8]) -> Result<super::wire::bytebase::v1::Project, ConnectError> {
    typed_body("bytebase.v1.Project", body)
}

pub(super) fn typed_body<T: buffa::Message + Default>(
    name: &str,
    body: &[u8],
) -> Result<T, ConnectError> {
    if body.is_empty() {
        return Ok(Default::default());
    }
    let desc = POOL
        .get_message_by_name(name)
        .expect("pinned project descriptor");
    let message =
        DynamicMessage::deserialize(desc, &mut serde_json::Deserializer::from_slice(body))
            .map_err(|e| ConnectError::invalid_argument(e.to_string()))?;
    T::decode_from_slice(&message.encode_to_vec())
        .map_err(|_| ConnectError::internal("invalid gateway message"))
}

// grpc-gateway infers PATCH paths from keys present in the original body,
// including false, zero, and empty containers omitted by proto re-encoding.
pub(super) fn inferred_mask(name: &str, body: &[u8]) -> Result<Vec<String>, ConnectError> {
    fn visit(
        desc: &MessageDescriptor,
        prefix: &str,
        value: &serde_json::Value,
        paths: &mut Vec<String>,
    ) -> Result<(), ConnectError> {
        if let Some(obj) = value.as_object().filter(|o| !o.is_empty()) {
            for (key, v) in obj {
                let field = desc
                    .get_field_by_name(key)
                    .or_else(|| desc.get_field_by_json_name(key))
                    .ok_or_else(|| {
                        ConnectError::invalid_argument(format!(
                            "could not find field {key:?} in {:?}",
                            desc.full_name()
                        ))
                    })?;
                let path = if prefix.is_empty() {
                    field.name().to_string()
                } else {
                    format!("{prefix}.{}", field.name())
                };
                if !field.is_list()
                    && !field.is_map()
                    && let Kind::Message(message) = field.kind()
                {
                    visit(&message, &path, v, paths)?;
                } else {
                    paths.push(path)
                }
            }
        } else if !prefix.is_empty() {
            paths.push(prefix.to_owned())
        }
        Ok(())
    }
    let mut paths = Vec::new();
    if !body.is_empty() {
        let value = serde_json::from_slice(body)
            .map_err(|e| ConnectError::invalid_argument(e.to_string()))?;
        visit(
            &POOL.get_message_by_name(name).unwrap(),
            "",
            &value,
            &mut paths,
        )?;
        paths.sort();
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::wire::bytebase::v1::LoginRequest;

    #[test]
    fn pending_timestamp_accepts_both_rest_names_and_preserves_microseconds() {
        use crate::auth::wire::bytebase::v1::EnableMFARequest;
        for key in ["pendingVersion", "pending_version"] {
            let body = format!(r#"{{"{key}":"2026-12-12T13:50:07.428477Z"}}"#);
            let req = decode::<EnableMFARequest>("bytebase.v1.EnableMFARequest", body.as_bytes())
                .unwrap();
            assert_eq!(req.pending_version.as_option().unwrap().nanos, 428477000);
        }
    }

    #[test]
    fn duplicate_alias_retains_source_position() {
        let err = decode::<LoginRequest>(
            "bytebase.v1.LoginRequest",
            b"{\"otp_code\":null,\n  \"otpCode\":\"123\"}",
        )
        .unwrap_err();
        assert_eq!(
            err.message.as_deref(),
            Some("proto: (line 2:3): duplicate field \"otpCode\"")
        );
    }

    #[test]
    fn empty_message_rejects_first_extra_key() {
        let err = decode::<buffa_types::google::protobuf::Empty>(
            "bytebase.v1.LogoutRequest",
            br#"{"bad":false,"more":{"nested":true}}"#,
        )
        .unwrap_err();
        assert_eq!(
            err.message.as_deref(),
            Some("valid fields: : proto: (line 1:2): unknown field \"bad\"")
        );
    }
}
