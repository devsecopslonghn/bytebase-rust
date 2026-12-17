use prost_reflect::{DescriptorPool, DeserializeOptions, DynamicMessage};
use std::sync::LazyLock;

static DESCRIPTORS: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(include_bytes!("../../proto/metadata-descriptors.bin").as_ref())
        .expect("valid pinned metadata descriptor artifact")
});

pub(crate) fn setting_name(number: i32) -> String {
    DESCRIPTORS
        .get_enum_by_name("bytebase.store.SettingName")
        .expect("known setting enum")
        .get_value(number)
        .map(|v| v.name().to_owned())
        .unwrap_or_else(|| number.to_string())
}

pub fn decode(message: &str, json: &str) -> Result<DynamicMessage, serde_json::Error> {
    let descriptor = DESCRIPTORS
        .get_message_by_name(message)
        .expect("known store message");
    // prost-reflect accepts alias duplicates which Go protojson rejects, including JSONB's distinct alias keys.
    serde::de::DeserializeSeed::deserialize(
        Shape::Message(descriptor.clone()),
        &mut serde_json::Deserializer::from_str(json),
    )?;
    let mut deserializer = serde_json::Deserializer::from_str(json);
    let value = DynamicMessage::deserialize_with_options(
        descriptor,
        &mut deserializer,
        &DeserializeOptions::new().deny_unknown_fields(false),
    )?;
    deserializer.end()?;
    Ok(value)
}

#[derive(Clone)]
enum Shape {
    Message(prost_reflect::MessageDescriptor),
    List(Box<Shape>),
    Map(Box<Shape>),
    Skip,
}
impl<'de> serde::de::DeserializeSeed<'de> for Shape {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl<'de> serde::de::Visitor<'de> for Shape {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("protobuf JSON")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let (identity, shape) = match &self {
                Shape::Message(message) => match message
                    .get_field_by_json_name(&key)
                    .or_else(|| message.get_field_by_name(&key))
                {
                    Some(field) => {
                        let kind = if let prost_reflect::Kind::Message(message) = field.kind() {
                            Shape::Message(message)
                        } else {
                            Shape::Skip
                        };
                        let shape = if field.is_map() {
                            let entry = match field.kind() {
                                prost_reflect::Kind::Message(message) => message,
                                _ => unreachable!(),
                            };
                            let value = entry.get_field_by_name("value").unwrap();
                            Shape::Map(Box::new(
                                if let prost_reflect::Kind::Message(message) = value.kind() {
                                    Shape::Message(message)
                                } else {
                                    Shape::Skip
                                },
                            ))
                        } else if field.is_list() {
                            Shape::List(Box::new(kind))
                        } else {
                            kind
                        };
                        (Some(field.number().to_string()), shape)
                    }
                    None => (None, Shape::Skip),
                },
                Shape::Map(value) => (Some(key.clone()), *value.clone()),
                _ => (None, Shape::Skip),
            };
            if let Some(identity) = identity
                && !seen.insert(identity)
            {
                return Err(serde::de::Error::custom(format!(
                    "duplicate protobuf field or map key {key:?}"
                )));
            }
            map.next_value_seed(shape)?;
        }
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let element = match self {
            Shape::List(shape) => *shape,
            _ => Shape::Skip,
        };
        while seq.next_element_seed(element.clone())?.is_some() {}
        Ok(())
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }
}

// Stored auth JSONB has unique keys. Only inspect borrowed spans on a failed
// decode, preserving the original error for unsupported values and shapes.
pub(crate) fn decode_auth(message: &str, json: &str) -> Result<DynamicMessage, serde_json::Error> {
    decode(message, json).map_err(|error| {
        if error.is_data()
            && let Some(detail) = auth_diagnostic(message, json, &error)
        {
            return serde::de::Error::custom(detail);
        }
        error
    })
}

fn auth_diagnostic(message: &str, json: &str, error: &serde_json::Error) -> Option<String> {
    use prost_reflect::Kind;
    use serde_json::value::RawValue;
    use std::collections::HashMap;

    // serde reports the byte column at the end of a bad scalar. Go reports
    // the Unicode column of its first character in the original JSON text.
    let line = error.line();
    let start = json
        .split_inclusive('\n')
        .take(line.checked_sub(1)?)
        .map(str::len)
        .sum::<usize>();
    let end = start.checked_add(error.column())?;
    let mut descriptor = DESCRIPTORS.get_message_by_name(message)?;
    let mut object = json;
    loop {
        let fields: HashMap<String, &RawValue> = serde_json::from_str(object).ok()?;
        let (name, value) = fields.into_iter().find(|(_, value)| {
            let offset = value.get().as_ptr() as usize - json.as_ptr() as usize;
            offset < end && end <= offset + value.get().len()
        })?;
        let field = descriptor
            .get_field_by_json_name(&name)
            .or_else(|| descriptor.get_field_by_name(&name))?;
        if field.is_list() || field.is_map() {
            return None;
        }
        let token = value.get();
        let offset = token.as_ptr() as usize - json.as_ptr() as usize;
        if token.starts_with('{')
            && let Kind::Message(child) = field.kind()
        {
            descriptor = child;
            object = token;
            continue;
        }
        if offset + token.len() != end
            || !matches!(token.as_bytes().first()?, b'-' | b'0'..=b'9' | b't' | b'f')
        {
            return None;
        }
        let column = json.get(start..offset)?.chars().count() + 1;
        let location = format!("(line {line}:{column})");
        return match field.kind() {
            Kind::String => Some(format!(
                "proto: {location}: invalid value for string field {}: {token}",
                field.json_name()
            )),
            Kind::Message(child) if child.full_name() == "google.type.Expr" => Some(format!(
                "proto: syntax error {location}: unexpected token {token}"
            )),
            _ => None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_diagnostic_uses_original_scalar_position_and_json_name() {
        let json = "{\n  \"é\": -42, \"last_login_workspace\": -42}";
        let error = decode_auth("bytebase.store.UserProfile", json).unwrap_err();
        assert_eq!(
            error.to_string(),
            "proto: (line 2:37): invalid value for string field lastLoginWorkspace: -42"
        );
        let binding = "bytebase.store.Binding";
        assert_eq!(
            decode_auth(binding, r#"{"condition":false}"#)
                .unwrap_err()
                .to_string(),
            "proto: syntax error (line 1:14): unexpected token false"
        );
        assert_eq!(
            decode_auth(binding, r#"{"condition":{"expression":17}}"#)
                .unwrap_err()
                .to_string(),
            "proto: (line 1:28): invalid value for string field expression: 17"
        );
    }

    #[test]
    fn auth_diagnostic_preserves_other_decodes() {
        let profile = "bytebase.store.UserProfile";
        let json = r#"{"unknown":17,"source":"ok"}"#;
        assert_eq!(
            decode_auth(profile, json).unwrap(),
            decode(profile, json).unwrap()
        );
        for bad in [
            r#"{"source":{},"other":42}"#,
            r#"{"lastLoginWorkspace":"a","last_login_workspace":3}"#,
            "{",
        ] {
            assert_eq!(
                decode_auth(profile, bad).unwrap_err().to_string(),
                decode(profile, bad).unwrap_err().to_string()
            );
        }
    }
}
