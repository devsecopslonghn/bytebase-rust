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
