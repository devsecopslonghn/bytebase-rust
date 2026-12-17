//! Standard v1 page tokens. The caller picks each page's size independently.
use super::metadata_json;
use base64::{
    Engine, alphabet,
    engine::{GeneralPurpose, GeneralPurposeConfig},
};
use prost_reflect::{DynamicMessage, Value, prost::Message};

const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

#[derive(Debug)]
pub struct Page {
    pub limit: i32,
    pub offset: i32,
    pub upper_bound: Option<DynamicMessage>,
}

// Go reports a byte offset in the original input, including skipped CR/LF.
// This diagnostic pass only runs on malformed tokens.
fn invalid_base64_offset(input: &str) -> usize {
    let mut symbols = input
        .bytes()
        .enumerate()
        .filter(|(_, b)| !matches!(b, b'\r' | b'\n'));
    let mut width = 0;
    while let Some((index, b)) = symbols.next() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => width = (width + 1) % 4,
            b'=' if width >= 2 => {
                if width == 2 {
                    match symbols.next() {
                        Some((_, b'=')) => {}
                        Some((i, _)) => return i - 1,
                        None => return input.len(),
                    }
                }
                return symbols.next().map_or(input.len(), |(i, _)| i);
            }
            _ => return index,
        }
    }
    input.len() - width
}

fn token() -> DynamicMessage {
    metadata_json::decode("bytebase.store.PageToken", "{}").expect("pinned page descriptor")
}

impl Page {
    pub fn parse(size: i32, encoded: &str, maximum: i32) -> Result<Self, String> {
        let mut page = Self {
            limit: (if size <= 0 { 10 } else { size }).min(maximum),
            offset: 0,
            upper_bound: None,
        };
        if encoded.is_empty() {
            return Ok(page);
        }
        let bytes = BASE64
            .decode(encoded.replace(['\r', '\n'], ""))
            .map_err(|_| format!("invalid page token: failed to decode page token: illegal base64 data at input byte {}",invalid_base64_offset(encoded)))?;
        let mut decoded = token();
        decoded.merge(bytes.as_slice()).map_err(|_|"invalid page token: failed to unmarshal page token: proto: cannot parse invalid wire-format data")?;
        let integer = |name| decoded.get_field_by_name(name).unwrap().as_i32().unwrap();
        if integer("limit") < 0 {
            return Err("page size cannot be negative".into());
        }
        page.offset = integer("offset");
        if decoded.has_field_by_name("create_time_upper_bound") {
            page.upper_bound = decoded
                .get_field_by_name("create_time_upper_bound")
                .unwrap()
                .as_message()
                .cloned();
        }
        Ok(page)
    }
    pub fn next_token(&self) -> String {
        let mut next = token();
        next.set_field_by_name("limit", Value::I32(self.limit));
        next.set_field_by_name("offset", Value::I32(self.offset.wrapping_add(self.limit)));
        if let Some(bound) = &self.upper_bound {
            next.set_field_by_name("create_time_upper_bound", Value::Message(bound.clone()));
        }
        BASE64.encode(next.encode_to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_base64_offsets_match_go() {
        for (input, offset) in [
            ("?", 0),
            ("AAAAAA", 4),
            ("AA=", 3),
            ("AA=A", 2),
            ("AA==\r\nA", 6),
            ("A\n?", 2),
        ] {
            assert!(
                Page::parse(1, input, 1000)
                    .unwrap_err()
                    .ends_with(&format!("input byte {offset}"))
            );
        }
    }

    #[test]
    fn new_size_wins_and_snapshot_bound_survives() {
        let page = Page::parse(3, "CAIQBBoCCAE=", 1000).unwrap();
        assert_eq!(page.offset, 4);
        assert_eq!(page.next_token(), "CAMQBxoCCAE=");
    }
}
