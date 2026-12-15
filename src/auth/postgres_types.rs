//! PostgreSQL type fragments for editor casts and plain column declarations.
//! Caller grammars supply ASCII case folding and consume the whole input.

// Bounded modifiers exclude expressions, quoted identifiers and nested lists.
pub(super) const SIZED: &str =
    r"(?:varchar\([1-9][0-9]{0,5}\)|(?:decimal|numeric)\([1-9][0-9]{0,2}(?:, *[0-9]{1,3})?\))";
pub(super) const PAYLOAD: &str = r"(?:varchar|numeric|decimal|timestamp(?:tz)?(?:\([0-6]\))?)";

// Called only after matching a complete field list. Parentheses here
// surround type modifiers, never expressions, strings or nested groups.
pub(super) fn columns(fields: &str) -> impl Iterator<Item = &str> {
    let mut modifier = false;
    fields
        .split(move |ch| {
            match ch {
                '(' => modifier = true,
                ')' => modifier = false,
                ',' => return !modifier,
                _ => {}
            }
            false
        })
        .map(str::trim_ascii)
}

// Synchronized column types use format_type spellings rather than
// aliases from the original CREATE. Do not infer a key for domains,
// arrays or expressions from a matching type prefix.
pub(super) fn catalog_key(ty: &str) -> bool {
    use regex::Regex;
    use std::sync::LazyLock;
    static SCALAR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r"\A(?:smallint|integer|bigint|uuid|text|boolean|date|character varying(?:\([1-9][0-9]{0,5}\))?|numeric(?:\([1-9][0-9]{0,2}(?:,[0-9]{1,3})?\))?|timestamp(?:\([0-6]\))? with(?:out)? time zone)\z"
    ).unwrap()
    });
    SCALAR.is_match(ty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synchronized_keys_require_a_whole_scalar_type() {
        for ty in [
            "numeric(12,2)",
            "character varying(32)",
            "timestamp(3) without time zone",
            "timestamp with time zone",
            "text",
            "date",
            "boolean",
        ] {
            assert!(catalog_key(ty), "{ty}");
        }
        for ty in [
            "integer[]",
            "public.text",
            "text COLLATE custom",
            "numeric(12,2)[]",
            "timestamp(7) with time zone",
            "jsonb",
        ] {
            assert!(!catalog_key(ty), "{ty}");
        }
    }
}
