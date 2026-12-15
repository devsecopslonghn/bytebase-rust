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
