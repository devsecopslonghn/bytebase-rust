//! Regex fragments shared by PostgreSQL execution and backup preview.
pub(super) const IDENTIFIER: &str = r#"(?:[a-z_][a-z_0-9]*|"(?u:[^"\x00\r\n]|"")+")"#;
// Ordinary strings only. Backslash behavior depends on the server's
// standard_conforming_strings setting. Quotes escape by doubling.
pub(super) const LITERAL: &str =
    r"(?:-?[0-9]+(?:\.[0-9]+)?|NULL|TRUE|FALSE|'(?u:[^'\\\x00\r\n]|'')*')";

// Conditions are intentionally distinct from SET assignments. Keep all
// groups noncapturing so backup ranges retain their table and column slots.
pub(super) fn predicate() -> String {
    let list = format!(r"\(\s*{LITERAL}(?:\s*,\s*{LITERAL})*\s*\)");
    let comparison = format!(r"\s*(?:=|<>|!=|<=|>=|<|>)\s*{LITERAL}");
    let test = format!(r"\s+(?:IS\s+(?:NOT\s+)?NULL|(?:NOT\s+)?IN\s*{list})");
    let condition = format!(r"{IDENTIFIER}(?:{comparison}|{test})");
    format!(r"{condition}(?:\s+AND\s+{condition})*")
}
