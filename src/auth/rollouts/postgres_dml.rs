//! Regex fragments shared by PostgreSQL execution and backup preview.
pub(super) const IDENTIFIER: &str = r#"(?:[a-z_][a-z_0-9]*|"(?u:[^"\x00\r\n]|"")+")"#;
// Ordinary strings only. Backslash behavior depends on the server's
// standard_conforming_strings setting. Quotes escape by doubling.
pub(super) const LITERAL: &str =
    r"(?:-?[0-9]+(?:\.[0-9]+)?|NULL|TRUE|FALSE|'(?u:[^'\\\x00\r\n]|'')*')";
