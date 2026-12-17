use bytebase_rust::auth::password_credentials::{normalize_email, valid_email, verify_password};

#[test]
fn source_hash_parsing_keeps_historical_markers_without_accepting_newer_versions() {
    let hash = "$2a$04$04YxQS/wd34BttREEgRwhe1zSjT/z.2XWpXWDSIhHFdybAEymIatq";
    assert!(verify_password(b"fixture-password", hash));
    assert!(verify_password(
        b"fixture-password",
        &hash.replacen("$2a$", "$2z$", 1)
    ));
    assert!(!verify_password(
        b"fixture-password",
        &hash.replacen("$2a$", "$3a$", 1)
    ));
    assert!(!verify_password(b"fixture-password\0suffix", hash));
    assert!(!verify_password(b"wrong", hash));
}

#[test]
fn email_identity_matches_go_simple_case_mapping_and_invalid_syntax_is_rejected() {
    assert_eq!(
        normalize_email("\u{a0}İ@EXAMPLE.COM\u{85}"),
        "i@example.com"
    );
    assert!(valid_email(&normalize_email("İ@EXAMPLE.COM")));
    for email in [
        "",
        "a@@example.com",
        "a@-example.com",
        "a@a..com",
        "a\0@example.com",
    ] {
        assert!(!valid_email(email));
    }
}
