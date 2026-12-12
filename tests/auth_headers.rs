use axum::http::{HeaderMap, HeaderValue};
use bytebase_rust::auth::headers::{access_token, refresh_token};
#[test]
fn authorization_has_priority_and_malformed_header_does_not_fall_back() {
    let mut headers = HeaderMap::new();
    headers.insert("cookie", HeaderValue::from_static("access-token=good"));
    headers.insert("authorization", HeaderValue::from_static("Basic bad"));
    assert!(access_token(&headers).is_err());
    headers.insert("authorization", HeaderValue::from_static("bEaReR\tbad.jwt"));
    assert_eq!(access_token(&headers).unwrap(), "bad.jwt");
}
#[test]
fn source_cookie_helpers_have_different_quoting_and_first_match_rules() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_static("access-token=\"jwt\"; refresh-token=\"opaque\""),
    );
    assert_eq!(access_token(&headers).unwrap(), "jwt");
    assert_eq!(refresh_token(&headers), "\"opaque\"");
    headers.insert(
        "cookie",
        HeaderValue::from_static("access-token=; access-token=later"),
    );
    assert_eq!(access_token(&headers).unwrap(), "");
    headers.insert(
        "cookie",
        HeaderValue::from_static("access-token=bad\\value; access-token=valid"),
    );
    assert_eq!(access_token(&headers).unwrap(), "valid");
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("{}access-token=valid", "k=v;".repeat(3000))).unwrap(),
    );
    assert_eq!(access_token(&headers).unwrap(), "");
}
