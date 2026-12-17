use bytebase_rust::auth::tokens::*;

#[test]
fn access_expiration_boundary_and_refresh_extraction_are_distinct() {
    let token = mint(
        "person@example.com",
        "workspace-test",
        b"synthetic-key",
        100,
        10,
        TokenKind::Web,
    )
    .unwrap();
    assert!(verify_for_general_api(&token, b"synthetic-key", 109.999).is_ok());
    assert_eq!(
        verify_for_general_api(&token, b"synthetic-key", 110.0),
        Err(TokenError::Expired)
    );
    assert!(extract_for_refresh(&token, b"synthetic-key").is_ok());
    assert!(extract_for_refresh(&token, b"wrong-key").is_err());
}

#[test]
fn mcp_minting_keeps_resource_scope_and_general_api_refuses_it() {
    let token = mint(
        "person@example.com",
        "workspace-test",
        b"synthetic-key",
        100,
        3600,
        TokenKind::OAuth2 {
            client_id: "test-client",
            audience: "https://db.example.com/mcp",
            scope: "mcp:read",
        },
    )
    .unwrap();
    assert_eq!(
        verify_for_general_api(&token, b"synthetic-key", 101.0),
        Err(TokenError::Mcp)
    );
    let claims = extract_for_refresh(&token, b"synthetic-key").unwrap();
    assert_eq!(claims.audience, vec!["https://db.example.com/mcp"]);
    assert_eq!(claims.token_use, "mcp");
    assert!(verify_mfa(&token, b"synthetic-key", 101.0).is_err());
}
