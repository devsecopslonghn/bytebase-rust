use bytebase_rust::store::metadata_json;

#[test]
fn go_protojson_alias_duplicates_are_rejected_even_when_null() {
    for json in [
        r#"{"otpSecret":"first","otp_secret":"second"}"#,
        r#"{"otpSecret":null,"otp_secret":"second"}"#,
    ] {
        assert!(metadata_json::decode("bytebase.store.MFAConfig", json).is_err());
    }
    assert!(
        metadata_json::decode(
            "bytebase.store.IamPolicy",
            r#"{"bindings":[{"role":"a","role":"b"}]}"#
        )
        .is_err()
    );
}

#[test]
fn metadata_json_uses_proto_aliases_timestamps_and_unknown_field_rules() {
    let profile=metadata_json::decode("bytebase.store.UserProfile",r#"{"last_login_workspace":"ws-a","lastLoginTime":"2025-01-01T01:00:00+01:00","unknown":42}"#).unwrap();
    assert_eq!(
        serde_json::to_value(profile).unwrap(),
        serde_json::json!({"lastLoginWorkspace":"ws-a","lastLoginTime":"2025-01-01T00:00:00Z"})
    );
    assert!(
        metadata_json::decode("bytebase.store.UserProfile", r#"{"lastLoginTime":42}"#).is_err()
    );
}
