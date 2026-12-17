use bytebase_rust::auth::session_policy::{LicenseMode, LicenseVerifier};

#[test]
fn pinned_trust_keys_never_grant_on_unverified_claims() {
    // A payload claiming Enterprise must not unlock duration control without RSA verification.
    let forged = "eyJhbGciOiJIUzI1NiIsImtpZCI6InYxIn0.eyJpc3MiOiJieXRlYmFzZSIsImF1ZCI6ImJiLmxpY2Vuc2UiLCJwbGFuIjoiRU5URVJQUklTRSJ9.c2lnbmF0dXJl";
    for mode in [LicenseMode::Development, LicenseMode::Production] {
        let verifier = LicenseVerifier::source(mode);
        assert!(verifier.parse(forged, "ws-a", 1_800_000_000.0).is_err());
        let effective = verifier.effective(forged, "ws-a", 1_800_000_000.0);
        assert_eq!(effective.plan, "FREE");
        assert!(!effective.feature_enabled("FEATURE_TOKEN_DURATION_CONTROL"));
        assert!(!effective.feature_enabled("FEATURE_PASSWORD_RESTRICTIONS"));
    }
}

#[test]
fn public_key_configuration_rejects_non_key_input() {
    assert!(LicenseVerifier::from_public_key_pem("not a public key").is_err());
}
