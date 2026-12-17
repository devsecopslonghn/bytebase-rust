use bytebase_rust::auth::mfa_credentials::verify_otp;

#[test]
fn otp_matches_rfc_sha1_and_source_neighbor_steps() {
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert!(verify_otp("287082", secret, 59));
    assert!(verify_otp("\u{a0}287082\u{85}", secret, 89));
    assert!(!verify_otp("287082", secret, 120));
    assert!(!verify_otp("２８７０８２", secret, 59));
    assert!(!verify_otp("28708", secret, 59));
}

#[test]
fn historical_base32_padding_cannot_join_independent_secrets() {
    assert!(verify_otp("645552", "MZTA====", 1_700_000_000));
    assert!(!verify_otp("645552", "MY======MY======", 1_700_000_000));
    assert!(!verify_otp("000000", "invalid!", 1_700_000_000));
}
