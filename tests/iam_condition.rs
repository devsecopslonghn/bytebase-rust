use bytebase_rust::auth::iam_condition::evaluate_at;

#[test]
fn residual_unknowns_and_runtime_errors_keep_distinct_source_outcomes() {
    let time = 1_700_000_000;
    assert_eq!(
        evaluate_at("resource.database == 'x' && false", time, 0),
        Ok(false)
    );
    assert_eq!(
        evaluate_at("resource.database == 'x' || 1/0 == 0", time, 0),
        Ok(true)
    );
    assert!(evaluate_at("resource.database.contains(string(1/0))", time, 0).is_err());
    assert!(evaluate_at("false && undeclared == 1", time, 0).is_err());
    assert!(evaluate_at("dyn('abc')[-1] == 'c'", time, 0).is_err());
}
