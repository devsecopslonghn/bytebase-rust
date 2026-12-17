//! Engine registrations from backend/common/engines and omni/engines.
//! Only known engines can skip checks. An absent Rust implementation
//! must never make an unknown target pass.

pub(super) const NO_STATEMENT_CHECKS: &[&str] = &[
    "CASSANDRA",
    "CLICKHOUSE",
    "COSMOSDB",
    "DATABRICKS",
    "DORIS",
    "ELASTICSEARCH",
    "HIVE",
    "MONGODB",
    "REDIS",
    "SPANNER",
    "STARROCKS",
    "TRINO",
];

pub(super) const STANDARD_REVIEWERS: &[&str] = &[
    "POSTGRES",
    "MYSQL",
    "MARIADB",
    "MSSQL",
    "TIDB",
    "OCEANBASE",
    "ORACLE",
    "SNOWFLAKE",
];

// These engines retain V1 advice when SQL Review V2 is enabled.
pub(super) const LEGACY_REVIEWERS: &[&str] = &["BIGQUERY", "COCKROACHDB", "DYNAMODB", "REDSHIFT"];

pub(super) fn without_reviewer() -> &'static [&'static str] {
    static ENGINES: std::sync::LazyLock<Vec<&str>> = std::sync::LazyLock::new(|| {
        NO_STATEMENT_CHECKS
            .iter()
            .chain(LEGACY_REVIEWERS)
            .copied()
            .collect()
    });
    &ENGINES
}

// CheckRelease calls GetSQLSummaryReport even without StatementReport.
// Only engines with no parser, legacy reviewer or separate syntax pass
// can stop before acquiring a driver and return just the target and file.
pub(super) fn file_only(engine: &str) -> bool {
    matches!(
        engine,
        "CLICKHOUSE" | "COSMOSDB" | "DATABRICKS" | "ELASTICSEARCH" | "HIVE" | "REDIS"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_registration_is_unambiguous() {
        let mut known = std::collections::HashSet::new();
        for &engine in STANDARD_REVIEWERS.iter().chain(without_reviewer()) {
            assert!(known.insert(engine));
            if file_only(engine) {
                assert!(NO_STATEMENT_CHECKS.contains(&engine));
            }
        }
        for engine in ["", "FUTURE_ENGINE"] {
            assert!(!known.contains(engine));
            assert!(!file_only(engine));
        }
    }
}
