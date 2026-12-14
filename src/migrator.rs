//! PostgreSQL metadata startup, following backend/migrator/migrator.go.
//! Keep the guard alive on a dedicated connection across per-file commits.
use deadpool_postgres::Pool;
use std::error::Error;
use tokio_postgres::Client;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const LATEST: &str = include_str!("../resources/migrations/LATEST.sql");
const STEPS: &[(&str, &str)] = &[
    (
        "3.25.0",
        include_str!("../resources/migrations/3.25/0000##sql_export_permission.sql"),
    ),
    (
        "3.25.1",
        include_str!("../resources/migrations/3.25/0001##db_schema_synced_at.sql"),
    ),
    (
        "3.25.2",
        include_str!("../resources/migrations/3.25/0002##ai_review_result_title.sql"),
    ),
    (
        "3.25.3",
        include_str!("../resources/migrations/3.25/0003##review_run_one_per_issue.sql"),
    ),
];

fn pending(version: &str) -> Result<&'static [(&'static str, &'static str)]> {
    if version == "3.24.2" {
        return Ok(STEPS);
    }
    let index = STEPS
        .iter()
        .position(|(v, _)| *v == version)
        .ok_or("unsupported metadata schema version (expected 3.24.2 through 3.25.3)")?;
    Ok(&STEPS[index + 1..])
}

async fn apply(db: &mut Client, version: &str, sql: &str) -> Result<()> {
    let tx = db.transaction().await?;
    let failed = |e: tokio_postgres::Error| {
        let code = e.code().map_or("unknown", |s| s.code());
        format!("metadata migration {version} failed (SQLSTATE {code})")
    };
    tx.batch_execute(sql).await.map_err(failed)?;
    tx.execute(
        "INSERT INTO instance_change_history(version) VALUES ($1)",
        &[&version],
    )
    .await
    .map_err(failed)?;
    tx.commit().await.map_err(failed)?;
    Ok(())
}

pub(super) async fn migrate(pool: &Pool) -> Result<()> {
    let mut guard = pool.get().await?;
    let lock = guard.transaction().await?;
    lock.batch_execute(
        "SET LOCAL idle_in_transaction_session_timeout=0;
        SELECT pg_advisory_xact_lock(1002::bigint)",
    )
    .await?;
    let mut db = pool.get().await?;
    let state = db
        .query_one(
            "SELECT current_schema::text,
        EXISTS(SELECT FROM information_schema.tables WHERE table_name='principal'),
        EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)",
            &[],
        )
        .await?;
    if state.get::<_, Option<&str>>(0) != Some("public") {
        return Err("metadata requires public as the current schema".into());
    }
    if state.get::<_, bool>(1) {
        let latest = db
            .query_opt(
                "SELECT version FROM instance_change_history ORDER BY id DESC LIMIT 1",
                &[],
            )
            .await?
            .ok_or("the latest database version is not found")?;
        for &(version, statement) in pending(latest.get(0))? {
            apply(&mut db, version, statement).await?;
        }
    } else {
        if state.get::<_, bool>(2) {
            return Err("refusing to initialize a nonempty public schema".into());
        }
        apply(&mut db, STEPS.last().unwrap().0, LATEST).await?;
    }
    lock.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_only_after_a_known_commit() {
        assert_eq!(pending("3.24.2").unwrap(), STEPS);
        for (i, (version, _)) in STEPS.iter().enumerate() {
            assert_eq!(pending(version).unwrap(), &STEPS[i + 1..]);
        }
        for version in ["", "3.21.0", "3.24.1", "3.25.03", "3.25.4", "4.0.0"] {
            assert!(pending(version).is_err())
        }
    }
}
