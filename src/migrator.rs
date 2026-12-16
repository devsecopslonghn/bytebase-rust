//! PostgreSQL metadata startup, following backend/migrator/migrator.go.
//! Keep the guard alive on a dedicated connection across per-file commits.
mod audit;
mod drafts;
mod steps;
use bytebase_rust::store::metadata_connection::Pool;
use std::error::Error;
use steps::STEPS;
use tokio_postgres::Client;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const LATEST: &str = include_str!("../resources/migrations/LATEST.sql");
fn pending(version: &str) -> Result<&'static [(&'static str, &'static str)]> {
    if version == "3.5.14" {
        return Ok(STEPS);
    }
    let index = STEPS
        .iter()
        .position(|(v, _)| *v == version)
        .ok_or("unsupported metadata schema version (expected 3.5.14 through 3.25.3)")?;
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
            if version == "3.13.21" {
                audit::migrate(&mut db).await?;
            }
            if version == "3.21.1" {
                drafts::backfill(&mut db).await?;
            }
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
        let expected: Vec<_> = [
            (5, 15, 18),
            (6, 0, 6),
            (7, 0, 28),
            (8, 0, 5),
            (9, 0, 11),
            (10, 0, 9),
            (11, 0, 22),
            (12, 0, 6),
            (13, 0, 32),
            (14, 0, 35),
            (15, 0, 12),
            (16, 0, 5),
            (17, 0, 17),
            (18, 0, 3),
            (19, 0, 2),
            (20, 0, 5),
            (21, 0, 5),
            (22, 0, 15),
            (23, 0, 6),
            (24, 0, 3),
            (25, 0, 4),
        ]
        .into_iter()
        .flat_map(|(minor, start, end)| (start..end).map(move |i| format!("3.{minor}.{i}")))
        .collect();
        assert_eq!(STEPS.iter().map(|s| s.0).collect::<Vec<_>>(), expected);
        assert_eq!(pending("3.5.14").unwrap().len(), STEPS.len());
        for (i, (version, _)) in STEPS.iter().enumerate() {
            assert_eq!(pending(version).unwrap().len(), STEPS.len() - i - 1);
            assert_eq!(
                pending(version).unwrap().first().map(|s| s.0),
                STEPS.get(i + 1).map(|s| s.0)
            );
        }
        for version in ["", "3.5.13", "3.4.1", "3.25.03", "3.25.4", "4.0.0"] {
            assert!(pending(version).is_err())
        }
    }
}
