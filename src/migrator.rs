//! PostgreSQL metadata startup, following backend/migrator/migrator.go.
//! Keep the guard alive on a dedicated connection across per-file commits.
mod drafts;
use deadpool_postgres::Pool;
use std::error::Error;
use tokio_postgres::Client;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const LATEST: &str = include_str!("../resources/migrations/LATEST.sql");
const STEPS: &[(&str, &str)] = &[
    (
        "3.21.1",
        include_str!("../resources/migrations/3.21/0001##backfill_ui_plan_draft_issues.sql"),
    ),
    (
        "3.21.2",
        include_str!("../resources/migrations/3.21/0002##migrate_instance_sync_databases.sql"),
    ),
    (
        "3.21.3",
        include_str!("../resources/migrations/3.21/0003##migrate_gcp_data_source_fields.sql"),
    ),
    (
        "3.21.4",
        include_str!("../resources/migrations/3.21/0004##add_query_history_created_at_index.sql"),
    ),
    (
        "3.22.0",
        include_str!("../resources/migrations/3.22/0000##retire_export_data.sql"),
    ),
    (
        "3.22.1",
        include_str!("../resources/migrations/3.22/0001##oauth2_refresh_token_config.sql"),
    ),
    (
        "3.22.2",
        include_str!("../resources/migrations/3.22/0002##add_instance_project.sql"),
    ),
    (
        "3.22.3",
        include_str!("../resources/migrations/3.22/0003##hash_directory_sync_token.sql"),
    ),
    (
        "3.22.4",
        include_str!("../resources/migrations/3.22/0004##drop_task_run_log_pkey.sql"),
    ),
    (
        "3.22.5",
        include_str!("../resources/migrations/3.22/0005##scope_sheet_blob.sql"),
    ),
    (
        "3.22.6",
        include_str!("../resources/migrations/3.22/0006##rename_worksheet_to_saved_query.sql"),
    ),
    (
        "3.22.7",
        include_str!("../resources/migrations/3.22/0007##saved_query_permissions_folder_star.sql"),
    ),
    (
        "3.22.8",
        include_str!("../resources/migrations/3.22/0008##saved_query_bindings.sql"),
    ),
    (
        "3.22.9",
        include_str!("../resources/migrations/3.22/0009##split_saved_query_manage.sql"),
    ),
    (
        "3.22.10",
        include_str!("../resources/migrations/3.22/0010##saved_query_updated_at_index.sql"),
    ),
    (
        "3.22.11",
        include_str!("../resources/migrations/3.22/0011##sample_project_instance.sql"),
    ),
    (
        "3.22.12",
        include_str!("../resources/migrations/3.22/0012##login_attempt.sql"),
    ),
    (
        "3.22.13",
        include_str!("../resources/migrations/3.22/0013##sample_instance_setup.sql"),
    ),
    (
        "3.22.14",
        include_str!("../resources/migrations/3.22/0014##token_row_created_at.sql"),
    ),
    (
        "3.23.0",
        include_str!("../resources/migrations/3.23/0000##review_run.sql"),
    ),
    (
        "3.23.1",
        include_str!("../resources/migrations/3.23/0001##issue_comment_thread.sql"),
    ),
    (
        "3.23.2",
        include_str!("../resources/migrations/3.23/0002##plan_last_editor_approval.sql"),
    ),
    (
        "3.23.3",
        include_str!("../resources/migrations/3.23/0003##identity_provider_list_permission.sql"),
    ),
    (
        "3.23.4",
        include_str!("../resources/migrations/3.23/0004##workload_identity_audiences.sql"),
    ),
    (
        "3.23.5",
        include_str!("../resources/migrations/3.23/0005##issue_comment_creator_nullable.sql"),
    ),
    (
        "3.24.0",
        include_str!("../resources/migrations/3.24/0000##access_grant_query_hash.sql"),
    ),
    (
        "3.24.1",
        include_str!("../resources/migrations/3.24/0001##mssql_verify_tls_off.sql"),
    ),
    (
        "3.24.2",
        include_str!("../resources/migrations/3.24/0002##oracle_tls_off.sql"),
    ),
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
    if version == "3.21.0" {
        return Ok(STEPS);
    }
    let index = STEPS
        .iter()
        .position(|(v, _)| *v == version)
        .ok_or("unsupported metadata schema version (expected 3.21.0 through 3.25.3)")?;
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
        let expected: Vec<_> = [(21, 1, 5), (22, 0, 15), (23, 0, 6), (24, 0, 3), (25, 0, 4)]
            .into_iter()
            .flat_map(|(minor, start, end)| (start..end).map(move |i| format!("3.{minor}.{i}")))
            .collect();
        assert_eq!(STEPS.iter().map(|s| s.0).collect::<Vec<_>>(), expected);
        assert_eq!(pending("3.21.0").unwrap().len(), STEPS.len());
        for (i, (version, _)) in STEPS.iter().enumerate() {
            assert_eq!(pending(version).unwrap().len(), STEPS.len() - i - 1);
            assert_eq!(
                pending(version).unwrap().first().map(|s| s.0),
                STEPS.get(i + 1).map(|s| s.0)
            );
        }
        for version in ["", "3.20.0", "3.20.4", "3.25.03", "3.25.4", "4.0.0"] {
            assert!(pending(version).is_err())
        }
    }
}
