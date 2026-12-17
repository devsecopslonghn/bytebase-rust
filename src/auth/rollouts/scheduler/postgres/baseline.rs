//! Commit initial and post-migration snapshots independently of managed SQL.
use super::{Attempt, Client, Error, json};
pub(super) use crate::auth::pg_schema::read;
use crate::store::schema_history::{Database, Snapshot};

impl Attempt {
    pub(super) async fn finish_with_snapshot(
        &self,
        db: &mut Client,
        client: &mut Client,
        history: &str,
        success: bool,
    ) -> Result<(), Error> {
        self.finish_snapshot(db, history, success, async {
            // Schema synchronization uses the configured login.
            if self.tenant {
                client.batch_execute("RESET ROLE").await?;
            }
            read(client)
                .await?
                .ok_or_else(|| Error::Other("unsupported migration schema".into()))
        })
        .await
    }

    pub(super) async fn finish_snapshot(
        &self,
        db: &mut Client,
        history: &str,
        success: bool,
        read_snapshot: impl Future<Output = Result<Snapshot, Error>>,
    ) -> Result<(), Error> {
        let target = Database {
            instance: &self.instance,
            name: &self.database,
            project: &self.project,
        };
        // Explicit cancellation only stops the driver. Like Go, finish
        // the failed migration history, but never finalize a reaped attempt.
        if !self.owned(db).await?
            && db
                .query_opt(
                    "SELECT 1 FROM task_run
            WHERE project=$1 AND id=$2 AND replica_id=$3 AND status='CANCELED'",
                    &[&self.project, &self.id, &self.replica],
                )
                .await?
                .is_none()
        {
            return Err(Error::Cancelled);
        }
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_START","databaseSyncStart":{}}),
        )
        .await?;
        let sync = async {
            let snapshot = read_snapshot.await?;
            target.record(db, &snapshot).await
        }
        .await;
        let mut end = json!({});
        if let Err(err) = &sync {
            end["error"] = json!(err.to_string());
        }
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_END","databaseSyncEnd":end}),
        )
        .await?;
        if sync.is_err() {
            // Refresh only the live projection. Never repeat managed SQL or
            // attach a later snapshot to this migration's changelog.
            self.schema_syncs
                .enqueue(
                    &self.workspace,
                    &self.project,
                    self.scoped,
                    &self.instance,
                    &self.database,
                )
                .await;
        }
        let status = if success { "DONE" } else { "FAILED" };
        db.execute("UPDATE changelog SET status=$2,sync_history=$3 WHERE resource_id=$1 AND status='PENDING'",
            &[&history, &status, &sync.ok()]).await?;
        Ok(())
    }

    pub(super) async fn baseline(
        &self,
        db: &mut Client,
        snapshot: Result<Snapshot, Error>,
    ) -> Result<(), Error> {
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_START","databaseSyncStart":{}}),
        )
        .await?;
        let target = Database {
            instance: &self.instance,
            name: &self.database,
            project: &self.project,
        };
        let mut synced = false;
        let result = async {
            let history = target.record(db, &snapshot?).await?;
            synced = true;
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            let payload =
                json!({"gitCommit":option_env!("BYTEBASE_GIT_COMMIT").unwrap_or("unknown")});
            db.execute(
                "INSERT INTO changelog(instance,db_name,status,sync_history,payload)
                VALUES($1,$2,'DONE',$3,$4::text::jsonb)",
                &[
                    &self.instance,
                    &self.database,
                    &history,
                    &payload.to_string(),
                ],
            )
            .await
            .map_err(|err| Error::Other(format!("failed to insert: {}", Error::Database(err))))?;
            Ok::<_, Error>(())
        }
        .await;
        let mut end = json!({});
        if let Err(err) = &result {
            end["error"] = json!(err.to_string());
        }
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_END","databaseSyncEnd":end}),
        )
        .await?;
        match result {
            Ok(()) => Ok(()),
            Err(Error::Cancelled) => Err(Error::Cancelled),
            Err(err) => {
                let context = if synced {
                    "failed to create baseline changelog"
                } else {
                    "failed to sync database schema for baseline"
                };
                Err(Error::Other(format!(
                    "failed to ensure baseline changelog: {context}: {err}"
                )))
            }
        }
    }
}
