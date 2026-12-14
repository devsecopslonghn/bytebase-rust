//! Store a complete schema read. The projection uses read time, whereas
//! every requested history row records its own snapshot, even if stale.
use super::request::Error;
use std::time::SystemTime;
use tokio_postgres::{Client, Transaction};

pub(crate) struct Snapshot {
    pub backup_available: bool,
    pub read_at: SystemTime,
    pub metadata: String,
    pub dump: String,
}

pub(crate) struct Database<'a> {
    pub instance: &'a str,
    pub name: &'a str,
    pub project: &'a str,
}

impl Database<'_> {
    async fn lock<'a>(&self, db: &'a mut Client, schema: bool) -> Result<Transaction<'a>, Error> {
        let tx = db.transaction().await?;
        if schema {
            tx.query(
                "SELECT 1 FROM db_schema WHERE instance=$1 AND db_name=$2 FOR UPDATE",
                &[&self.instance, &self.name],
            )
            .await?;
        }
        if tx
            .query_opt(
                "SELECT 1 FROM db d JOIN instance i ON i.resource_id=d.instance
            WHERE d.instance=$1 AND d.name=$2 AND d.project=$3 AND NOT d.deleted AND NOT i.deleted
              AND (i.project IS NULL OR i.project=d.project) FOR UPDATE OF d",
                &[&self.instance, &self.name, &self.project],
            )
            .await?
            .is_none()
        {
            return Err(Error::Other("schema sync target changed".into()));
        }
        Ok(tx)
    }

    pub(crate) async fn project(&self, db: &mut Client, snapshot: &Snapshot) -> Result<(), Error> {
        let tx = self.lock(db, true).await?;
        let stored = tx
            .execute(
                "INSERT INTO db_schema(instance,db_name,metadata,raw_dump,synced_at)
            VALUES($1,$2,$3::text::json,$4,$5)
            ON CONFLICT(instance,db_name) DO UPDATE SET metadata=excluded.metadata,
              raw_dump=excluded.raw_dump,synced_at=excluded.synced_at
            WHERE db_schema.synced_at IS NULL OR db_schema.synced_at<=excluded.synced_at",
                &[
                    &self.instance,
                    &self.name,
                    &snapshot.metadata,
                    &snapshot.dump,
                    &snapshot.read_at,
                ],
            )
            .await?;
        tx.commit().await?;
        if stored == 1 {
            let tx = self.lock(db, false).await?;
            tx.execute("UPDATE db SET metadata=(metadata-'syncError'-'backupAvailable'-'datashare') ||
                CASE WHEN $3 THEN '{\"backupAvailable\":true}'::jsonb ELSE '{}'::jsonb END ||
                jsonb_build_object('syncStatus','SYNC_STATUS_OK','lastSyncTime',
                    to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))
                WHERE instance=$1 AND name=$2",&[&self.instance,&self.name,&snapshot.backup_available]).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    pub(crate) async fn record(
        &self,
        db: &mut Client,
        snapshot: &Snapshot,
    ) -> Result<String, Error> {
        self.project(db, snapshot).await?;
        let tx = self.lock(db, false).await?;
        let history = tx
            .query_one(
                "INSERT INTO sync_history(instance,db_name,metadata,raw_dump)
            VALUES($1,$2,$3::text::json,$4) RETURNING resource_id",
                &[
                    &self.instance,
                    &self.name,
                    &snapshot.metadata,
                    &snapshot.dump,
                ],
            )
            .await
            .map_err(|err| {
                Error::Other(format!(
                    "failed to insert sync history for database {:?}: failed to insert: {}",
                    self.name,
                    Error::Database(err)
                ))
            })?
            .get(0);
        tx.commit().await?;
        Ok(history)
    }
}
