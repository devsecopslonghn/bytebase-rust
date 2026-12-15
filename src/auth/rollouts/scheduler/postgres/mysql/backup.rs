//! A single validated key lookup copied to a separate archive database.
use super::super::backup::Plan;
use super::{
    Attempt, Client, Duration, Error, Kind, Queryable, Script, driver_error, json, oneshot,
};
use serde_json::Value;

const ARCHIVE: &str = "bbdataarchive";

impl Script {
    pub(in crate::auth::rollouts::scheduler::postgres) fn backup_plan(
        &self,
        database: &str,
    ) -> Option<Plan> {
        if self.kind != Kind::Data
            || self.offset != 0
            || self.commands.len() != 1
            || database.is_empty()
            || database.eq_ignore_ascii_case(ARCHIVE)
            || !database
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || database.len() + self.table.len() > 47
        {
            return None;
        }
        let cmd = &self.commands[0];
        if cmd.starts_with("INSERT INTO ") {
            return Some(Plan::Inserts);
        }
        if !cmd.starts_with("UPDATE ") && !cmd.starts_with("DELETE FROM ") {
            return None;
        }
        let (_, id) = cmd.strip_suffix(';')?.rsplit_once(" WHERE id=")?;
        Some(Plan::MysqlRow(id.parse().ok()?))
    }

    pub(super) async fn backup(
        &self,
        job: &Attempt,
        db: &Client,
        secret: &str,
        cancel: &mut oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        job.log(
            db,
            json!({"type":"PRIOR_BACKUP_START","priorBackupStart":{}}),
        )
        .await?;
        let result = tokio::select! {
            biased;
            _=cancel => Err(Error::Cancelled),
            r=tokio::time::timeout(Duration::from_secs(60),self.archive(job,db,secret)) =>
                r.unwrap_or_else(|_|Err(Error::Other("MySQL backup timed out".into()))),
        };
        let detail = match &result {
            Ok(data) => json!({"priorBackupDetail":data}),
            Err(Error::Cancelled) => json!({"error":"context canceled"}),
            Err(err) => json!({"error":err.to_string()}),
        };
        job.log(
            db,
            json!({"type":"PRIOR_BACKUP_END","priorBackupEnd":detail}),
        )
        .await?;
        result.map(|_| ())
    }

    async fn archive(&self, job: &Attempt, db: &Client, secret: &str) -> Result<Value, Error> {
        let prefix = if job.scoped {
            format!("projects/{}/", job.project)
        } else {
            String::new()
        };
        let base = format!("{prefix}instances/{}/databases/", job.instance);
        let target = format!("{base}{ARCHIVE}");
        let Some(row)=db.query_opt("SELECT d.project FROM db d JOIN project p ON p.resource_id=d.project
            WHERE d.instance=$1 AND d.name=$2 AND NOT d.deleted AND p.workspace=$3 AND NOT p.deleted",
            &[&job.instance,&ARCHIVE,&job.workspace]).await? else {
            return Err(Error::Other(format!("backup database {target:?} not found")));
        };
        let Plan::MysqlRow(id) = job.prior_backup else {
            return Ok(json!({}));
        };
        let (mut client, _) = Self::connect(job, db, secret).await?;
        let table = &self.table;
        let database = &job.database;
        let columns:Vec<String>=client.exec("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? ORDER BY ORDINAL_POSITION",(table,)).await.map_err(driver_error)?;
        if columns.is_empty() {
            return Err(Error::Other("missing archive source".into()));
        }
        let names = columns
            .iter()
            .map(|col| format!("`{}`", col.replace('`', "``")))
            .collect::<Vec<_>>()
            .join(",");
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
        let name = format!("_{stamp}_{table}_{database}");
        let dst = format!("`{ARCHIVE}`.`{name}`");
        let src = format!("`{database}`.`{table}`");
        let create = format!("CREATE TABLE {dst} LIKE {src}");
        let insert = format!("INSERT INTO {dst} ({names}) SELECT {names} FROM {src} WHERE id={id}");
        let comment = format!(
            "ALTER TABLE {dst} COMMENT = 'task {}, source table ({database}, {table})'",
            job.task
        );
        for sql in [create, insert, comment] {
            if !job.owned(db).await? {
                return Err(Error::Cancelled);
            }
            client.query_drop(sql).await.map_err(driver_error)?;
        }
        let project: String = row.get(0);
        job.schema_syncs
            .enqueue(&job.workspace, &project, job.scoped, &job.instance, ARCHIVE)
            .await;
        Ok(json!({"items":[{
            "sourceTable":{"database":format!("{base}{database}"),"table":table},
            "targetTable":{"database":target,"table":name},
            "startPosition":{"line":1,"column":1},
            "endPosition":{"line":1,"column":self.commands[0].len()+1}
        }]}))
    }
}
