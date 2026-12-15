//! Validated primary key lookups copied to a separate archive database.
use super::super::backup::Plan;
use super::{
    Attempt, Client, Duration, Error, Kind, Queryable, Script, driver_error, json, oneshot,
};
use serde_json::Value;

const ARCHIVE: &str = "bbdataarchive";

#[derive(Default)]
struct BackupSession {
    connection: Option<(mysql_async::Conn, mysql_async::OptsBuilder)>,
    step: BackupStep,
}

#[derive(Default)]
enum BackupStep {
    #[default]
    Idle,
    Copy {
        dst: String,
        columns: Vec<String>,
    },
    Comment,
}

impl BackupStep {
    // Render the potentially long UNION only for interrupted backups.
    fn context(&self, script: &Script, job: &Attempt) -> String {
        let (dst, columns) = match self {
            Self::Idle => return String::new(),
            Self::Comment => return "failed to set table comment: ".into(),
            Self::Copy { dst, columns } => (dst, columns),
        };
        let Some(table) = script.archive_table() else {
            return String::new();
        };
        let create = format!("CREATE TABLE {dst} LIKE `{}`.`{table}`", job.database);
        let names = columns.join(",");
        // The public task log quotes Omni's compound statement, including
        // the source projection. Execution uses the equivalent key lookup.
        let projection = columns
            .iter()
            .map(|c| format!("`{table}`.{c}"))
            .collect::<Vec<_>>()
            .join(",");
        let arms = script
            .commands
            .iter()
            .filter_map(|command| command.strip_suffix(';')?.rsplit_once(" WHERE "))
            .map(|(_, predicate)| {
                let select = format!("SELECT {projection} FROM {table} WHERE {predicate}");
                if script.commands.len() > 1 {
                    format!("  ({select})")
                } else {
                    format!("  {select}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n  UNION DISTINCT\n");
        let statement = format!("{create};\nINSERT INTO {dst} ({names}){arms};");
        format!("failed to execute backup statement {statement:?}: ")
    }
}

impl Script {
    fn archive_table(&self) -> Option<&str> {
        if self.tables.len() != 1 {
            return None;
        }
        Some(self.tables.first_key_value()?.0.as_str())
    }

    pub(in crate::auth::rollouts::scheduler::postgres) fn backup_plan(
        &self,
        database: &str,
    ) -> Option<Plan> {
        if self.kind != Kind::Data
            || self.offset != 0
            || database.is_empty()
            || database.eq_ignore_ascii_case(ARCHIVE)
            || !database
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || database.len() + self.archive_table()?.len() > 47
        {
            return None;
        }
        let mut keys = Vec::new();
        let mut delete = None;
        let mut mixed = false;
        for (index, raw) in self.commands.iter().enumerate() {
            let cmd = raw.trim_ascii_start();
            if cmd.starts_with("INSERT INTO ") {
                if !keys.is_empty() {
                    return None;
                }
                continue;
            }
            if delete.is_none() && index != 0 {
                return None;
            }
            let remove = cmd.starts_with("DELETE FROM ");
            mixed |= delete
                .replace(remove)
                .is_some_and(|previous| previous != remove);
            let (_, predicate) = cmd.strip_suffix(';')?.rsplit_once(" WHERE ")?;
            if let Some(id) = predicate.strip_prefix("id=") {
                keys.push(id.parse().ok()?);
            } else {
                let list = predicate.strip_prefix("id IN (")?.strip_suffix(')')?;
                for id in list.split(',') {
                    keys.push(id.trim_ascii_start().parse().ok()?);
                }
            }
        }
        if keys.is_empty() {
            Some(Plan::Inserts)
        } else {
            Some(Plan::MysqlRows { keys, mixed })
        }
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
        let mut session = BackupSession::default();
        let outcome = tokio::select! {
            biased;
            _=cancel => Err(Error::Cancelled),
            r=tokio::time::timeout(Duration::from_secs(60),self.archive(job,db,secret,&mut session)) =>
                r.map_err(|_|Error::Other("MySQL backup timed out".into())),
        };
        let result = match outcome {
            Ok(result) => result,
            Err(error) => {
                if let Some((client, opts)) = session.connection {
                    super::interrupt(client.id(), opts).await;
                    drop(client);
                }
                Err(error)
            }
        };
        let detail = match &result {
            Ok(data) => json!({"priorBackupDetail":data}),
            Err(Error::Cancelled) => {
                json!({"error":format!("{}context canceled",session.step.context(self, job))})
            }
            Err(err) => json!({"error":err.to_string()}),
        };
        job.log(
            db,
            json!({"type":"PRIOR_BACKUP_END","priorBackupEnd":detail}),
        )
        .await?;
        result.map(|_| ())
    }

    async fn archive(
        &self,
        job: &Attempt,
        db: &Client,
        secret: &str,
        session: &mut BackupSession,
    ) -> Result<Value, Error> {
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
        let Plan::MysqlRows { keys, mixed } = &job.prior_backup else {
            return Ok(json!({}));
        };
        let table = self
            .archive_table()
            .ok_or_else(|| Error::Other("invalid archive target".into()))?;
        if *mixed {
            return Err(Error::Other(format!(
                "failed to transform DML to select: prior backup cannot handle mixed DML statements on the same table {}.{}",
                job.database, table
            )));
        }
        let (client, _) = session
            .connection
            .insert(Self::connect(job, db, secret).await?);
        let database = &job.database;
        let columns:Vec<String>=client.exec("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND GENERATION_EXPRESSION='' ORDER BY ORDINAL_POSITION",(table,)).await.map_err(driver_error)?;
        if columns.is_empty() {
            return Err(Error::Other("missing archive source".into()));
        }
        let columns = columns
            .iter()
            .map(|col| format!("`{}`", col.replace('`', "``")))
            .collect::<Vec<_>>();
        let names = columns.join(",");
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
        let name = format!("_{stamp}_{table}_{database}");
        let dst = format!("`{ARCHIVE}`.`{name}`");
        let src = format!("`{database}`.`{table}`");
        let create = format!("CREATE TABLE {dst} LIKE {src}");
        // Each key is a parsed integer. The primary key is unique, so
        // IN archives an original row once even if several writes hit it.
        let ids = keys
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let insert =
            format!("INSERT INTO {dst} ({names}) SELECT {names} FROM {src} WHERE id IN ({ids})");
        let comment = format!(
            "ALTER TABLE {dst} COMMENT = 'task {}, source table ({database}, {table})'",
            job.task
        );
        session.step = BackupStep::Copy { dst, columns };
        for sql in [create, insert] {
            if !job.owned(db).await? {
                return Err(Error::Cancelled);
            }
            client.query_drop(sql).await.map_err(driver_error)?;
        }
        session.step = BackupStep::Comment;
        if !job.owned(db).await? {
            return Err(Error::Cancelled);
        }
        client.query_drop(comment).await.map_err(driver_error)?;
        session.step = BackupStep::Idle;
        let project: String = row.get(0);
        job.schema_syncs
            .enqueue(&job.workspace, &project, job.scoped, &job.instance, ARCHIVE)
            .await;
        let mut line = 1;
        let mut column = 1;
        for byte in self.commands.iter().flat_map(|cmd| cmd.bytes()) {
            if byte == b'\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        Ok(json!({"items":[{
            "sourceTable":{"database":format!("{base}{database}"),"table":table},
            "targetTable":{"database":target,"table":name},
            "startPosition":{"line":1,"column":1},
            "endPosition":{"line":line,"column":column}
        }]}))
    }
}
