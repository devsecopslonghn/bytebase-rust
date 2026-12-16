//! Validated primary key lookups copied to a separate archive database.
use super::super::backup::{MysqlGroup, Plan};
use super::{
    Attempt, Client, Duration, Error, Kind, Queryable, Script, driver_error, json, oneshot,
};
use crate::auth::rollouts::postgres_dml::advance;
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
        index: usize,
        dst: String,
        columns: Vec<String>,
    },
    Comment,
}

impl BackupStep {
    // Render the potentially long UNION only for interrupted backups.
    fn context(&self, script: &Script, job: &Attempt) -> String {
        let (index, dst, columns) = match self {
            Self::Idle => return String::new(),
            Self::Comment => return "failed to set table comment: ".into(),
            Self::Copy {
                index,
                dst,
                columns,
            } => (*index, dst, columns),
        };
        let Plan::MysqlRows { groups } = &job.prior_backup else {
            return String::new();
        };
        let group = &groups[index];
        let table = &group.table;
        let create = format!("CREATE TABLE {dst} LIKE `{}`.`{table}`", job.database);
        let names = columns.join(",");
        // The public task log quotes Omni's compound statement, including
        // the source projection. Execution uses the equivalent key lookup.
        let projection = columns
            .iter()
            .map(|c| format!("`{table}`.{c}"))
            .collect::<Vec<_>>()
            .join(",");
        let arms = group
            .statements
            .iter()
            .map(|&i| &script.commands[i].sql)
            .filter_map(|command| command.strip_suffix(';')?.rsplit_once(" WHERE "))
            .map(|(_, predicate)| {
                let select = format!("SELECT {projection} FROM {table} WHERE {predicate}");
                if group.statements.len() > 1 {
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
    pub(in crate::auth::rollouts::scheduler::postgres) fn backup_plan(
        &self,
        database: &str,
    ) -> Option<Plan> {
        // Additive DDL passes through the archive database lookup and
        // logs an empty detail. No table copy or synchronization is needed.
        if self.kind != Kind::Data {
            return Some(Plan::NoRows);
        }
        if self.has_bom
            || database.is_empty()
            || database.eq_ignore_ascii_case(ARCHIVE)
            || !database
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || self
                .tables
                .keys()
                .any(|table| database.len() + table.len() > 47)
        {
            return None;
        }
        // Group by first occurrence, independently of metadata lock order.
        // Positions refer to complete split segments including leading space.
        let mut groups = Vec::<MysqlGroup>::new();
        let mut pos = (1, 1);
        for (index, command) in self.commands.iter().enumerate() {
            let raw = &command.sql;
            let start = pos;
            // Omni splits the original sheet. The first segment starts before
            // the directives, while the executed command excludes them.
            let from = if index == 0 {
                self.body_position
            } else {
                (pos.0, pos.1 - 1)
            };
            let (line, column) = advance(from, raw);
            pos = (line, column + 1);
            if command.is_upsert() {
                // Claim the task. Go checks the archive database first, then
                // rejects the entire sheet before creating any archive tables.
                return Some(Plan::MysqlUnsupportedUpsert);
            }
            // Plain inserts occupy a segment but have no prior rows.
            let cmd = raw.trim_ascii_start();
            if cmd.starts_with("INSERT INTO ") {
                continue;
            }
            let delete = cmd.starts_with("DELETE FROM ");
            let table = command.table.as_str();
            let idx = groups
                .iter()
                .position(|g| g.table == table)
                .unwrap_or_else(|| {
                    groups.push(MysqlGroup {
                        table: table.to_owned(),
                        delete,
                        mixed: false,
                        keys: Vec::new(),
                        statements: Vec::new(),
                        start,
                        end: pos,
                    });
                    groups.len() - 1
                });
            let group = &mut groups[idx];
            group.end = pos;
            group.mixed |= group.delete != delete;
            group.statements.push(index);
            group.keys.extend_from_slice(&command.keys);
        }
        if groups.is_empty() {
            Some(Plan::NoRows)
        } else {
            Some(Plan::MysqlRows { groups })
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
        if matches!(job.prior_backup, Plan::MysqlUnsupportedUpsert) {
            return Err(Error::Other(
                "failed to transform DML to select: failed to prepare transformation: prior backup does not support REPLACE or INSERT ... ON DUPLICATE KEY UPDATE statements".into(),
            ));
        }
        let Plan::MysqlRows { groups } = &job.prior_backup else {
            return Ok(json!({}));
        };
        // Validate all changes before the first archive DDL commits.
        if let Some(group) = groups.iter().find(|g| g.mixed) {
            let table = &group.table;
            return Err(Error::Other(format!(
                "failed to transform DML to select: prior backup cannot handle mixed DML statements on the same table {}.{}",
                job.database, table
            )));
        }
        let (client, _) = session
            .connection
            .insert(Self::connect(job, db, secret).await?);
        let database = &job.database;
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S").to_string();
        let mut items = Vec::with_capacity(groups.len());
        for (index, group) in groups.iter().enumerate() {
            let table = &group.table;
            let keys = &group.keys;
            let columns:Vec<String>=client.exec("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND IFNULL(GENERATION_EXPRESSION,'')='' ORDER BY ORDINAL_POSITION",(table,)).await.map_err(driver_error)?;
            if columns.is_empty() {
                return Err(Error::Other("missing archive source".into()));
            }
            let columns = columns
                .iter()
                .map(|col| format!("`{}`", col.replace('`', "``")))
                .collect::<Vec<_>>();
            let names = columns.join(",");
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
            let insert = format!(
                "INSERT INTO {dst} ({names}) SELECT {names} FROM {src} WHERE id IN ({ids})"
            );
            let comment = format!(
                "ALTER TABLE {dst} COMMENT = 'task {}, source table ({database}, {table})'",
                job.task
            );
            session.step = BackupStep::Copy {
                index,
                dst,
                columns,
            };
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
            items.push(json!({
                "sourceTable":{"database":format!("{base}{database}"),"table":table},
                "targetTable":{"database":target,"table":name},
                "startPosition":{"line":group.start.0,"column":group.start.1},
                "endPosition":{"line":group.end.0,"column":group.end.1}
            }));
        }
        let project: String = row.get(0);
        job.schema_syncs
            .enqueue(&job.workspace, &project, job.scoped, &job.instance, ARCHIVE)
            .await;
        Ok(json!({"items":items}))
    }
}
