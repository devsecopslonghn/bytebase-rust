//! Execute integer DML or one additive InnoDB schema change per sheet.
//! MySQL implicitly commits DDL, so never combine it with DML here.
mod backup;
use super::{Attempt, Client, Error, json, oneshot};
use crate::auth::instances::mysql::options;
use crate::auth::rollouts::mysql_identifier as identifier;
use mysql_async::{Conn, prelude::Queryable};
use regex::Regex;
use std::{collections::BTreeMap, sync::LazyLock, time::Duration};

// Dropping a query future leaves an InnoDB lock wait active. The caller
// retains the unpooled session until the control request has finished.
async fn interrupt(connection_id: u32, opts: mysql_async::OptsBuilder) {
    if connection_id != 0 {
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let mut control = Conn::new(opts).await?;
            control
                .query_drop(format!("KILL QUERY {connection_id}"))
                .await
        })
        .await;
    }
}

struct Command {
    sql: String,
    table: String,
    keys: Vec<i64>,
}

pub(super) struct Script {
    tables: BTreeMap<String, Vec<String>>,
    commands: Vec<Command>,
    offset: usize,
    has_bom: bool,
    body_position: (u64, u64),
    kind: Kind,
    added_columns: Vec<String>,
    autocommit: bool,
    isolation: Option<mysql_async::IsolationLevel>,
}

impl Command {
    fn is_upsert(&self) -> bool {
        self.sql.contains(crate::auth::rollouts::MYSQL_DUPLICATE)
    }
}

fn driver_error(e: mysql_async::Error) -> Error {
    match e {
        mysql_async::Error::Server(server)
            if matches!(
                server.code,
                1050 | 1060 | 1061 | 1062 | 1072 | 1205 | 1213 | 1264 | 3819
            ) =>
        {
            Error::Other(format!(
                "Error {} ({}): {}",
                server.code, server.state, server.message
            ))
        }
        _ => Error::Other("MySQL migration failed".into()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Data,
    Create,
    Alter,
}

fn schema_change(sql: &str) -> Option<(Kind, &str, Vec<String>)> {
    static CREATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\ACREATE TABLE ([a-z_][a-z_0-9]{0,62}) \(id (?:INT|BIGINT) PRIMARY KEY, (.+)\) ENGINE=InnoDB;\z").unwrap()
    });
    static COLUMN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A([a-z_][a-z_0-9]{0,62}) (?:INT|BIGINT) NOT NULL(?: DEFAULT 0)?\z").unwrap()
    });
    if let Some(parts) = CREATE.captures(sql) {
        let name = parts.get(1)?.as_str();
        if !identifier(name) {
            return None;
        }
        // Keep the entire definition within the same 16-column bound as
        // INSERT. Later release files see every declared column in order.
        let mut columns = Vec::new();
        for field in parts.get(2)?.as_str().split(", ") {
            if columns.len() >= 15 {
                return None;
            }
            let column = COLUMN.captures(field)?.get(1)?.as_str();
            if !identifier(column) || column == "id" || columns.iter().any(|c| c == column) {
                return None;
            }
            columns.push(column.to_owned());
        }
        return Some((Kind::Create, name, columns));
    }
    let add = crate::auth::rollouts::mysql_addition(sql.strip_suffix(';')?)?;
    let columns = if add.index.is_some() {
        Vec::new()
    } else {
        vec![add.column.to_owned()]
    };
    Some((Kind::Alter, add.table, columns))
}

struct Batch<'a> {
    commands: &'a [Command],
    offset: usize,
}

impl Script {
    pub(super) fn parse(sql: &str) -> Option<Self> {
        static DELETE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\ADELETE FROM ([a-z_][a-z_0-9]{0,62})\z").unwrap());
        use mysql_async::IsolationLevel as My;
        use tokio_postgres::IsolationLevel as Pg;
        let sheet = crate::auth::rollouts::sheet::Sheet::parse(sql)?;
        let body_position =
            crate::auth::rollouts::postgres_dml::advance((1, 0), &sql[..sheet.offset]);
        let isolation = match sheet.isolation {
            None => None,
            Some(Pg::ReadUncommitted) => Some(My::ReadUncommitted),
            Some(Pg::ReadCommitted) => Some(My::ReadCommitted),
            Some(Pg::RepeatableRead) => Some(My::RepeatableRead),
            Some(Pg::Serializable) => Some(My::Serializable),
            _ => return None,
        };
        let mut commands = Vec::new();
        let mut tables = BTreeMap::<String, Vec<String>>::new();
        let sql_body = sheet.body.trim_ascii_end();
        if let Some((kind, name, added_columns)) = schema_change(sql_body) {
            return Some(Self {
                kind,
                added_columns,
                tables: BTreeMap::from([(name.to_owned(), Vec::new())]),
                commands: vec![Command {
                    sql: sql_body.to_owned(),
                    table: name.to_owned(),
                    keys: Vec::new(),
                }],
                offset: sheet.offset,
                body_position,
                autocommit: sheet.autocommit,
                has_bom: sql.starts_with('\u{feff}'),
                isolation,
            });
        }
        for cmd in sql_body.split_inclusive(';') {
            let body = cmd.trim_start_matches([' ', '\n']).strip_suffix(';')?;
            if commands.len() >= 32 {
                return None;
            }
            let keys;
            let (name, columns) = if body.starts_with("INSERT INTO ") {
                keys = Vec::new();
                crate::auth::rollouts::mysql_write_insert(body)?
            } else {
                let (head, predicate) = body.split_once(" WHERE ")?;
                keys = crate::auth::rollouts::mysql_keys(predicate)?;
                if head.starts_with("UPDATE ") {
                    crate::auth::rollouts::mysql_update(head)?
                } else {
                    let name = DELETE.captures(head)?.get(1)?.as_str();
                    if !identifier(name) {
                        return None;
                    }
                    (name, Vec::new())
                }
            };
            tables.entry(name.to_owned()).or_default().extend(
                columns
                    .into_iter()
                    .filter(|c| *c != "id")
                    .map(str::to_owned),
            );
            commands.push(Command {
                sql: cmd.to_owned(),
                keys,
                table: name.to_owned(),
            });
        }
        if tables.is_empty() {
            return None;
        }
        Some(Self {
            tables,
            kind: Kind::Data,
            added_columns: Vec::new(),
            commands,
            offset: sheet.offset,
            body_position,
            autocommit: sheet.autocommit,
            has_bom: sql.starts_with('\u{feff}'),
            isolation,
        })
    }

    pub(super) fn supports(&self, metadata: &str) -> bool {
        Self::supports_sequence(metadata, [self])
    }

    // Track only the integer columns the bounded grammar can introduce.
    // Never overwrite an existing definition when a retry skips older DDL.
    pub(super) fn supports_sequence<'a>(
        metadata: &str,
        scripts: impl IntoIterator<Item = &'a Script>,
    ) -> bool {
        let Ok(meta) = serde_json::from_str::<serde_json::Value>(metadata) else {
            return false;
        };
        let catalog = &meta["schemas"][0]["tables"];
        let tables = catalog.as_array().map(Vec::as_slice).unwrap_or_default();
        // Schema sync can describe cascading relationships. The bounded
        // task and prior-backup paths cannot yet archive their effects.
        let mut constrained = std::collections::HashSet::new();
        for t in tables {
            if let Some(keys) = t["foreignKeys"].as_array() {
                for fk in keys {
                    constrained.extend(t["name"].as_str());
                    constrained.extend(fk["referencedTable"].as_str());
                }
            }
            if t["checkConstraints"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
            {
                constrained.extend(t["name"].as_str());
            }
        }
        let mut additions = BTreeMap::<&str, Vec<&str>>::new();
        for script in scripts {
            for (name, written) in &script.tables {
                if constrained.contains(name.as_str()) {
                    return false;
                }
                let extra = additions.entry(name.as_str()).or_default();
                let existing = tables.iter().find(|t| t["name"] == name.as_str());
                if script.kind == Kind::Create {
                    if existing.is_none() && extra.is_empty() {
                        extra.push("id");
                        extra.extend(script.added_columns.iter().map(String::as_str));
                    }
                    continue;
                }
                let supported = match existing {
                    Some(table) => script.supports_table(table, written, extra),
                    None => {
                        extra.contains(&"id") && written.iter().all(|f| extra.contains(&f.as_str()))
                    }
                };
                if !supported {
                    return false;
                }
                extra.extend(script.added_columns.iter().map(String::as_str));
            }
        }
        true
    }

    fn supports_table(&self, t: &serde_json::Value, written: &[String], extra: &[&str]) -> bool {
        t["engine"] == "InnoDB"
            && t["indexes"].as_array().is_some_and(|indexes| {
                // A secondary key could redirect an update to a different row.
                if indexes.len() != 1
                    && self
                        .commands
                        .iter()
                        .any(|c| t["name"] == c.table && c.is_upsert())
                {
                    return false;
                }
                indexes
                    .iter()
                    .any(|k| k["primary"] == true && k["expressions"] == json!(["id"]))
            })
            && t["columns"].as_array().is_some_and(|cols| {
                let writable = |field: &str| match cols.iter().find(|c| c["name"] == field) {
                    Some(c) => c.get("generation").is_none(),
                    None => extra.contains(&field),
                };
                writable("id")
                    && written.iter().all(|field| writable(field))
                    && cols.iter().all(|c| {
                        c["isInvisible"] != true
                            && matches!(c["type"].as_str(), Some("int" | "bigint"))
                            && c.get("generation").is_none_or(|g| {
                                self.kind == Kind::Data
                                    && matches!(
                                        g["type"].as_str(),
                                        Some("TYPE_STORED" | "TYPE_VIRTUAL")
                                    )
                            })
                    })
            })
    }

    pub(super) async fn run(
        &self,
        job: &Attempt,
        db: &mut Client,
        secret: &str,
        cancel: oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        let mut cancel = cancel;
        if !matches!(job.prior_backup, super::backup::Plan::Disabled) {
            self.backup(job, db, secret, &mut cancel).await?;
        }
        let session = Self::connect(job, db, secret).await?;
        let history = job.history(db).await?;
        let result = self.execute_file(job, db, session, &mut cancel).await;
        // Go classifies the original sheet for schema history, before
        // stripping the BOM for execution. It snapshots unclassified SQL.
        if self.has_bom || self.kind != Kind::Data {
            Self::finish(job, db, secret, &history, result.is_ok()).await?;
            return result;
        }
        let status = if result.is_ok() { "DONE" } else { "FAILED" };
        db.execute(
            "UPDATE changelog SET status=$2 WHERE resource_id=$1 AND status='PENDING'",
            &[&history, &status],
        )
        .await?;
        result
    }

    pub(super) async fn connect(
        job: &Attempt,
        db: &Client,
        secret: &str,
    ) -> Result<(Conn, mysql_async::OptsBuilder), Error> {
        let opts = options(&job.source, secret)
            .map_err(|_| Error::Other("invalid MySQL source".into()))?
            .db_name(Some(job.database.as_str()));
        let conn = tokio::time::timeout(Duration::from_secs(10), Conn::new(opts.clone()))
            .await
            .map_err(|_| Error::Other("MySQL connection timed out".into()))?
            .map_err(driver_error)?;
        if !job.owned(db).await? {
            return Err(Error::Cancelled);
        }

        Ok((conn, opts))
    }

    pub(super) async fn execute_file(
        &self,
        job: &Attempt,
        db: &Client,
        (mut conn, opts): (Conn, mysql_async::OptsBuilder),
        cancel: &mut oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        let mut offset = self.offset;
        // Keep the metadata lock through each independent write. With
        // txn-mode=off the response must follow the durable commit.
        let width = if self.autocommit {
            1
        } else {
            self.commands.len()
        };

        for commands in self.commands.chunks(width) {
            if !job.owned(db).await? {
                return Err(Error::Cancelled);
            }
            self.transact(
                job,
                db,
                &mut conn,
                opts.clone(),
                cancel,
                Batch { commands, offset },
            )
            .await?;
            offset += commands.iter().map(|cmd| cmd.sql.len()).sum::<usize>();
        }
        Ok(())
    }

    pub(super) async fn finish(
        job: &Attempt,
        db: &mut Client,
        secret: &str,
        history: &str,
        success: bool,
    ) -> Result<(), Error> {
        let snapshot = Self::snapshot(job, secret, Self::backup_available(db, job).await?);
        job.finish_snapshot(db, history, success, snapshot).await
    }

    pub(super) async fn backup_available(db: &Client, job: &Attempt) -> Result<bool, Error> {
        let backup:bool=db.query_one("SELECT EXISTS(SELECT FROM db WHERE instance=$1 AND name='bbdataarchive' AND NOT deleted)",&[&job.instance]).await?.get(0);
        Ok(backup)
    }

    pub(super) async fn snapshot(
        job: &Attempt,
        secret: &str,
        backup: bool,
    ) -> Result<crate::store::schema_history::Snapshot, Error> {
        tokio::time::timeout(
            Duration::from_secs(10),
            crate::auth::instances::mysql::inspect_schema(
                job.maria,
                &job.source,
                secret,
                &job.database,
                backup,
            ),
        )
        .await
        .map_err(|_| Error::Deadline(false))?
        .map_err(|_| Error::Other("failed to sync MySQL schema".into()))?
        .complete()
        .map_err(Error::Other)
    }

    async fn transact(
        &self,
        job: &Attempt,
        db: &Client,
        conn: &mut Conn,
        opts: mysql_async::OptsBuilder,
        cancel: &mut oneshot::Receiver<()>,
        batch: Batch<'_>,
    ) -> Result<(), Error> {
        let connection_id = conn.id();
        let mut tx_opts = mysql_async::TxOpts::new();
        if !self.autocommit {
            tx_opts.with_isolation_level(self.isolation);
        }
        let mut tx = conn
            .start_transaction(tx_opts)
            .await
            .map_err(driver_error)?;
        if !self.autocommit {
            job.log(
                db,
                json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"BEGIN"}}),
            )
            .await?;
        }
        let mut deferred_response = None;
        let mut executing = false;
        let body = async {
            if self.kind != Kind::Create {
                // Acquire metadata locks in a deterministic order while
                // executing the original commands in sheet order.
                // Independent commits only lock the current target. A
                // later command must validate its table again after commit.
                for table in self
                    .tables
                    .keys()
                    .filter(|table| !self.autocommit || **table == batch.commands[0].table)
                {
                    tx.query_drop(format!("SELECT id FROM `{table}` LIMIT 0"))
                        .await
                        .map_err(driver_error)?;
                    let eligible:Option<u8>=tx.exec_first("SELECT 1 FROM information_schema.TABLES t
                JOIN information_schema.STATISTICS i ON i.TABLE_SCHEMA=t.TABLE_SCHEMA AND i.TABLE_NAME=t.TABLE_NAME
                WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME=? AND t.ENGINE='InnoDB'
                  AND i.INDEX_NAME='PRIMARY' GROUP BY t.TABLE_NAME
                  HAVING count(*)=1 AND max(i.COLUMN_NAME)='id'",(table,)).await.map_err(driver_error)?;
                    if eligible != Some(1) {
                        return Err(Error::Other("unsupported MySQL migration table".into()));
                    }
                }
            }
            let mut offset = batch.offset;
            for command in batch.commands {
                let sql = &command.sql;
                let mut range = json!({"end":offset+sql.len()});
                if offset != 0 {
                    range["start"] = offset.into();
                }
                offset += sql.len();
                job.log(
                    db,
                    json!({"type":"COMMAND_EXECUTE","commandExecute":{"range":range}}),
                )
                .await?;
                // DDL commits implicitly during execution.
                if self.kind != Kind::Data && !job.owned(db).await? {
                    return Err(Error::Cancelled);
                }
                executing = true;
                let response = tx.query_drop(sql.as_str()).await;
                executing = false;
                if let Err(error) = response {
                    let error = driver_error(error);
                    job.log(db,json!({"type":"COMMAND_RESPONSE","commandResponse":{"error":error.to_string()}})).await?;
                    return Err(error);
                }
                let count = tx.affected_rows();
                let mut response = json!({"allAffectedRows":[count.to_string()]});
                if count != 0 {
                    response["affectedRows"] = count.to_string().into();
                }
                let log = json!({"type":"COMMAND_RESPONSE","commandResponse":response});
                if self.autocommit {
                    deferred_response = Some(log);
                } else {
                    job.log(db, log).await?;
                }
            }
            if !job.owned(db).await? {
                return Err(Error::Cancelled);
            }
            Ok(())
        };
        let result = tokio::select! {
            biased;
            _ = cancel => Err(Error::Cancelled),
            r = tokio::time::timeout(Duration::from_secs(60), body) =>
                r.unwrap_or_else(|_| Err(Error::Other("MySQL transaction timed out".into()))),
        };
        if let Err(e) = result {
            if executing {
                interrupt(connection_id, opts).await;
                drop(tx);
                let message = if matches!(e, Error::Cancelled) {
                    "context canceled"
                } else {
                    "context deadline exceeded"
                };
                job.log(
                    db,
                    json!({"type":"COMMAND_RESPONSE","commandResponse":{"error":message}}),
                )
                .await?;
                if !self.autocommit {
                    job.log(db,json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK","error":message}})).await?;
                }
            } else {
                tx.rollback().await.map_err(driver_error)?;
                if self.autocommit {
                    return Err(e);
                }
                job.log(
                    db,
                    json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK"}}),
                )
                .await?;
            }
            return Err(e);
        }
        tx.commit().await.map_err(driver_error)?;
        if let Some(log) = deferred_response {
            return job.log(db, log).await;
        }
        job.log(
            db,
            json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"COMMIT"}}),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_archive_requires_a_distinct_database_and_ddl_has_no_rows() {
        let data = Script::parse("DELETE FROM ledger WHERE id=1;").unwrap();
        use super::super::backup::Plan;
        assert!(data.backup_plan("BBDATAARCHIVE").is_none());
        assert!(matches!(
            data.backup_plan("alpha"),
            Some(Plan::MysqlRows { .. })
        ));
        for sql in [
            "CREATE TABLE ledger (id INT PRIMARY KEY, amount BIGINT NOT NULL) ENGINE=InnoDB;",
            "ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;",
        ] {
            assert!(matches!(
                Script::parse(sql).unwrap().backup_plan("alpha"),
                Some(Plan::NoRows)
            ));
        }
    }

    #[test]
    fn release_tracks_each_created_column_without_replacing_an_existing_table() {
        let create = |fields: &str| {
            Script::parse(&format!(
                "CREATE TABLE credits (id BIGINT PRIMARY KEY, {fields}) ENGINE=InnoDB;"
            ))
        };
        let ddl = create(
            "amount BIGINT NOT NULL, tax INT NOT NULL DEFAULT 0, points BIGINT NOT NULL DEFAULT 0",
        )
        .unwrap();
        let write = Script::parse("INSERT INTO credits (points, id, amount) VALUES (7, 1, 42); UPDATE credits SET tax=1 WHERE id=1;").unwrap();
        assert!(Script::supports_sequence("{}", [&ddl, &write]));
        assert!(!Script::supports_sequence("{}", [&write, &ddl]));
        let stale = create("amount BIGINT NOT NULL").unwrap();
        assert!(!Script::supports_sequence("{}", [&stale, &ddl, &write]));
        for invalid in [
            "id INT NOT NULL",
            "amount INT NOT NULL, amount INT NOT NULL",
            "amount INT NOT NULL, fee BIGINT DEFAULT 0",
            "amount BIGINT NOT NULL, fee INT NOT NULL DEFAULT (7)",
            "amount BIGINT NOT NULL, PRIMARY KEY (amount)",
            "amount INT NOT NULL); DELETE FROM credits; CREATE TABLE more (a INT NOT NULL",
        ] {
            assert!(create(invalid).is_none(), "{invalid}");
        }
        let fields = (1..=16)
            .map(|i| format!("value_{i} INT NOT NULL"))
            .collect::<Vec<_>>();
        assert!(create(&fields[..15].join(", ")).is_some());
        assert!(create(&fields.join(", ")).is_none());
    }

    #[test]
    fn release_schema_evolves_only_in_file_order() {
        let create = Script::parse(
            "CREATE TABLE credits (id INT PRIMARY KEY, amount BIGINT NOT NULL) ENGINE=InnoDB;",
        )
        .unwrap();
        let alter =
            Script::parse("ALTER TABLE credits ADD COLUMN fee INT NOT NULL DEFAULT 0;").unwrap();
        let write = Script::parse(
            "INSERT INTO credits (id, amount) VALUES (1, 4); UPDATE credits SET fee=1 WHERE id=1;",
        )
        .unwrap();
        assert!(Script::supports_sequence("{}", [&create, &alter, &write]));
        assert!(!Script::supports_sequence("{}", [&create, &write, &alter]));
        assert!(!Script::supports_sequence("{}", [&alter, &create, &write]));
        let foreign = json!({"schemas":[{"tables":[{"name":"credits","engine":"MyISAM"}]}]});
        assert!(!Script::supports_sequence(
            &foreign.to_string(),
            [&create, &alter, &write]
        ));
        assert!(matches!(
            alter.backup_plan("alpha"),
            Some(super::super::backup::Plan::NoRows)
        ));
    }

    #[test]
    fn inserts_advance_positions_without_adding_archive_keys() {
        let insert = "INSERT INTO savings (id, amount) VALUES (3, 8);";
        let update = "UPDATE savings SET amount=1 WHERE id=2;";
        let sql = format!("{insert}\n{update} {insert} {update} {insert}");
        let script = Script::parse(&sql).unwrap();
        let Some(super::super::backup::Plan::MysqlRows { groups }) = script.backup_plan("alpha")
        else {
            panic!("missing archive group")
        };
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].start, (1, insert.len() as u64 + 1));
        assert_eq!(
            groups[0].end,
            (2, (2 * update.len() + insert.len() + 3) as u64)
        );
        assert_eq!(groups[0].statements, [1, 3]);
        assert_eq!(groups[0].keys, [2, 2]);
    }
    #[test]
    fn archive_segments_include_leading_transaction_directives() {
        let header = "-- txn-mode=off\r\n-- txn-isolation=READ COMMITTED\n  ";
        let debit = "UPDATE savings SET amount=8 WHERE id=2;";
        let credit = " UPDATE accounts SET balance=3 WHERE id=1;";
        let script = Script::parse(&format!("{header}{debit}{credit}")).unwrap();
        let Some(super::super::backup::Plan::MysqlRows { groups }) = script.backup_plan("alpha")
        else {
            panic!("missing groups")
        };
        assert_eq!(groups[0].start, (1, 1));
        assert_eq!(groups[0].end, (3, 3 + debit.len() as u64));
        assert_eq!(groups[1].start, groups[0].end);
        assert_eq!(groups[1].end, (3, 3 + (debit.len() + credit.len()) as u64));
        assert!(
            Script::parse(&format!("\u{feff}{debit}"))
                .unwrap()
                .backup_plan("alpha")
                .is_none()
        );
    }

    #[test]
    fn validate_each_table_before_a_transfer() {
        let sql = "UPDATE savings SET amount=amount - 1 WHERE id=2; UPDATE accounts SET balance=balance + 1 WHERE id=1;";
        let script = Script::parse(sql).unwrap();
        assert_eq!(
            script.tables.keys().map(String::as_str).collect::<Vec<_>>(),
            ["accounts", "savings"]
        );
        let Some(super::super::backup::Plan::MysqlRows { groups }) = script.backup_plan("alpha")
        else {
            panic!("missing archive groups")
        };
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].table, "savings");
        assert_eq!(groups[1].table, "accounts");
        assert_eq!(groups[0].start, (1, 1));
        assert_eq!(groups[0].end, groups[1].start);
        assert_eq!(groups[1].end, (1, sql.len() as u64 + 1));
        let independent = Script::parse(&format!("-- txn-mode=off\n{sql}")).unwrap();
        assert!(independent.autocommit);
        assert_eq!(independent.commands[0].table, "savings");
        assert_eq!(independent.commands[1].table, "accounts");
        let table = |name: &str, field: &str| {
            json!({"name":name,"engine":"InnoDB",
            "indexes":[{"primary":true,"expressions":["id"]}],
            "columns":[{"name":"id","type":"int"},{"name":field,"type":"bigint"}]})
        };
        let mut meta =
            json!({"schemas":[{"tables":[table("accounts","balance"),table("savings","amount")]}]});
        assert!(script.supports(&meta.to_string()));
        for replacement in [
            table("savings", "balance"),
            table("unrelated", "amount"),
            json!({"engine":"MyISAM","name":"savings"}),
        ] {
            meta["schemas"][0]["tables"][1] = replacement;
            assert!(!script.supports(&meta.to_string()));
        }
    }

    #[test]
    fn constraints_do_not_enable_unverified_task_writes() {
        let script = Script::parse("DELETE FROM ledger WHERE id=1;").unwrap();
        let mut meta = json!({"schemas":[{"tables":[{"name":"ledger","engine":"InnoDB","indexes":[{"primary":true,"expressions":["id"]}],"columns":[{"name":"id","type":"int"}]}]}]});
        assert!(script.supports(&meta.to_string()));
        meta["schemas"][0]["tables"].as_array_mut().unwrap().push(json!({"name":"child","foreignKeys":[{"referencedTable":"ledger","onDelete":"CASCADE"}]}));
        assert!(!script.supports(&meta.to_string()));
    }

    #[test]
    fn default_values_keep_the_key_and_column_checks() {
        let sql = "INSERT INTO ledger (fee, id, amount) VALUES (DEFAULT,1,4),(3,2,DEFAULT); UPDATE ledger SET fee=DEFAULT, amount=amount - 1 WHERE id=2;";
        let changes = Script::parse(sql).unwrap();
        let keys = Script::parse("INSERT INTO ledger (id) VALUES (4), (5);").unwrap();
        assert!(keys.tables["ledger"].is_empty());
        let create=Script::parse("CREATE TABLE ledger (id INT PRIMARY KEY, amount BIGINT NOT NULL DEFAULT 0) ENGINE=InnoDB;").unwrap();
        let alter =
            Script::parse("ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;").unwrap();
        assert!(Script::supports_sequence("{}", [&create, &keys]));
        assert!(!Script::supports_sequence("{}", [&create, &changes]));
        assert!(Script::supports_sequence("{}", [&create, &alter, &changes]));
        for bad in [
            "INSERT INTO ledger (id) VALUES (1), (DEFAULT);",
            "INSERT INTO ledger (amount) VALUES (DEFAULT);",
            "INSERT INTO ledger (fee, id) VALUES (1,2),(1,DEFAULT);",
            "INSERT INTO ledger (id, fee) VALUES (1,DEFAULT(fee));",
            "UPDATE ledger SET id=DEFAULT WHERE id=1;",
            "UPDATE ledger SET fee=DEFAULT + 1 WHERE id=1;",
            "UPDATE ledger SET fee=DEFAULT, fee=1 WHERE id=2;",
            "UPDATE ledger SET fee=DEFAULT WHERE id=DEFAULT;",
        ] {
            assert!(Script::parse(&format!("{sql} {bad}")).is_none(), "{bad}");
        }
    }

    #[test]
    fn keyed_updates_validate_every_destination_before_claim() {
        let sql = "UPDATE ledger SET fee=fee + 1, amount = amount - 2 WHERE id IN (1,2);";
        let change = Script::parse(sql).unwrap();
        assert_eq!(change.tables["ledger"], ["fee", "amount"]);
        let create = Script::parse(
            "CREATE TABLE ledger (id INT PRIMARY KEY, amount BIGINT NOT NULL) ENGINE=InnoDB;",
        )
        .unwrap();
        let alter =
            Script::parse("ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;").unwrap();
        assert!(Script::supports_sequence("{}", [&create, &alter, &change]));
        assert!(!Script::supports_sequence("{}", [&create, &change]));
        for bad in [
            "amount=3, id=4",
            "fee=0,fee=5",
            "fee=1,amount=fee - 1",
            "fee=1,",
            "fee=1,amount=NULL",
            "fee=1,select=2",
            "fee=1,amount=NOW()",
        ] {
            assert!(
                Script::parse(&format!("{sql} UPDATE ledger SET {bad} WHERE id=1;")).is_none(),
                "{bad}"
            );
        }
        assert!(Script::parse("UPDATE ledger SET fee=1,amount=2;").is_none());
    }

    #[test]
    fn all_insert_columns_must_be_writable_at_their_release_version() {
        let sql = "INSERT INTO ledger (fee, id, amount) VALUES (2,1,4),(-1, 2, 7);";
        let insert = Script::parse(sql).unwrap();
        let create = Script::parse(
            "CREATE TABLE ledger (id INT PRIMARY KEY, amount BIGINT NOT NULL) ENGINE=InnoDB;",
        )
        .unwrap();
        let alter =
            Script::parse("ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;").unwrap();
        assert_eq!(insert.tables["ledger"], ["fee", "amount"]);
        assert!(Script::supports_sequence("{}", [&create, &alter, &insert]));
        assert!(!Script::supports_sequence("{}", [&create, &insert, &alter]));
        let meta = json!({"schemas":[{"tables":[{"name":"ledger","engine":"InnoDB","indexes":[{"primary":true,"expressions":["id"]}],"columns":[{"name":"id","type":"int"},{"name":"amount","type":"bigint"},{"name":"fee","type":"int","generation":{"type":"TYPE_STORED"}}]}]}]});
        assert!(!insert.supports(&meta.to_string()));
        for bad in [
            "(fee, id, fee) VALUES (1,2,3)",
            "(fee, amount) VALUES (1,2)",
            "(id,id) VALUES (1,1)",
            "(id,select) VALUES (1,2)",
            "(id, a,b) VALUES (1,2,3),(4,5)",
            "(id, a,b) VALUES (1,2,3,4)",
            "(id,a) VALUES (1,2),(2,NOW())",
        ] {
            assert!(
                Script::parse(&format!("{sql} INSERT INTO ledger {bad};")).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn duplicate_keys_update_only_supplied_nonkey_columns() {
        let parse = |update: &str| {
            Script::parse(&format!(
                "DELETE FROM accounts WHERE id=2; INSERT INTO accounts (balance,id,tax) VALUES (DEFAULT,1,7), (3,4,5) ON DUPLICATE KEY UPDATE {update};"
            ))
        };
        let script = parse("tax = VALUES(tax), balance=VALUES(balance)").unwrap();
        assert!(matches!(
            script.backup_plan("alpha"),
            Some(super::super::backup::Plan::MysqlUnsupportedUpsert)
        ));
        let mut table = json!({"name":"accounts","engine":"InnoDB",
            "indexes":[{"primary":true,"expressions":["id"]}],
            "columns":[{"name":"id","type":"int"},{"name":"balance","type":"bigint"},{"name":"tax","type":"int"}]});
        let supports = |t: &serde_json::Value| {
            script.supports(&json!({"schemas":[{"tables":[t]}]}).to_string())
        };
        assert!(supports(&table));
        table["indexes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"unique":true,"expressions":["tax"]}));
        assert!(!supports(&table));
        for bad in [
            "id=VALUES(id)",
            "tax=VALUES(balance)",
            "fee=VALUES(fee)",
            "tax=VALUES(tax)+1",
            "tax=VALUES(tax),tax=VALUES(tax)",
            "tax=VALUES(tax),",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn bulk_rows_form_one_command() {
        let insert = |pairs: &str| {
            Script::parse(&format!(
                "INSERT INTO accounts (id, balance) VALUES {pairs};"
            ))
        };
        let batch = insert(&["(1,-2)"; 32].join(", ")).unwrap();
        assert_eq!(batch.commands.len(), 1);
        assert!(matches!(
            batch.backup_plan("alpha"),
            Some(super::super::backup::Plan::NoRows)
        ));
        assert!(insert(&["(1,2)"; 33].join(",")).is_none());
        for bad in [
            "(1,2),",
            "(1,2),(3,NULL)",
            "(1,2),(3)",
            "(1,2) ON DUPLICATE KEY UPDATE balance=0",
        ] {
            assert!(insert(bad).is_none());
        }
    }

    #[test]
    fn bounded_ranges_use_the_original_sql_and_all_archive_keys() {
        let stmt = "UPDATE accounts SET balance=4 WHERE id BETWEEN -2 AND 1; UPDATE accounts SET balance=3 WHERE id >= 1 AND id <= 2; UPDATE accounts SET balance=9 WHERE id = 5;";
        let script = Script::parse(stmt).unwrap();
        assert_eq!(
            script
                .commands
                .iter()
                .map(|c| c.sql.as_str())
                .collect::<String>(),
            stmt
        );
        let Some(super::super::backup::Plan::MysqlRows { groups }) = script.backup_plan("alpha")
        else {
            panic!("missing backup")
        };
        assert_eq!(groups[0].keys, [-2, -1, 0, 1, 1, 2, 5]);
        assert_eq!(groups[0].statements, [0, 1, 2]);
        for predicate in ["id BETWEEN -16 AND 15", "id >= 4 AND id <= 4", "id = -9"] {
            assert!(Script::parse(&format!("DELETE FROM accounts WHERE {predicate};")).is_some());
        }
        for predicate in [
            "id BETWEEN 1 AND 33",
            "id BETWEEN 4 AND 3",
            "id BETWEEN 0 AND 1 OR id=2",
            "id >= 2 AND balance <= 5",
            "id >= 1 AND id <= 999999999",
            "id NOT BETWEEN 0 AND 1",
            "id BETWEEN 1 AND NULL",
        ] {
            assert!(
                Script::parse(&format!("{stmt} DELETE FROM accounts WHERE {predicate};")).is_none(),
                "{predicate}"
            );
        }
    }

    #[test]
    fn key_lists_are_bounded_and_preserve_archive_keys() {
        let sql = "UPDATE accounts SET balance=4 WHERE id IN (1, -2,1); UPDATE accounts SET balance=3 WHERE id=2;";
        let script = Script::parse(sql).unwrap();
        let Some(super::super::backup::Plan::MysqlRows { groups }) = script.backup_plan("alpha")
        else {
            panic!("expected row backup")
        };
        assert_eq!(groups.len(), 1);
        assert!(!groups[0].mixed);
        assert_eq!(groups[0].keys, [1, -2, 1, 2]);
        let check = |list: &str| {
            Script::parse(&format!("DELETE FROM accounts WHERE id IN ({list});")).is_some()
        };
        assert!(check(&["1"; 32].join(",")));
        assert!(!check(&["1"; 33].join(",")));
        for invalid in [
            "",
            "1,",
            "1 OR 2",
            "SELECT id FROM accounts",
            "1, NULL",
            "1); COMMIT; (2",
        ] {
            assert!(!check(invalid));
        }
    }

    #[test]
    fn generated_columns_are_read_only_for_data_sheets() {
        let metadata = json!({"schemas":[{"tables":[{"name":"accounts","engine":"InnoDB",
            "indexes":[{"primary":true,"expressions":["id"]}],
            "columns":[{"name":"id","type":"int"},{"name":"balance","type":"bigint"},
                {"name":"total","type":"bigint","generation":{"type":"TYPE_STORED"}},
                {"name":"due","type":"int","generation":{"type":"TYPE_VIRTUAL"}}]}]}]})
        .to_string();
        let check = |sql| Script::parse(sql).unwrap().supports(&metadata);
        assert!(check("UPDATE accounts SET balance=3 WHERE id=1;"));
        assert!(check("DELETE FROM accounts WHERE id=1;"));
        assert!(!check(
            "UPDATE accounts SET balance=3 WHERE id=1; UPDATE accounts SET total=4 WHERE id=1;"
        ));
        assert!(!check("INSERT INTO accounts (id, due) VALUES (1, 2);"));
        assert!(!check("UPDATE accounts SET missing=3 WHERE id=1;"));
    }

    #[test]
    fn additive_ddl_must_be_the_only_statement() {
        let create =
            "CREATE TABLE ledger (id INT PRIMARY KEY, amount BIGINT NOT NULL) ENGINE=InnoDB;";
        let alter = "ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;";
        assert!(Script::parse(create).is_some());
        assert!(Script::parse(alter).is_some());
        assert!(Script::parse("ALTER TABLE ledger ADD INDEX by_fee (fee);").is_some());
        for sql in [
            format!("{create} {alter}"),
            format!("{alter} DELETE FROM ledger WHERE id=1;"),
            create.replace("InnoDB", "MyISAM"),
            alter.replace("ledger", "other.ledger"),
            alter.replace("fee", "id"),
        ] {
            assert!(Script::parse(&sql).is_none());
        }
    }

    #[test]
    fn sheet_isolation_and_byte_range() {
        let prefix = "\u{feff}-- txn-mode=ON\r\n-- txn-isolation = read  committed\r\n  ";
        let statement = "UPDATE accounts SET balance=balance - 5 WHERE id=1;";
        let script = Script::parse(&format!("{prefix}{statement}\n")).unwrap();
        assert_eq!(script.offset, prefix.len());
        assert_eq!(script.commands.len(), 1);
        assert_eq!(script.commands[0].sql, statement);
        assert_eq!(
            script.isolation,
            Some(mysql_async::IsolationLevel::ReadCommitted)
        );
        let off = Script::parse(&format!("-- txn-mode=off\n{statement}")).unwrap();
        assert!(off.autocommit);
        assert!(
            Script::parse(&format!(
                "-- txn-mode=off\n{statement} DROP TABLE accounts;"
            ))
            .is_none()
        );
        for header in ["-- txn-isolation=unsafe", "-- arbitrary"] {
            assert!(Script::parse(&format!("{header}\n{statement}")).is_none());
        }
    }

    #[test]
    fn entire_sheet_must_be_integer_dml() {
        let valid = "UPDATE accounts SET balance=55 WHERE id=1;";
        assert!(Script::parse(valid).is_some());
        assert!(Script::parse("UPDATE accounts SET balance=balance - 17 WHERE id=1; UPDATE accounts SET balance=balance + 17 WHERE id=2;").is_some());
        for suffix in [
            " UPDATE accounts SET balance=id + 1 WHERE id=1;",
            " UPDATE accounts SET balance=balance + 1 + 1 WHERE id=1;",
            " UPDATE accounts SET balance=balance - 1 WHERE id=1 OR id=2;",
            " DELETE FROM accounts;",
            " DELETE FROM other WHERE id=f();",
            " COMMIT;",
            " DROP TABLE accounts;",
            " UPDATE accounts SET id=1 WHERE id=2;",
        ] {
            assert!(Script::parse(&format!("{valid}{suffix}")).is_none());
        }
    }
}
