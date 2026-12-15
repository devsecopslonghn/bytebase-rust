//! Transactional integer DML on one InnoDB table. Validate all statements
//! before claim and pin the table with a metadata lock before checking its
//! engine. Never execute DDL in this transaction.
use super::{Attempt, Client, Error, json, oneshot};
use crate::auth::instances::mysql::options;
use mysql_async::{Conn, prelude::Queryable};
use regex::Regex;
use std::{sync::LazyLock, time::Duration};

pub(super) struct Script {
    table: String,
    commands: Vec<String>,
    offset: usize,
    has_bom: bool,
    autocommit: bool,
    isolation: Option<mysql_async::IsolationLevel>,
}

fn driver_error(e: mysql_async::Error) -> Error {
    match e {
        mysql_async::Error::Server(server)
            if matches!(server.code, 1062 | 1205 | 1213 | 1264 | 3819) =>
        {
            Error::Other(format!(
                "Error {} ({}): {}",
                server.code, server.state, server.message
            ))
        }
        _ => Error::Other("MySQL migration failed".into()),
    }
}

struct Batch<'a> {
    commands: &'a [String],
    offset: usize,
}

impl Script {
    pub(super) fn parse(sql: &str) -> Option<Self> {
        static COMMAND: LazyLock<Regex> = LazyLock::new(|| {
            let field = "[a-z_][a-z_0-9]{0,62}";
            let number = "-?(?:0|[1-9][0-9]{0,8})";
            Regex::new(&format!(r"\A[ \n]*(?:INSERT INTO ({field}) \(id, ({field})\) VALUES \({number}, {number}\)|UPDATE ({field}) SET ({field})=(?:({field}) [+-] )?{number} WHERE id={number}|DELETE FROM ({field}) WHERE id={number});\z")).unwrap()
        });
        use mysql_async::IsolationLevel as My;
        use tokio_postgres::IsolationLevel as Pg;
        let sheet = super::execute::Sheet::parse(sql)?;
        let isolation = match sheet.isolation {
            None => None,
            Some(Pg::ReadUncommitted) => Some(My::ReadUncommitted),
            Some(Pg::ReadCommitted) => Some(My::ReadCommitted),
            Some(Pg::RepeatableRead) => Some(My::RepeatableRead),
            Some(Pg::Serializable) => Some(My::Serializable),
            _ => return None,
        };
        let mut commands = Vec::new();
        let mut table = None;
        let reserved = include_str!("../../../review_run/worker/rules/mysql.txt");
        for cmd in sheet.body.trim_ascii_end().split_inclusive(';') {
            let parts = COMMAND.captures(cmd)?;
            let name = parts
                .get(1)
                .or_else(|| parts.get(3))
                .or_else(|| parts.get(6))?
                .as_str();
            let invalid = |s: &str| reserved.split_ascii_whitespace().any(|word| word == s);
            if parts.get(5).is_some_and(|rhs| rhs.as_str() != &parts[4])
                || invalid(name)
                || parts
                    .get(2)
                    .or_else(|| parts.get(4))
                    .is_some_and(|c| c.as_str() == "id" || invalid(c.as_str()))
                || commands.len() >= 32
                || table.replace(name).is_some_and(|prev| prev != name)
            {
                return None;
            }
            commands.push(cmd.to_owned());
        }
        Some(Self {
            table: table?.to_owned(),
            commands,
            offset: sheet.offset,
            autocommit: sheet.autocommit,
            has_bom: sql.starts_with('\u{feff}'),
            isolation,
        })
    }

    pub(super) fn supports(&self, metadata: &str) -> bool {
        let Ok(meta) = serde_json::from_str::<serde_json::Value>(metadata) else {
            return false;
        };
        meta["schemas"][0]["tables"]
            .as_array()
            .is_some_and(|tables| {
                tables.iter().any(|t| {
                    t["name"] == self.table
                        && t["engine"] == "InnoDB"
                        && t["indexes"].as_array().is_some_and(|indexes| {
                            indexes
                                .iter()
                                .any(|k| k["primary"] == true && k["expressions"] == json!(["id"]))
                        })
                        && t["columns"].as_array().is_some_and(|cols| {
                            cols.iter().all(|c| {
                                matches!(c["type"].as_str(), Some("int" | "bigint"))
                                    && c.get("generation").is_none()
                            })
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
        let opts = options(&job.source, secret)
            .map_err(|_| Error::Other("invalid MySQL source".into()))?
            .db_name(Some(job.database.as_str()));
        let mut conn = tokio::time::timeout(Duration::from_secs(10), Conn::new(opts.clone()))
            .await
            .map_err(|_| Error::Other("MySQL connection timed out".into()))?
            .map_err(driver_error)?;
        if !job.owned(db).await? {
            return Err(Error::Cancelled);
        }
        let history = job.history(db).await?;
        let mut cancel = cancel;
        let mut offset = self.offset;
        // Keep the metadata lock through each independent write. With
        // txn-mode=off the response must follow the durable commit.
        let width = if self.autocommit {
            1
        } else {
            self.commands.len()
        };
        let result = async {
            for commands in self.commands.chunks(width) {
                if !job.owned(db).await? {
                    return Err(Error::Cancelled);
                }
                self.transact(
                    job,
                    db,
                    &mut conn,
                    opts.clone(),
                    &mut cancel,
                    Batch { commands, offset },
                )
                .await?;
                offset += commands.iter().map(String::len).sum::<usize>();
            }
            Ok(())
        }
        .await;
        drop(conn);
        // Go classifies the original sheet for schema history, before
        // stripping the BOM for execution. It snapshots unclassified SQL.
        if self.has_bom {
            let backup:bool=db.query_one("SELECT EXISTS(SELECT FROM db WHERE instance=$1 AND name='bbdataarchive' AND NOT deleted)",&[&job.instance]).await?.get(0);
            let snapshot = async {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    crate::auth::instances::mysql::read_schema(
                        &job.source,
                        secret,
                        &job.database,
                        backup,
                    ),
                )
                .await
                .map_err(|_| Error::Deadline(false))?
                .map_err(|_| Error::Other("failed to sync MySQL schema".into()))
            };
            job.finish_snapshot(db, &history, result.is_ok(), snapshot)
                .await?;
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
            tx.query_drop(format!("SELECT id FROM `{}` LIMIT 0", self.table))
                .await
                .map_err(driver_error)?;
            let eligible:Option<u8>=tx.exec_first("SELECT 1 FROM information_schema.TABLES t
                JOIN information_schema.STATISTICS i ON i.TABLE_SCHEMA=t.TABLE_SCHEMA AND i.TABLE_NAME=t.TABLE_NAME
                WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME=? AND t.ENGINE='InnoDB'
                  AND i.INDEX_NAME='PRIMARY' GROUP BY t.TABLE_NAME
                  HAVING count(*)=1 AND max(i.COLUMN_NAME)='id'",(&self.table,)).await.map_err(driver_error)?;
            if eligible != Some(1) {
                return Err(Error::Other("unsupported MySQL migration table".into()));
            }
            let mut offset = batch.offset;
            for sql in batch.commands {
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
                // A dropped future does not interrupt an InnoDB lock wait. Target only
                // this live, unpooled session via a second connection, as Omni does.
                if connection_id != 0 {
                    let _ = tokio::time::timeout(Duration::from_secs(5), async {
                        let mut control = Conn::new(opts).await?;
                        control
                            .query_drop(format!("KILL QUERY {connection_id}"))
                            .await
                    })
                    .await;
                }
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
    fn sheet_isolation_and_byte_range() {
        let prefix = "\u{feff}-- txn-mode=ON\r\n-- txn-isolation = read  committed\r\n  ";
        let statement = "UPDATE accounts SET balance=balance - 5 WHERE id=1;";
        let script = Script::parse(&format!("{prefix}{statement}\n")).unwrap();
        assert_eq!(script.offset, prefix.len());
        assert_eq!(script.commands, [statement]);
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
    fn entire_sheet_must_be_single_table_integer_dml() {
        let valid = "UPDATE accounts SET balance=55 WHERE id=1;";
        assert!(Script::parse(valid).is_some());
        assert!(Script::parse("UPDATE accounts SET balance=balance - 17 WHERE id=1; UPDATE accounts SET balance=balance + 17 WHERE id=2;").is_some());
        for suffix in [
            " UPDATE accounts SET balance=id + 1 WHERE id=1;",
            " UPDATE accounts SET balance=balance + 1 + 1 WHERE id=1;",
            " UPDATE accounts SET balance=balance - 1 WHERE id=1 OR id=2;",
            " DELETE FROM accounts;",
            " DELETE FROM other WHERE id=1;",
            " COMMIT;",
            " DROP TABLE accounts;",
            " UPDATE accounts SET id=1 WHERE id=2;",
        ] {
            assert!(Script::parse(&format!("{valid}{suffix}")).is_none());
        }
    }
}
