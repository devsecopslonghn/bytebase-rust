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

impl Script {
    pub(super) fn parse(sql: &str) -> Option<Self> {
        static COMMAND: LazyLock<Regex> = LazyLock::new(|| {
            let field = "[a-z_][a-z_0-9]{0,62}";
            let number = "-?(?:0|[1-9][0-9]{0,8})";
            Regex::new(&format!(r"\A[ \n]*(?:INSERT INTO ({field}) \(id, ({field})\) VALUES \(({number}), {number}\)|UPDATE ({field}) SET ({field})={number} WHERE id={number}|DELETE FROM ({field}) WHERE id={number});\z")).unwrap()
        });
        let mut commands = Vec::new();
        let mut table = None;
        let reserved = include_str!("../../../review_run/worker/rules/mysql.txt");
        for cmd in sql.split_inclusive(';') {
            let parts = COMMAND.captures(cmd)?;
            let name = parts
                .get(1)
                .or_else(|| parts.get(4))
                .or_else(|| parts.get(6))?
                .as_str();
            let invalid = |s: &str| reserved.split_ascii_whitespace().any(|word| word == s);
            if invalid(name)
                || parts
                    .get(2)
                    .or_else(|| parts.get(5))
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
        db: &Client,
        secret: &str,
        cancel: oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        let opts = options(&job.source, secret)
            .map_err(|_| Error::Other("invalid MySQL source".into()))?
            .db_name(Some(job.database.as_str()));
        let mut conn = tokio::time::timeout(Duration::from_secs(10), Conn::new(opts))
            .await
            .map_err(|_| Error::Other("MySQL connection timed out".into()))?
            .map_err(driver_error)?;
        if !job.owned(db).await? {
            return Err(Error::Cancelled);
        }
        let history = job.history(db).await?;
        let result = self.transact(job, db, &mut conn, cancel).await;
        drop(conn);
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
        mut cancel: oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        let mut tx = conn
            .start_transaction(Default::default())
            .await
            .map_err(driver_error)?;
        job.log(
            db,
            json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"BEGIN"}}),
        )
        .await?;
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
            let mut offset = 0;
            for sql in &self.commands {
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
                if let Err(error) = tx.query_drop(sql.as_str()).await {
                    let error = driver_error(error);
                    job.log(db,json!({"type":"COMMAND_RESPONSE","commandResponse":{"error":error.to_string()}})).await?;
                    return Err(error);
                }
                let count = tx.affected_rows();
                let mut response = json!({"allAffectedRows":[count.to_string()]});
                if count != 0 {
                    response["affectedRows"] = count.to_string().into();
                }
                job.log(
                    db,
                    json!({"type":"COMMAND_RESPONSE","commandResponse":response}),
                )
                .await?;
            }
            if !job.owned(db).await? {
                return Err(Error::Cancelled);
            }
            Ok(())
        };
        let result = tokio::select! {
            biased;
            _=&mut cancel=>Err(Error::Cancelled),
            r=tokio::time::timeout(Duration::from_secs(60),body)=>r.unwrap_or_else(|_|Err(Error::Other("MySQL transaction timed out".into()))),
        };
        if let Err(e) = result {
            if matches!(e, Error::Cancelled) {
                drop(tx);
                job.log(db,json!({"type":"COMMAND_RESPONSE","commandResponse":{"error":"context canceled"}})).await?;
                job.log(db,json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK","error":"context canceled"}})).await?;
            } else {
                tx.rollback().await.map_err(driver_error)?;
                job.log(
                    db,
                    json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK"}}),
                )
                .await?;
            }
            return Err(e);
        }
        tx.commit().await.map_err(driver_error)?;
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
    fn entire_sheet_must_be_single_table_integer_dml() {
        let valid = "UPDATE accounts SET balance=55 WHERE id=1;";
        assert!(Script::parse(valid).is_some());
        for suffix in [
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
