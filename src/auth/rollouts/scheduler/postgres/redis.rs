//! Standalone Redis migrations. The server commits each command separately.
use super::{Attempt, Client, Duration, Error, json, oneshot};
use crate::auth::instances::redis::{Migration, MigrationReply, arguments, schema};

pub(super) struct Script {
    commands: Vec<Command>,
    backup_requested: bool,
}
struct Command {
    reply: MigrationReply,
    start: usize,
    end: usize,
    args: Vec<Vec<u8>>,
}

impl Script {
    pub(super) fn parse(sql: &str, backup_requested: bool) -> Option<Self> {
        let mut commands = Vec::new();
        let mut start = 0;
        let mut queued = None;
        for line in sql.split('\n') {
            let end = start + line.len();
            let args = arguments(line)?;
            if let Some((name, params)) = args.split_first() {
                if commands.len() == 64
                    || name.len() > 7
                    || !name.iter().all(u8::is_ascii_alphabetic)
                {
                    return None;
                }
                let name = name.to_ascii_uppercase();
                match (name.as_slice(), params) {
                    (b"MULTI", []) if queued.is_none() => {}
                    (b"EXEC" | b"DISCARD", []) if queued.is_some() => {}
                    (b"SET" | b"HGET", [_, _]) | (b"GET" | b"INCR" | b"DECR", [_]) => {}
                    (b"SELECT", [index])
                        if std::str::from_utf8(index)
                            .ok()?
                            .parse::<u16>()
                            .is_ok_and(|n| n.to_string().as_bytes() == index) => {}
                    (b"DEL" | b"EXISTS", [_, ..]) | (b"SADD" | b"RPUSH", [_, _, ..]) => {}
                    (b"HSET", [_, _, _, ..]) if params.len() % 2 == 1 => {}
                    _ => return None,
                }
                let reply = match name.as_slice() {
                    b"MULTI" => {
                        queued = Some(0);
                        MigrationReply::Status
                    }
                    b"EXEC" => MigrationReply::Batch(queued.take()?),
                    b"DISCARD" => {
                        queued = None;
                        MigrationReply::Status
                    }
                    _ => match queued.as_mut() {
                        Some(count) => {
                            *count += 1;
                            MigrationReply::Queued
                        }
                        None => MigrationReply::Scalar,
                    },
                };
                commands.push(Command {
                    start,
                    end,
                    args,
                    reply,
                });
            }
            start = end + 1;
        }
        (queued.is_none() && !commands.is_empty()).then_some(Self {
            commands,
            backup_requested,
        })
    }

    pub(super) async fn run(
        &self,
        job: &Attempt,
        db: &mut Client,
        secret: &str,
        mut canceled: oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        if !job.owned(db).await? {
            return Err(Error::Cancelled);
        }
        if self.backup_requested {
            // The pinned driver has no backup generator. It emits only
            // the start marker before continuing with the migration.
            job.log(
                db,
                json!({"type":"PRIOR_BACKUP_START","priorBackupStart":{}}),
            )
            .await?;
        }
        let history = job.history(db).await?;
        let result = self.commands(job, db, secret, &mut canceled).await;
        Self::finish(job, db, secret, &history, result.is_ok()).await?;
        result
    }

    pub(super) async fn finish(
        job: &Attempt,
        db: &mut Client,
        secret: &str,
        history: &str,
        success: bool,
    ) -> Result<(), Error> {
        job.finish_snapshot(db, history, success, async {
            schema(&job.source, secret, &job.instance, &job.database)
                .await
                .map_err(|e| Error::Other(e.to_string()))
        })
        .await
    }

    pub(super) async fn commands(
        &self,
        job: &Attempt,
        db: &Client,
        secret: &str,
        canceled: &mut oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            Migration::open(&job.source, secret, &job.database),
        )
        .await
        .map_err(|_| Error::Other("Redis connection timeout".into()))?
        .map_err(|e| Error::Other(e.to_string()))?;
        for command in &self.commands {
            if !job.owned(db).await? || *job.stopping.borrow() {
                return Err(Error::Cancelled);
            }
            let mut range = json!({"end":command.end});
            if command.start != 0 {
                range["start"] = json!(command.start);
            }
            job.log(
                db,
                json!({"type":"COMMAND_EXECUTE","commandExecute":{"range":range}}),
            )
            .await?;
            // The command log can wait on metadata locks. Recheck the
            // attempt after that wait, before a non-transactional write.
            if !job.owned(db).await? || *job.stopping.borrow() {
                return Err(Error::Cancelled);
            }
            let args: Vec<_> = command.args.iter().map(Vec::as_slice).collect();
            let outcome = tokio::select! {
                biased;
                _=&mut *canceled =>Err(Error::Cancelled),
                reply=tokio::time::timeout(Duration::from_secs(10),stream.execute(&args, command.reply))=>match reply {
                    Ok(result)=>result.map_err(Error::Other),
                    Err(_)=>Err(Error::Other("Redis command timeout".into())),
                }
            };
            let mut response = json!({});
            if let Err(error) = &outcome {
                response["error"] = json!(if matches!(error, Error::Cancelled) {
                    "context canceled".to_owned()
                } else {
                    error.to_string()
                });
            }
            job.log(
                db,
                json!({"type":"COMMAND_RESPONSE","commandResponse":response}),
            )
            .await?;
            outcome?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redis_arguments_preserve_source_offsets_and_decoded_bytes() {
        let sheet = "\n  seT\tfixture \"Việt\\x20Nam\"'!'\r\n\nGET fixture";
        let script = Script::parse(sheet, false).unwrap();
        let first = &script.commands[0];
        assert_eq!(first.args[2], "Việt Nam!".as_bytes());
        assert_eq!(
            &sheet[first.start..first.end],
            "  seT\tfixture \"Việt\\x20Nam\"'!'\r"
        );
        assert_eq!(script.commands[1].start, sheet.find("GET").unwrap());
        assert_eq!(arguments(r#"SET key "\x00\xff""#).unwrap()[2], [0, 255]);
        assert_eq!(arguments(r#"SET key ''"#).unwrap()[2], b"");
        assert_eq!(arguments(r"SET key a\ b").unwrap()[2], b"a b");
        for invalid in [
            "SET key 'unclosed",
            "SET key \"truncated\\",
            "SET key trailing\\",
            "HSET hash key",
            "   \n ",
        ] {
            assert!(Script::parse(invalid, false).is_none());
        }
    }

    #[test]
    fn transactions_balance_before_claim_and_count_queued_replies() {
        let sql = "multi\nSET x a\nGET x\nexec\nMULTI\nDEL x\nDISCARD\nGET x";
        let script = Script::parse(sql, false).unwrap();
        assert!(matches!(script.commands[1].reply, MigrationReply::Queued));
        assert!(matches!(script.commands[3].reply, MigrationReply::Batch(2)));
        assert!(matches!(script.commands[7].reply, MigrationReply::Scalar));
        for bad in [
            "DISCARD",
            "EXEC",
            "MULTI\nMULTI\nEXEC",
            "MULTI\nGET x",
            "MULTI\nFLUSHDB\nEXEC",
            "MULTI\nEXEC x",
        ] {
            assert!(Script::parse(bad, false).is_none(), "{bad}");
        }
    }

    #[test]
    fn validates_every_command_before_claiming() {
        let script = Script::parse("SET test first\nGET test\n", false).unwrap();
        assert_eq!((script.commands[1].start, script.commands[1].end), (15, 23));
        for tail in [
            "FLUSHDB",
            "MULTI",
            "SET x",
            "SELECT 01",
            "SELECT -1",
            "SET x a b",
        ] {
            assert!(Script::parse(&format!("SET test first\n{tail}"), false).is_none());
        }
        assert!(Script::parse(&"GET x\n".repeat(65), false).is_none());
    }
}
