//! Standalone Redis migrations. The server commits each command separately.
use super::{Attempt, Client, Duration, Error, json, oneshot};
use crate::auth::instances::redis::{Migration, schema};

pub(super) struct Script(Vec<Command>);
struct Command {
    start: usize,
    end: usize,
    text: String,
}

impl Script {
    pub(super) fn parse(sql: &str) -> Option<Self> {
        let mut commands = Vec::new();
        let mut start = 0;
        for text in sql.strip_suffix('\n').unwrap_or(sql).split('\n') {
            if commands.len() == 64
                || !text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._:-".contains(&b))
            {
                return None;
            }
            let args: Vec<_> = text.split(' ').collect();
            if args.contains(&"") {
                return None;
            }
            match args.as_slice() {
                ["SET", _, _] | ["GET", _] | ["HGET", _, _] => {}
                ["SELECT", index]
                    if index.parse::<u16>().is_ok_and(|n| n.to_string() == *index) => {}
                _ => return None,
            }
            let end = start + text.len();
            commands.push(Command {
                start,
                end,
                text: text.to_owned(),
            });
            start = end + 1;
        }
        Some(Self(commands))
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
        let history = job.history(db).await?;
        let result = self.commands(job, db, secret, &mut canceled).await;
        job.finish_snapshot(db, &history, result.is_ok(), async {
            schema(&job.source, secret, &job.instance, &job.database)
                .await
                .map_err(|e| Error::Other(e.to_string()))
        })
        .await?;
        result
    }

    async fn commands(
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
        for command in &self.0 {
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
            let args: Vec<_> = command.text.split(' ').map(str::as_bytes).collect();
            let outcome = tokio::select! {
                biased;
                _=&mut *canceled =>Err(Error::Cancelled),
                reply=tokio::time::timeout(Duration::from_secs(10),stream.execute(&args))=>match reply {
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
    fn validates_every_command_before_claiming() {
        let script = Script::parse("SET test first\nGET test\n").unwrap();
        assert_eq!((script.0[1].start, script.0[1].end), (15, 23));
        for tail in [
            "FLUSHDB",
            "MULTI",
            "SET x",
            "SELECT 01",
            "GET  x",
            "SET x 'quoted value'",
            "SELECT -1",
            "GET x\r",
            "SET x a b",
        ] {
            assert!(Script::parse(&format!("SET test first\n{tail}")).is_none());
        }
        assert!(Script::parse(&"GET x\n".repeat(65)).is_none());
    }
}
