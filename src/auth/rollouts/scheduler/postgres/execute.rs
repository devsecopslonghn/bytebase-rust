use super::{Attempt, Client, Duration, Error, NoTls, json, oneshot, preview};
use regex::Regex;
use std::sync::LazyLock;
use tokio_postgres::config::SslMode;

// Match the entire sheet before claiming. An unsupported command must
// never cause a supported prefix to run on its own.
static WRITE: LazyLock<Regex> = LazyLock::new(|| {
    let id = "[a-z_][a-z_0-9]*";
    let table = format!(r"{id}\.{id}");
    let literal = "(?:-?[0-9]+|NULL|TRUE|FALSE)";
    let assignment = format!(r"{id}\s*=\s*{literal}");
    let predicate = format!(r"{assignment}(?:\s+AND\s+{assignment})*");
    let update = format!(
        r"UPDATE\s+{table}\s+SET\s+{assignment}(?:\s*,\s*{assignment})*\s+WHERE\s+{predicate}"
    );
    let delete = format!(r"DELETE\s+FROM\s+{table}\s+WHERE\s+{predicate}");
    let tuple = format!(r"\(\s*{literal}(?:\s*,\s*{literal})*\s*\)");
    let insert = format!(
        r"INSERT\s+INTO\s+{table}\s*\(\s*{id}(?:\s*,\s*{id})*\s*\)\s+VALUES\s*{tuple}(?:\s*,\s*{tuple})*"
    );
    Regex::new(&format!(r"(?i-u)^\s*(?:{update}|{delete}|{insert})\s*;$")).unwrap()
});

// Retry a target lock timeout only after rollback or a single failed autocommit.
// Metadata and COMMIT failures must never replay a transaction.
enum AttemptResult {
    Committed,
    LockTimeout(Error),
}

// Separate target timeouts from metadata failures, including log writes.
enum Commands {
    Complete,
    LockTimeout(Error),
}
pub(super) struct Script {
    body: String,
    offset: usize,
    autocommit: bool,
    isolation: Option<tokio_postgres::IsolationLevel>,
}

impl Script {
    // A lock timeout cannot undo earlier autocommits. Do not claim a
    // multi-command sheet when retrying would replay a committed prefix.
    pub(super) fn can_execute(&self, retries: u32) -> bool {
        !self.autocommit || retries == 0 || self.body.split_inclusive(';').count() == 1
    }

    pub(super) fn parse(sheet: &str) -> Option<Self> {
        use tokio_postgres::IsolationLevel;
        let mut body = sheet.strip_prefix('\u{feff}').unwrap_or(sheet);
        if !body.is_ascii() {
            return None;
        }
        let mut isolation = None;
        let mut explicit = false;
        let mut autocommit = false;
        // Only consume complete leading directives. Never turn txn-mode=off
        // into a transactional run or discard an unknown comment.
        while let Some(header) = body.trim_start().strip_prefix("--") {
            let (line, rest) = header.split_once('\n')?;
            let (key, value) = line.split_once('=')?;
            let value = value.trim().to_ascii_uppercase();
            match key.trim().to_ascii_lowercase().as_str() {
                "txn-mode" if value == "ON" || value == "OFF" => autocommit = value == "OFF",
                "txn-isolation" => {
                    isolation = Some(match value.as_str() {
                        "READ COMMITTED" => IsolationLevel::ReadCommitted,
                        "REPEATABLE READ" => IsolationLevel::RepeatableRead,
                        "SERIALIZABLE" => IsolationLevel::Serializable,
                        _ => return None,
                    })
                }
                _ => return None,
            }
            explicit = true;
            body = rest;
        }
        if explicit {
            body = body.trim_start();
        }
        let offset = sheet.len() - body.len();
        let body = body.trim_end();
        if body.is_empty() || !body.split_inclusive(';').all(|s| WRITE.is_match(s)) {
            return None;
        }
        Some(Self {
            body: body.to_owned(),
            offset,
            autocommit,
            isolation,
        })
    }
}

impl Attempt {
    pub(super) async fn execute(
        &self,
        db: &Client,
        secret: &str,
        mut canceled: oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        let tls = if self.config.get_ssl_mode() == SslMode::Require {
            Some(
                preview::connector(&self.source, secret)
                    .await
                    .map_err(|_| Error::Other("failed to configure PostgreSQL TLS".into()))?,
            )
        } else {
            None
        };
        let target = async {
            if let Some(tls) = tls.clone() {
                let (client, conn) = self.config.connect(tls).await?;
                tokio::spawn(conn);
                Ok::<_, tokio_postgres::Error>(client)
            } else {
                let (client, conn) = self.config.connect(NoTls).await?;
                tokio::spawn(conn);
                Ok(client)
            }
        };
        let mut client = tokio::time::timeout(Duration::from_secs(10), target)
            .await
            .map_err(|_| Error::Deadline(false))?
            .map_err(|_| Error::Other("PostgreSQL connection failed".into()))?;
        if !self.owned(db).await? {
            return Err(Error::Cancelled);
        }
        let history = self.history(db).await?;
        let result = self.with_retries(db, &mut client, &mut canceled, tls).await;
        let status = if result.is_ok() { "DONE" } else { "FAILED" };
        db.execute(
            "UPDATE changelog SET status=$2 WHERE resource_id=$1 AND status='PENDING'",
            &[&history, &status],
        )
        .await?;
        result
    }

    async fn with_retries(
        &self,
        db: &Client,
        client: &mut Client,
        canceled: &mut oneshot::Receiver<()>,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) -> Result<(), Error> {
        let mut count = 0u32;
        loop {
            let err = match self.transact(db, client, canceled, tls.clone()).await? {
                AttemptResult::Committed => return Ok(()),
                AttemptResult::LockTimeout(err) if count < self.retries => err,
                AttemptResult::LockTimeout(err) => return Err(err),
            };
            count += 1;
            let delay = 150 + u64::from(count) * 100 / u64::from(self.retries);
            tokio::select! {
                _=&mut *canceled=>return Err(Error::Cancelled),
                _=tokio::time::sleep(Duration::from_millis(delay))=>{}
            }
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            self.log(
                db,
                json!({"type":"RETRY_INFO","retryInfo":{
                    "error":err.to_string(),"retryCount":count,"maximumRetries":self.retries
                }}),
            )
            .await?;
        }
    }

    async fn log_command_error(&self, db: &Client, message: &str) -> Result<(), Error> {
        let mut response = json!({"error":message});
        if self.script.autocommit {
            response["allAffectedRows"] = json!(["0"]);
        }
        self.log(
            db,
            json!({"type":"COMMAND_RESPONSE","commandResponse":response}),
        )
        .await
    }

    async fn commands(
        &self,
        db: &Client,
        client: &Client,
        canceled: &mut oneshot::Receiver<()>,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) -> Result<Commands, Error> {
        let mut start = self.script.offset;
        for command in self.script.body.split_inclusive(';') {
            let end = start + command.len();
            let mut range = json!({"end":end});
            if start > 0 {
                range["start"] = json!(start);
            }
            self.log(
                db,
                json!({"type":"COMMAND_EXECUTE","commandExecute":{"range":range}}),
            )
            .await?;
            start = end;
            if self.script.autocommit && !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            let response = tokio::select! {
                biased;
                _=&mut *canceled=>{
                    let token=client.cancel_token();
                    let interrupt=async{
                        if let Some(secure)=tls{token.cancel_query(secure).await}else{token.cancel_query(NoTls).await}
                    };
                    let _=tokio::time::timeout(Duration::from_secs(3),interrupt).await;
                    self.log_command_error(db,"context canceled").await?;
                    return Err(Error::Cancelled)
                },
                result=client.execute(command,&[])=>result,
            };
            match response {
                Ok(count) => {
                    let mut data = json!({"allAffectedRows":[count.to_string()]});
                    if count > 0 {
                        data["affectedRows"] = json!(count.to_string());
                    }
                    self.log(
                        db,
                        json!({"type":"COMMAND_RESPONSE","commandResponse":data}),
                    )
                    .await?;
                }
                Err(err) => {
                    let timeout = err.as_db_error().is_some_and(|e| {
                        e.code() == &tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE
                            && e.message()
                                .contains("canceling statement due to lock timeout")
                    });
                    let err = Error::Database(err);
                    self.log_command_error(db, &err.to_string()).await?;
                    if timeout {
                        return Ok(Commands::LockTimeout(err));
                    }
                    return Err(err);
                }
            }
        }
        Ok(Commands::Complete)
    }

    async fn transact(
        &self,
        db: &Client,
        client: &mut Client,
        canceled: &mut oneshot::Receiver<()>,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) -> Result<AttemptResult, Error> {
        if self.script.autocommit {
            return Ok(match self.commands(db, client, canceled, tls).await? {
                Commands::Complete => AttemptResult::Committed,
                Commands::LockTimeout(e) => AttemptResult::LockTimeout(e),
            });
        }
        let mut builder = client.build_transaction();
        if let Some(level) = self.script.isolation {
            builder = builder.isolation_level(level);
        }
        let tx = builder.start().await?;
        self.log(
            db,
            json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"BEGIN"}}),
        )
        .await?;
        match self.commands(db, tx.client(), canceled, tls).await {
            Ok(Commands::Complete) => {}
            Err(Error::Cancelled) => {
                drop(tx);
                self.log(db,json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK","error":"conn closed"}})).await?;
                return Err(Error::Cancelled);
            }
            Ok(Commands::LockTimeout(err)) => {
                tx.rollback().await?;
                self.log(
                    db,
                    json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK"}}),
                )
                .await?;
                return Ok(AttemptResult::LockTimeout(err));
            }
            Err(err) => {
                tx.rollback().await?;
                self.log(
                    db,
                    json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK"}}),
                )
                .await?;
                return Err(err);
            }
        }
        if !self.owned(db).await?
            || !matches!(
                canceled.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            )
        {
            tx.rollback().await?;
            self.log(
                db,
                json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK"}}),
            )
            .await?;
            return Err(Error::Cancelled);
        }
        tx.commit().await?;
        if self
            .log(
                db,
                json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"COMMIT"}}),
            )
            .await
            .is_err()
        {
            eprintln!("failed to append committed transaction log");
        }
        Ok(AttemptResult::Committed)
    }
}

#[cfg(test)]
mod tests {
    use super::Script;
    fn supported(s: &str) -> bool {
        Script::parse(s).is_some()
    }
    #[test]
    fn already_committed_prefix_cannot_be_retried() {
        let sql = "DELETE FROM public.t WHERE id=1;";
        let sheet = Script::parse(&format!("-- txn-mode=off\n{sql}{sql}")).unwrap();
        assert!(sheet.can_execute(0));
        assert!(!sheet.can_execute(1));
        assert!(
            Script::parse(&format!("-- txn-mode=off\n{sql}"))
                .unwrap()
                .can_execute(1)
        );
    }
    #[test]
    fn directives_preserve_sheet_offsets() {
        let command = "DELETE FROM public.t WHERE id=1;";
        let prefix = "\u{feff}-- txn-mode = on\r\n-- txn-isolation=SERIALIZABLE\r\n  ";
        let parsed = Script::parse(&format!("{prefix}{command}\n")).unwrap();
        assert_eq!(parsed.offset, prefix.len());
        assert_eq!(parsed.body, command);
        for directive in [
            "-- txn-mode = invalid",
            "-- txn-isolation=unknown",
            "-- txn-mode = on;",
            "-- gh-ost={}",
        ] {
            assert!(!supported(&format!("{directive}\n{command}")));
        }
    }
    #[test]
    fn literal_lists_are_bounded_by_the_statement() {
        assert!(supported(
            "INSERT INTO public.t(a,b) VALUES (1,TRUE),\n(2,NULL);\nUPDATE public.t SET a=-3,b=false WHERE a=1 AND b=true;"
        ));
        for suffix in [
            " OR id=2;",
            " AND id=abs(1);",
            "; COMMIT;",
            "; -- skip",
            " AND flag=true; DELETE FROM public.t;",
        ] {
            assert!(!supported(&format!(
                "DELETE FROM public.t WHERE id=1{suffix}"
            )));
        }
        assert!(!supported("INSERT INTO public.t(a) VALUES (1),(now());"));
    }

    #[test]
    fn validate_all_commands_before_claiming() {
        let statement = "UPDATE public.entries SET balance=3 WHERE id=1;";
        assert!(supported(statement));
        assert!(supported(&format!("{statement} {statement}")));
        for rest in [
            " COMMIT;",
            " -- comment",
            "DELETE FROM public.entries;",
            "UPDATE entries SET balance=0;",
            ";",
        ] {
            assert!(!supported(&format!("{statement}{rest}")));
        }
        assert!(!supported(""));
        assert!(supported(
            "INSERT INTO public.entries(id, balance) VALUES (2, -5); DELETE FROM public.entries WHERE id=2;"
        ));
        assert!(!supported("DELETE FROM public.entries;"));
        assert!(!supported(
            "INSERT INTO public.entries(id) VALUES (nextval('seq'));"
        ));
    }
}
