use super::{Attempt, Client, Duration, Error, NoTls, json, oneshot, preview};
use crate::auth::rollouts::sheet::Sheet;
use regex::Regex;
use std::sync::LazyLock;
use tokio_postgres::config::SslMode;

// Match the entire sheet before claiming. An unsupported command must
// never cause a supported prefix to run on its own.
static WRITE: LazyLock<Regex> = LazyLock::new(|| {
    use crate::auth::rollouts::postgres_dml::IDENTIFIER as id;
    let literal = crate::auth::rollouts::postgres_dml::literal();
    let table = format!(r"{id}\.{id}");
    let value = crate::auth::rollouts::postgres_dml::assigned_value(id);
    let assignment = format!(r"{id}\s*=\s*{value}");
    let predicate = crate::auth::rollouts::postgres_dml::predicate();
    let update = format!(
        r"UPDATE\s+{table}\s+SET\s+(?P<assignments>{assignment}(?:\s*,\s*{assignment})*)\s+WHERE\s+{predicate}"
    );
    let delete = format!(r"DELETE\s+FROM\s+{table}\s+WHERE\s+{predicate}");
    // A conflict update can replace existing rows. Tag the parsed action
    // so a sheet cannot bypass prior backup by starting with INSERT.
    let columns = format!(r"\(\s*{id}(?:\s*,\s*{id})*\s*\)");
    let item = format!(r"(?:{literal}|DEFAULT)");
    let tuple = format!(r"\(\s*{item}(?:\s*,\s*{item})*\s*\)");
    let source = format!(r"(?:DEFAULT\s+VALUES|VALUES\s*{tuple}(?:\s*,\s*{tuple})*)");
    let target = format!(r"(?:\s*{columns}|\s+ON\s+CONSTRAINT\s+{id})");
    let set = format!(r"{id}\s*=\s*(?:{item}|EXCLUDED\.{id})");
    let action = format!(r"(?P<upsert>UPDATE\s+SET\s+{set}(?:\s*,\s*{set})*)");
    let conflict = format!(r"ON\s+CONFLICT(?:{target}?\s+DO\s+NOTHING|{target}\s+DO\s+{action})");
    let insert = format!(r"INSERT\s+INTO\s+{table}(?:\s*{columns})?\s+{source}(?:\s+{conflict})?");
    Regex::new(&format!(
        r"(?i-u)^\s*(?:{update}|{delete}|{insert})\s*(?:;|\z)"
    ))
    .unwrap()
});

// Keep schema changes inside the catalog subset supported by baseline.
// Key membership is validated against the entire list of plain columns.
fn plain_column() -> String {
    use crate::auth::postgres_types::{PAYLOAD, SIZED};
    format!(
        r"[a-z_][a-z0-9_]{{0,62}}\s+(?:int(?:eger)?|bigint|smallint|uuid|text|bool(?:ean)?|date|{SIZED}|{PAYLOAD})(?:\s+NOT\s+NULL)?"
    )
}
static SCHEMA_CHANGE: LazyLock<Regex> = LazyLock::new(|| {
    let id = r"[a-z_][a-z0-9_]{0,62}";
    let integer = r"(?:int(?:eger)?|smallint|bigint)";
    let string = r"(?:varchar|character\s+varying)(?:\s*\(\s*[0-9]{1,8}\s*\))?";
    let numeric = r"(?:numeric|decimal)(?:\s*\(\s*[0-9]{1,4}(?:\s*,\s*[0-9]{1,4})?\s*\))?";
    let timestamp = r"timestamp(?:tz)?(?:\s*\(\s*[0-6]\s*\))?(?:\s+with(?:out)?\s+time\s+zone)?";
    let ty = format!(r"(?:{integer}|{string}|{numeric}|{timestamp}|text|bool(?:ean)?|uuid|date)");
    let text = r"'(?:[ -&(-\[\]-~]|''){0,256}'";
    let constant = format!(r"(?:[0-9]{{1,9}}|true|false|{text}(?:::text)?)");
    let literal_column = |required: &str| {
        format!(
            r"(?:{integer}{required}\s+DEFAULT\s+[0-9]{{1,9}}|bool(?:ean)?{required}\s+DEFAULT\s+(?:true|false)|text{required}\s+DEFAULT\s+{text}(?:::text)?)"
        )
    };
    let required_default = literal_column(r"\s+NOT\s+NULL");
    let literal_column = literal_column("");
    let column =
        format!(r"{id}\s+(?:(?:{ty}|{literal_column})(?:\s+NOT\s+NULL)?|{required_default})");
    let comment = format!(
        r"COMMENT\s+ON\s+(?:TABLE\s+public\.{id}|COLUMN\s+public\.{id}\.{id})\s+IS\s+(?:NULL|{text})"
    );
    let primary = format!(r"(?:CONSTRAINT\s+{id}\s+)?PRIMARY\s+KEY");
    let first = format!(r"(?:{id}\s+{ty}\s+(?:NOT\s+NULL\s+)?{primary}|{column})");
    let create = format!(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.{id}\s*\(\s*{first}(?:\s*,\s*{column})*\s*\)"
    );
    let plain = plain_column();
    let keyed = format!(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.{id}\s*\(\s*(?P<fields>{plain}(?:\s*,\s*{plain})*)\s*,\s*{primary}\s*\(\s*(?P<members>{id}(?:\s*,\s*{id}){{0,15}})\s*\)\s*\)"
    );
    let add = format!(r"ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?{column}");
    let remove = format!(r"DROP\s+(?:COLUMN|CONSTRAINT)\s+(?:IF\s+EXISTS\s+)?{id}(?:\s+RESTRICT)?");
    let rename = format!(r"RENAME\s+(?:COLUMN|CONSTRAINT)\s+{id}\s+TO\s+{id}");
    let rename_table = format!(r"RENAME\s+TO\s+{id}");
    let key = format!(r"{id}(?:\s+(?:ASC|DESC))?(?:\s+NULLS\s+(?:FIRST|LAST))?");
    let create_index = format!(
        r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<index_name>{id})\s+ON\s+public\.{id}(?:\s+USING\s+btree)?\s*\(\s*{key}(?:\s*,\s*{key}){{0,15}}\s*\)"
    );
    let drop_index = format!(r"DROP\s+INDEX\s+(?:IF\s+EXISTS\s+)?public\.{id}(?:\s+RESTRICT)?");
    let drop_table = format!(r"DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?public\.{id}(?:\s+RESTRICT)?");
    let default = format!(r"ALTER\s+COLUMN\s+{id}\s+(?:DROP\s+DEFAULT|SET\s+DEFAULT\s+{constant})");
    let change_type = format!(r"ALTER\s+COLUMN\s+{id}\s+(?:SET\s+DATA\s+)?TYPE\s+{integer}");
    let nullable = format!(r"ALTER\s+COLUMN\s+{id}\s+(?:SET|DROP)\s+NOT\s+NULL");
    let timing = r"(?:\s+DEFERRABLE(?:\s+INITIALLY\s+(?:DEFERRED|IMMEDIATE))?)?";
    let unique = format!(
        r"ADD\s+CONSTRAINT\s+{id}\s+UNIQUE\s*\(\s*{id}(?:\s*,\s*{id}){{0,15}}\s*\){timing}"
    );
    let alter = format!(
        r"ALTER\s+TABLE\s+public\.{id}\s+(?:{add}|(?P<unique_key>{unique})|{rename}|{rename_table}|{nullable}|{remove}|{change_type}|{default})"
    );
    Regex::new(&format!(
        r"(?i-u)^\s*(?:{create}|{keyed}|{alter}|(?P<comment>{comment})|{drop_table}|{create_index}|(?P<drop_index>{drop_index}))\s*(?:;|\z)"
    ))
    .unwrap()
});

// A later key is safe to project only when the sheet itself proves
// the column types. Do not infer a schema from IF NOT EXISTS or from
// a cached target. Track explicit key names so that a matching DROP can
// reopen the same columns for a new key. Other DDL invalidates the evidence.
static FRESH_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    let id = r"[a-z_][a-z0-9_]{0,62}";
    let column = plain_column();
    let named = format!(r"CONSTRAINT\s+({id})\s+PRIMARY\s+KEY");
    Regex::new(&format!(
        r"(?i-u)^\s*CREATE\s+TABLE\s+public\.({id})\s*\(\s*({column}(?:\s+{named})?(?:\s*,\s*{column})*)(?:\s*,\s*{named}\s*\(\s*{id}(?:\s*,\s*{id}){{0,15}}\s*\))?\s*\)\s*;?\z"
    )).unwrap()
});
static ATTACH_KEY: LazyLock<Regex> = LazyLock::new(|| {
    let id = r"[a-z_][a-z0-9_]{0,62}";
    Regex::new(&format!(
        r"(?i-u)^\s*ALTER\s+TABLE\s+public\.({id})\s+ADD\s+(?:CONSTRAINT\s+({id})\s+)?PRIMARY\s+KEY\s*\(\s*({id}(?:\s*,\s*{id}){{0,15}})\s*\)\s*(?:;|\z)"
    )).unwrap()
});
static DETACH_KEY: LazyLock<Regex> = LazyLock::new(|| {
    let id = r"[a-z_][a-z0-9_]{0,62}";
    Regex::new(&format!(
        r"(?i-u)^\s*ALTER\s+TABLE\s+public\.({id})\s+DROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?({id})(?:\s+RESTRICT)?\s*;?\z"
    )).unwrap()
});

fn key_columns(declarations: &str) -> Option<std::collections::HashSet<String>> {
    let mut fields = std::collections::HashSet::new();
    for field in crate::auth::postgres_types::columns(declarations) {
        let name = field.split_ascii_whitespace().next()?.to_ascii_lowercase();
        if !fields.insert(name) {
            return None;
        }
    }
    Some(fields)
}

fn check_members(fields: &std::collections::HashSet<String>, members: &str) -> Option<()> {
    let mut seen = std::collections::HashSet::new();
    for column in members.split(',') {
        let column = column.trim_ascii().to_ascii_lowercase();
        if !fields.contains(&column) || !seen.insert(column) {
            return None;
        }
    }
    Some(())
}

struct FreshTable {
    fields: std::collections::HashSet<String>,
    key: Option<String>,
}

#[derive(Default)]
struct FreshTables(std::collections::HashMap<String, FreshTable>);

impl FreshTables {
    fn observe(&mut self, command: &str) -> Option<()> {
        if let Some(parts) = DETACH_KEY.captures(command)
            && let Some(table) = self.0.get_mut(&parts[1].to_ascii_lowercase())
            && table
                .key
                .as_ref()
                .is_some_and(|key| key.eq_ignore_ascii_case(&parts[2]))
        {
            table.key = None;
            return Some(());
        }
        let Some(parts) = FRESH_TABLE.captures(command) else {
            self.0.clear();
            return Some(());
        };
        let fields = key_columns(&parts[2])?;
        let key = parts
            .get(3)
            .or_else(|| parts.get(4))
            .map(|m| m.as_str().to_ascii_lowercase());
        self.0
            .insert(parts[1].to_ascii_lowercase(), FreshTable { fields, key });
        Some(())
    }

    fn attach(&mut self, command: &str) -> Option<usize> {
        let parts = ATTACH_KEY.captures(command)?;
        let name = parts[1].to_ascii_lowercase();
        let table = self.0.get_mut(&name)?;
        if table.key.is_some() {
            return None;
        }
        check_members(&table.fields, &parts[3])?;
        if let Some(key) = parts.get(2) {
            table.key = Some(key.as_str().to_ascii_lowercase());
        } else {
            // PostgreSQL picks the name, so a later DROP cannot be proven.
            self.0.remove(&name);
        }
        Some(parts.get(0)?.end())
    }
}

// A server-reported lock timeout at COMMIT aborts the transaction.
// A transport failure leaves the result unknown and must never replay it.
fn lock_timeout(err: &tokio_postgres::Error) -> bool {
    err.as_db_error().is_some_and(|e| {
        e.code() == &tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE
            && e.message()
                .contains("canceling statement due to lock timeout")
    })
}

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
    pub(super) changes_schema: bool,
    conflict_update: bool,
    body: String,
    ends: Vec<usize>,
    offset: usize,
    autocommit: bool,
    isolation: Option<tokio_postgres::IsolationLevel>,
}

impl Script {
    // A lock timeout cannot undo earlier autocommits. Do not claim a
    // multi-command sheet when retrying would replay a committed prefix.
    pub(super) fn can_execute(&self, retries: u32) -> bool {
        !self.autocommit || retries == 0 || self.ends.len() == 1
    }

    // Archive selection currently covers only ordinary UPDATE and DELETE
    // predicates. Never claim an upsert with an incomplete backup.
    pub(super) fn archive_statements(&self) -> Option<impl Iterator<Item = &str>> {
        if self.offset != 0 || self.conflict_update {
            return None;
        }
        Some(self.ends.iter().scan(0, |start, &end| {
            let command = &self.body[*start..end];
            *start = end;
            Some(command)
        }))
    }

    pub(super) fn inserts_only(&self) -> bool {
        if self.conflict_update {
            return false;
        }
        let mut start = 0;
        self.ends.iter().all(|&end| {
            let command = self.body[start..end].trim_ascii_start();
            start = end;
            command
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case("INSERT"))
        })
    }

    pub(super) fn parse(sheet: &str) -> Option<Self> {
        let Sheet {
            body,
            offset,
            autocommit,
            isolation,
        } = Sheet::parse(sheet)?;
        // Omni includes trailing whitespace in an unterminated final
        // command. Whitespace alone after a terminator is not a command.
        let trimmed = body.trim_ascii_end();
        if trimmed.is_empty() {
            return None;
        }
        let body = if trimmed.ends_with(';') {
            trimmed
        } else {
            body
        };
        // Consume one anchored command at a time before claiming. Use
        // these same byte boundaries for logs, retries and execution.
        let mut ends = Vec::new();
        let mut pos = 0;
        let mut changes_schema = false;
        let mut conflict_update = false;
        let mut fresh = FreshTables::default();
        let reset = crate::auth::postgres_types::before_comment_reset(body);
        // Parse the prefix through the normal executor grammar. The
        // newline after its terminator is part of the comment command.
        let prefix = reset.unwrap_or(body);
        while pos < prefix.len() {
            let rest = &prefix[pos..];
            if pos == 0 && !autocommit && crate::auth::postgres_types::preview_table(rest).is_some()
            {
                pos = prefix.len();
                changes_schema = true;
            } else if let Some(parts) = WRITE.captures(rest) {
                if let Some(assignments) = parts.name("assignments")
                    && !crate::auth::rollouts::postgres_dml::valid_defaults(assignments.as_str())
                {
                    return None;
                }
                conflict_update |= parts.name("upsert").is_some();
                pos += parts.get(0)?.end();
            } else if let Some(parts) = SCHEMA_CHANGE.captures(rest) {
                let command = parts.get(0)?;
                // PostgreSQL also accepts an unnamed concurrent build.
                // Never interpret its CONCURRENTLY token as an index name.
                if let Some(name) = parts.name("index_name")
                    && (autocommit || name.as_str().eq_ignore_ascii_case("concurrently"))
                {
                    return None;
                }
                if autocommit
                    && (parts.name("drop_index").is_some()
                        || parts.name("unique_key").is_some()
                        || parts.name("comment").is_some())
                {
                    return None;
                }
                if command.as_str().matches(',').count() >= 128 {
                    return None;
                }
                if let Some(fields) = parts.name("fields") {
                    check_members(&key_columns(fields.as_str())?, &parts["members"])?;
                }
                fresh.observe(command.as_str())?;
                changes_schema = true;
                pos += command.end();
            } else {
                if autocommit {
                    return None;
                }
                pos += fresh.attach(rest)?;
                changes_schema = true;
            }
            ends.push(pos);
        }
        if reset.is_some() {
            if autocommit {
                return None;
            }
            ends.push(body.len());
            changes_schema = true;
        }
        Some(Self {
            changes_schema,
            conflict_update,
            body: body.to_owned(),
            ends,
            offset,
            autocommit,
            isolation,
        })
    }
}

impl Attempt {
    fn drive_target(
        &self,
        client: &Client,
        connection: impl Future<Output = Result<(), tokio_postgres::Error>> + Send + 'static,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) {
        let token = client.cancel_token();
        let mut stopping = self.stopping.clone();
        tokio::spawn(async move {
            tokio::pin!(connection);
            tokio::select! {
                _ = &mut connection => return,
                _ = stopping.wait_for(|stop| *stop) => {}
            }
            // A disconnected client can still be waiting for a row lock on
            // the server. Keep polling the connection through its last reply.
            let cancel = super::cancel_target(token, tls);
            tokio::select! {
                _ = &mut connection => return,
                result = cancel => {
                    if result.is_err() {
                        eprintln!("Could not cancel PostgreSQL task session during shutdown");
                    }
                }
            }
            let _ = connection.await;
        });
    }

    // Use the owner of this live database, never a role named in metadata.
    // The connection belongs to one attempt and persists across lock retries.
    pub(super) async fn enter_tenant(&self, client: &Client, backup: bool) -> Result<(), Error> {
        if !self.tenant {
            return Ok(());
        }
        let prefix = if backup {
            "failed to get database driver".to_owned()
        } else {
            format!(
                "failed to get driver connection for instance {:?}",
                self.instance
            )
        };
        tokio::time::timeout(Duration::from_secs(10), preview::set_database_owner(client))
            .await
            .map_err(|_| Error::Deadline(false))?
            .map_err(|error| Error::Other(format!("{prefix}: {error}")))
    }

    pub(super) async fn connect_target(
        &self,
        secret: &str,
    ) -> Result<(Client, Option<tokio_postgres_rustls::MakeRustlsConnect>), Error> {
        let config = self
            .config
            .as_ref()
            .ok_or_else(|| Error::Other("missing PostgreSQL configuration".into()))?;
        let tls = if config.get_ssl_mode() == SslMode::Require {
            Some(
                preview::connector(&self.source, secret)
                    .await
                    .map_err(|_| Error::Other("failed to configure PostgreSQL TLS".into()))?,
            )
        } else {
            None
        };
        let target = async {
            if let Some(tls) = &tls {
                let (client, conn) = config.connect(tls.clone()).await?;
                self.drive_target(&client, conn, Some(tls.clone()));
                Ok::<_, tokio_postgres::Error>(client)
            } else {
                let (client, conn) = config.connect(NoTls).await?;
                self.drive_target(&client, conn, None);
                Ok(client)
            }
        };
        let client = tokio::time::timeout(Duration::from_secs(10), target)
            .await
            .map_err(|_| Error::Deadline(false))?
            .map_err(|_| Error::Other("PostgreSQL connection failed".into()))?;
        Ok((client, tls))
    }

    pub(super) async fn execute(
        &self,
        db: &mut Client,
        secret: &str,
        mut canceled: oneshot::Receiver<()>,
        snapshot: Option<Result<crate::store::schema_history::Snapshot, Error>>,
    ) -> Result<(), Error> {
        if let super::Work::Create(create) = &self.work {
            return create.run(self, db, secret, canceled).await;
        }
        if let Some(snapshot) = snapshot {
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            self.baseline(db, snapshot).await?;
        }
        if let super::Work::Redis(script) = &self.work {
            return script.run(self, db, secret, canceled).await;
        }
        if let super::Work::Mysql(script) = &self.work {
            return script.run(self, db, secret, canceled).await;
        }
        if self.config.is_none()
            && let super::Work::Versioned(release) = &self.work
        {
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            let history = self.history(db).await?;
            return release
                .run(
                    self,
                    db,
                    if release.is_redis() {
                        super::release::Target::Redis(secret)
                    } else {
                        super::release::Target::Mysql(secret)
                    },
                    &mut canceled,
                    &history,
                )
                .await;
        }
        if let super::Work::Declarative(change) = &self.work {
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            change.log_file(self, db).await?;
        }
        // Versioned releases open the changelog before opening the driver.
        // Standard sheets open it only after backup and role selection.
        let release_history = if self.tenant && matches!(self.work, super::Work::Versioned(_)) {
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            Some(self.history(db).await?)
        } else {
            None
        };
        let (mut client, mut tls) = self.connect_target(secret).await?;
        if !self.owned(db).await? {
            return Err(Error::Cancelled);
        }
        if !matches!(self.prior_backup, super::backup::Plan::Disabled) {
            self.backup(db, &client, &mut canceled, tls.clone()).await?;
            if self.tenant {
                // The backup and execution drivers resolve the owner independently.
                drop(client);
                (client, tls) = self.connect_target(secret).await?;
            }
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
        }
        self.enter_tenant(&client, false).await?;
        if matches!(self.work, super::Work::Declarative(_)) {
            // The bounded diff was validated against the live catalog before
            // claim. Keep its events ahead of the pending changelog.
            self.log(
                db,
                json!({"type":"COMPUTE_DIFF_START","computeDiffStart":{}}),
            )
            .await?;
            self.log(db, json!({"type":"COMPUTE_DIFF_END","computeDiffEnd":{}}))
                .await?;
        }
        let history = match release_history {
            Some(history) => history,
            None => self.history(db).await?,
        };
        let generated;
        let script = match &self.work {
            super::Work::Create(_) | super::Work::Mysql(_) | super::Work::Redis(_) => {
                unreachable!("handled before baseline")
            }
            super::Work::Single(script) => script,
            super::Work::Declarative(change) => {
                let mut body = String::new();
                let mut ends = Vec::new();
                // Go splits the migration after each semicolon. The
                // following newline belongs to the next logged statement.
                for (index, statement) in change.commands.iter().enumerate() {
                    if index != 0 {
                        body.push('\n');
                    }
                    body.push_str(statement);
                    if index + 1 < change.commands.len() {
                        body.push(';');
                    }
                    ends.push(body.len());
                }
                generated = Script {
                    conflict_update: false,
                    changes_schema: true,
                    body,
                    ends,
                    offset: 0,
                    autocommit: false,
                    isolation: None,
                };
                &generated
            }
            super::Work::Versioned(release) => {
                return release
                    .run(
                        self,
                        db,
                        super::release::Target::Postgres(&mut client, tls),
                        &mut canceled,
                        &history,
                    )
                    .await;
            }
        };
        let result = Execution {
            attempt: self,
            script,
        }
        .with_retries(db, &mut client, &mut canceled, tls)
        .await;
        if script.changes_schema {
            self.finish_with_snapshot(db, &mut client, &history, result.is_ok())
                .await?;
            if let super::Work::Declarative(change) = &self.work {
                return match result {
                    Ok(()) => super::release::set_release(db, self, &change.name).await,
                    Err(Error::Cancelled) => Err(Error::Cancelled),
                    Err(err) => Err(Error::Other(format!(
                        "failed to execute declarative release: {err}"
                    ))),
                };
            }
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
}

pub(super) struct Execution<'a> {
    pub(super) attempt: &'a Attempt,
    pub(super) script: &'a Script,
}

impl std::ops::Deref for Execution<'_> {
    type Target = Attempt;
    fn deref(&self) -> &Attempt {
        self.attempt
    }
}

impl Execution<'_> {
    pub(super) async fn with_retries(
        &self,
        db: &Client,
        client: &mut Client,
        canceled: &mut oneshot::Receiver<()>,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) -> Result<(), Error> {
        if self.script.body.is_empty() && matches!(self.work, super::Work::Declarative(_)) {
            return if self.owned(db).await? {
                Ok(())
            } else {
                Err(Error::Cancelled)
            };
        }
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
        for &boundary in &self.script.ends {
            let command = &self.script.body[start - self.script.offset..boundary];
            let end = self.script.offset + boundary;
            let mut range = json!({"end":end});
            if start > 0 {
                range["start"] = json!(start);
            }
            let payload = if matches!(self.work, super::Work::Declarative(_)) {
                json!({"statement":command})
            } else {
                json!({"range":range})
            };
            self.log(
                db,
                json!({"type":"COMMAND_EXECUTE","commandExecute":payload}),
            )
            .await?;
            start = end;
            if self.script.autocommit && !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            let response = tokio::select! {
                biased;
                _=&mut *canceled=>{
                    let interrupt = super::cancel_target(client.cancel_token(), tls);
                    let _ = tokio::time::timeout(Duration::from_secs(3), interrupt).await;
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
                    let timeout = lock_timeout(&err);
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
        if let Err(err) = tx.commit().await {
            let timeout = lock_timeout(&err);
            let detail = Error::Database(err).to_string();
            self.log(db,json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"COMMIT","error":detail}})).await?;
            // Both clients consume the transaction on COMMIT. Omni logs
            // pgx's deferred rollback of the already closed transaction.
            self.log(db,json!({"type":"TRANSACTION_CONTROL","transactionControl":{"type":"ROLLBACK","error":"tx is closed"}})).await?;
            let failure = Error::Other(format!("failed to commit transaction: {detail}"));
            if timeout {
                return Ok(AttemptResult::LockTimeout(failure));
            }
            return Err(failure);
        }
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

    #[test]
    fn unique_constraints_require_direct_column_lists() {
        let prefix = "ALTER TABLE public.orders ADD CONSTRAINT order_key UNIQUE";
        for suffix in [
            "(id)",
            "(tenant,id) DEFERRABLE",
            "(tenant,id) DEFERRABLE INITIALLY DEFERRED",
            "(k) DEFERRABLE INITIALLY IMMEDIATE",
        ] {
            assert!(
                Script::parse(&format!("{prefix} {suffix};"))
                    .unwrap()
                    .changes_schema
            );
        }
        for suffix in [
            "()",
            "(id DESC)",
            "(lower(name))",
            "(id) NOT VALID",
            "(id) INCLUDE (v)",
            "USING INDEX order_idx",
            "(id) INITIALLY DEFERRED",
            "(id); DROP SCHEMA public",
        ] {
            assert!(Script::parse(&format!("{prefix} {suffix};")).is_none());
        }
    }

    #[test]
    fn transactional_btree_indexes_require_complete_sheets() {
        let prefix = "CREATE UNIQUE INDEX IF NOT EXISTS by_id ON public.orders USING btree (tenant, id DESC NULLS LAST);";
        assert!(
            Script::parse(&format!(
                "{prefix} DROP INDEX IF EXISTS public.by_id RESTRICT;"
            ))
            .is_some()
        );
        for extra in [
            "DROP INDEX CONCURRENTLY public.by_id;",
            "DROP INDEX public.by_id CASCADE;",
            "CREATE INDEX CONCURRENTLY ix ON public.orders (id);",
            "CREATE INDEX CONCURRENTLY ON public.orders (id);",
            "CREATE INDEX ix ON public.orders USING hash(id);",
            "CREATE INDEX ix ON public.orders (lower(name));",
            "CREATE INDEX ix ON public.orders (id) WHERE id > 1;",
            "CREATE INDEX ix ON public.orders (id) INCLUDE (name);",
            "CREATE INDEX ix ON public.orders (id) WITH (fillfactor=70);",
            "CREATE INDEX ix ON public.orders (id) NULLS NOT DISTINCT;",
        ] {
            assert!(
                Script::parse(&format!("{prefix} {extra}")).is_none(),
                "{extra}"
            );
        }
    }

    fn supported(s: &str) -> bool {
        Script::parse(s).is_some()
    }
    #[test]
    fn text_commands_preserve_byte_ranges_and_retry_boundaries() {
        let first = "UPDATE public.t SET note='Hà Nội; O''Brien' WHERE id=1;";
        let second = "\nDELETE FROM public.t WHERE note='';";
        let script = Script::parse(&format!("-- txn-mode=off\n{first}{second}")).unwrap();
        assert_eq!(script.ends, [first.len(), first.len() + second.len()]);
        assert!(!script.can_execute(1));
        assert!(
            Script::parse(&format!("-- txn-mode=off\n{first}"))
                .unwrap()
                .can_execute(1)
        );
        for value in [
            "'x", "'a\\b'", "E'a'", "$$foo$$", "'a'\n'b'", "'a'||'b'", "'a\nb'",
        ] {
            assert!(!supported(&format!(
                "{first} UPDATE public.t SET note={value} WHERE id=2;"
            )));
        }
        assert!(!supported(&format!("{first} COMMIT;")));
        let last = "UPDATE public.t SET note='last;' WHERE id=2 \n";
        let sheet = Script::parse(&format!("{first}{last}")).unwrap();
        assert_eq!(sheet.ends, [first.len(), first.len() + last.len()]);
    }

    #[test]
    fn quoted_identifiers_and_fixed_point_values() {
        let statement = r#"UPDATE "public"."Mixed;Case" SET "net""amount"=-0.30 WHERE "clé"=1;"#;
        assert_eq!(Script::parse(statement).unwrap().ends, [statement.len()]);
        for table in [r#""public.t""#, r#"public."""#, r#"public."unfinished"#] {
            assert!(!supported(&format!("DELETE FROM {table} WHERE id=1;")));
        }
        for amount in ["1+2", "1.2.3", "1::numeric", "1e1", "1,extra=now()"] {
            assert!(!supported(&format!(
                "UPDATE public.t SET a={amount} WHERE id=1;"
            )));
        }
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
    fn explicit_read_uncommitted_keeps_original_range() {
        let prefix = "-- txn-isolation=serializable\n-- txn-isolation=read  uncommitted\r\n";
        let statement = "DELETE FROM public.t WHERE id=1;";
        let sheet = Script::parse(&format!("{prefix}{statement}")).unwrap();
        assert!(matches!(
            sheet.isolation,
            Some(tokio_postgres::IsolationLevel::ReadUncommitted)
        ));
        assert_eq!(sheet.offset, prefix.len());
        assert_eq!(sheet.ends, [statement.len()]);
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
    fn defaults_and_skipped_conflicts_have_no_prior_rows() {
        for sql in [
            "INSERT INTO public.t DEFAULT VALUES;",
            "INSERT INTO public.t(id) VALUES(DEFAULT) ON CONFLICT DO NOTHING;",
            "INSERT INTO public.t VALUES(1, DEFAULT),(2,'a;b') ON CONFLICT(id) DO NOTHING;",
            "INSERT INTO public.t VALUES(1, TRUE) ON CONFLICT (id, flag) DO NOTHING;",
            r#"INSERT INTO public."T" VALUES(1) ON CONFLICT ON CONSTRAINT "key" DO NOTHING;"#,
        ] {
            assert!(super::Script::parse(sql).unwrap().inserts_only(), "{sql}");
        }
        for tail in [
            "ON CONFLICT DO UPDATE SET id=1",
            "ON CONFLICT(id) DO UPDATE SET id=now()",
            "ON CONFLICT(id) DO UPDATE SET id=other.id",
            "ON CONFLICT(id) DO UPDATE SET id=excluded.id WHERE id=1",
            "ON CONFLICT(id) DO UPDATE SET id=1 RETURNING *",
            "ON CONFLICT(id) DO UPDATE SET id=1; SELECT 1",
            "ON CONFLICT ((lower(id))) DO NOTHING",
            "ON CONFLICT () DO NOTHING",
            "ON CONFLICT DO NOTHING RETURNING id",
            "ON CONFLICT DO NOTHING; SELECT 1",
            "RETURNING *",
        ] {
            assert!(!supported(&format!(
                "INSERT INTO public.t(id) VALUES(DEFAULT) {tail};"
            )));
        }
        assert!(!supported("INSERT INTO public.t SELECT 1;"));
        assert!(supported("UPDATE public.t SET id=DEFAULT WHERE id=1;"));
        assert!(supported(
            r#"UPDATE public.t SET a="default"+1, b='DEFAULT + 1' WHERE id=1;"#
        ));
        assert!(supported(
            "UPDATE public.t SET a=COALESCE(a,'x,y'), b=NULLIF(b,0) WHERE id=1;"
        ));
        for invalid in [
            "DEFAULT + 1",
            "COALESCE(DEFAULT, 0)",
            "COALESCE(a, now())",
            "NULLIF(a,b)",
            "COALESCE(a, 0, 1)",
            "NULLIF(a, 1); TRUNCATE public.t",
        ] {
            assert!(!supported(&format!(
                "UPDATE public.t SET a={invalid} WHERE id=1;"
            )));
        }
    }

    #[test]
    fn prior_backup_never_treats_conflict_updates_as_rowless() {
        let plain = "INSERT INTO public.t VALUES(1,'DO UPDATE SET a=1');";
        assert!(Script::parse(plain).unwrap().inserts_only());
        for sql in [
            "INSERT INTO public.t VALUES(1,'a;b') ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name, flag=true;",
            r#"INSERT INTO public.t VALUES(DEFAULT) ON CONFLICT ON CONSTRAINT "key" DO UPDATE SET "X"=excluded."X", b=DEFAULT;"#,
            "INSERT INTO public.t DEFAULT VALUES ON CONFLICT(a,b) DO UPDATE SET a=NULL;",
        ] {
            for sheet in [sql.to_string(), format!("{plain}{sql}{plain}")] {
                let script = Script::parse(&sheet).unwrap();
                assert!(!script.inserts_only());
                assert!(script.archive_statements().is_none());
            }
        }
    }

    #[test]
    fn literal_lists_are_bounded_by_the_statement() {
        assert!(supported(
            "INSERT INTO public.t(a,b) VALUES (1,TRUE),\n(2,NULL);\nUPDATE public.t SET a=-3,b=false WHERE a=1 AND b=true;"
        ));
        assert!(supported(
            "UPDATE public.t SET price=price * 1.25, qty=qty-1 WHERE id=1;"
        ));
        for rhs in [
            "qty--1",
            "qty + now()",
            "qty/**/2",
            "qty + 2; COMMIT",
            "qty + 1 + 2",
        ] {
            assert!(!supported(&format!(
                "UPDATE public.t SET qty={rhs} WHERE id=1;"
            )));
        }
        for suffix in [
            " OR id=abs(2);",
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
    fn insert_backup_checks_each_command() {
        let sql = "INSERT INTO public.t(a) VALUES ('; DELETE FROM t');";
        assert!(
            Script::parse(&format!("{sql} {sql}"))
                .unwrap()
                .inserts_only()
        );
        assert!(
            !Script::parse(&format!("{sql} UPDATE public.t SET a=1 WHERE id=1;"))
                .unwrap()
                .inserts_only()
        );
    }

    #[test]
    fn negation_preserves_complete_postgres_terms() {
        assert!(supported(
            "UPDATE public.t SET enabled=TRUE WHERE NOT (id BETWEEN 1 AND 3 OR NOT enabled IS NULL) AND NOT v LIKE 'NOT %';"
        ));
        for condition in [
            "NOT",
            "NOT TRUE",
            "NOT (x=1 OR)",
            "NOT (x=1) OR TRUE",
            "NOT NOT id=2",
            "NOT (x=1); COMMIT",
        ] {
            assert!(!supported(&format!(
                "DELETE FROM public.t WHERE {condition}"
            )));
        }
    }

    #[test]
    fn text_changes_require_literal_patterns_and_an_entire_sheet() {
        assert!(supported(
            "UPDATE public.t SET v=v || 'x;''y' WHERE (v ILIKE 'O''B%' OR v LIKE '%!_%' ESCAPE '!') AND id=1; DELETE FROM public.t WHERE v NOT LIKE 'a%';"
        ));
        for condition in [
            "v LIKE other",
            "v LIKE lower('s')",
            "v ILIKE 'a%' ESCAPE 'ab'",
            "v NOT LIKE 'x' OR TRUE",
            "v LIKE 'x'; COMMIT",
            "v LIKE 'x' --",
        ] {
            assert!(!supported(&format!(
                "DELETE FROM public.t WHERE {condition}"
            )));
        }
        for value in [
            "v || now()",
            "v || 'x' || 'y'",
            "v || (SELECT 1)",
            "v || 'bad\\text'",
        ] {
            assert!(!supported(&format!(
                "UPDATE public.t SET v={value} WHERE id=1"
            )));
        }
    }

    #[test]
    fn predicates_do_not_expand_assignments_or_allow_partial_sheets() {
        assert!(supported(
            "UPDATE public.t SET a=NULL WHERE id IN (1, 3) AND b IS NOT NULL; \
             DELETE FROM public.t WHERE id>=2 AND v NOT IN ('a;b','it''s') AND x IS NULL;"
        ));
        assert!(supported(
            "UPDATE public.t SET x=9 WHERE (id BETWEEN -1 AND 3 OR v IS NOT DISTINCT FROM 'AND;') AND active IS TRUE;"
        ));
        for condition in [
            "id IN ()",
            "id IN (1,)",
            "id IN (SELECT id FROM t)",
            "id NOT IN (1,abs(2))",
            "a IS NOT",
            "a IS NULL OR id=1 OR EXISTS (SELECT 1)",
            "a BETWEEN 0 AND",
            "a BETWEEN 0 AND abs(2)",
            "a IS NOT DISTINCT FROM now()",
            "(a=1 OR b=2",
            "(a=1 OR b=2); COMMIT",
            "a IS TRUE OR TRUE",
            "id<=2; COMMIT",
            "id!=1 AND a > b",
        ] {
            assert!(!supported(&format!(
                "DELETE FROM public.t WHERE {condition}"
            )));
        }
        assert!(!supported("UPDATE public.t SET a>=1 WHERE id IS NULL"));
    }

    #[test]
    fn integer_type_changes_keep_the_whole_sheet_boundary() {
        for ty in ["smallint", "int", "integer", "bigint"] {
            let sql = format!("ALTER TABLE public.events ALTER COLUMN seq TYPE {ty};");
            assert!(Script::parse(&sql).unwrap().changes_schema);
            assert!(Script::parse(&format!("{sql} COMMIT;")).is_none());
        }
        assert!(supported(
            "ALTER TABLE public.events ALTER COLUMN seq SET DATA TYPE BIGINT"
        ));
        for tail in [
            "numeric",
            "public.id",
            "integer USING seq+1",
            "int, DROP COLUMN id",
            "bigint[]",
        ] {
            assert!(!supported(&format!(
                "ALTER TABLE public.events ALTER COLUMN seq TYPE {tail};"
            )));
        }
    }

    #[test]
    fn comment_reset_has_a_separate_execution_range() {
        let create = "CREATE TABLE \"public\".\"reports\" (\n    \"id\" bigint NOT NULL\n);";
        let reset = r#"COMMENT ON SCHEMA "public" IS NULL"#;
        let sheet = format!("{create}\n{reset}");
        let parsed = Script::parse(&sheet).unwrap();
        assert_eq!(parsed.ends, [create.len(), sheet.len()]);
        assert_eq!(parsed.body, sheet);
        assert!(parsed.changes_schema);
        assert!(Script::parse(&format!("{sheet}; DELETE FROM other")).is_none());
        assert!(Script::parse(&sheet.replace("IS NULL", "IS 'other'")).is_none());
    }

    #[test]
    fn quoted_preview_create_preserves_public_schema_boundaries() {
        let create = r#"CREATE TABLE "public"."reports" (
    "id" integer NOT NULL,
    "price" numeric(12,2)
)"#;
        assert!(supported(create));
        for invalid in [
            create.replace("public", "Public"),
            create.replace("reports", "sales.reports"),
            create.replace("price", "Price"),
            create.replace("numeric(12,2)", "numeric(12,2) DEFAULT random()"),
            format!("{create}; SELECT 1"),
        ] {
            assert!(!supported(&invalid), "{invalid}");
        }
    }

    #[test]
    fn mixed_schema_changes_require_a_complete_supported_sheet() {
        let create = "CREATE TABLE public.items(id integer PRIMARY KEY, title text NOT NULL);";
        let add = " ALTER TABLE public.items ADD COLUMN counter INT;";
        let write = " INSERT INTO public.items(id,title) VALUES(1,'a; b');";
        let sheet = format!("{create}{write}{add}");
        let script = Script::parse(&sheet).unwrap();
        assert!(script.changes_schema);
        assert_eq!(
            script.ends,
            [create.len(), create.len() + write.len(), sheet.len()]
        );
        assert!(!Script::parse(write).unwrap().changes_schema);
        assert!(supported(
            "CREATE TABLE public.t (a int,b bigint, PRIMARY KEY (b,a));"
        ));
        assert!(supported(
            "CREATE TABLE public.t (a text,b bigint, PRIMARY KEY (b,a));"
        ));
        assert!(supported(
            "ALTER TABLE public.t DROP COLUMN IF EXISTS obsolete;"
        ));
        assert!(supported(
            "ALTER TABLE public.t RENAME CONSTRAINT t_pkey TO primary_t;"
        ));
        assert!(supported(
            "CREATE TABLE public.t (id UUID NOT NULL CONSTRAINT t_pk PRIMARY KEY, note text);"
        ));
        assert!(supported(
            "CREATE TABLE public.t (id int, tenant bigint, CONSTRAINT t_pk PRIMARY KEY (tenant, id));"
        ));
        assert!(supported(
            "CREATE TABLE public.t (id text CONSTRAINT t_pk PRIMARY KEY);"
        ));
        assert!(!supported(
            "CREATE TABLE public.t (id int, CONSTRAINT t_pk PRIMARY KEY (id) DEFERRABLE);"
        ));
        for drop in [
            "ALTER TABLE public.t DROP CONSTRAINT t_pkey;",
            "ALTER TABLE public.t DROP CONSTRAINT IF EXISTS t_pkey RESTRICT;",
            "ALTER TABLE public.t DROP COLUMN c RESTRICT;",
            "DROP TABLE IF EXISTS public.t RESTRICT;",
        ] {
            assert!(supported(drop), "{drop}");
        }
        let lifecycle = "ALTER TABLE public.t RENAME TO old_t; DROP TABLE IF EXISTS public.old_t;";
        let script = Script::parse(lifecycle).unwrap();
        assert!(script.changes_schema);
        assert_eq!(script.ends.len(), 2);
        let keys = ["a"; 17].join(",");
        assert!(!supported(&format!(
            "CREATE TABLE public.t(a int, PRIMARY KEY ({keys}));"
        )));
        for sql in [
            "CREATE TABLE public.t (a serial);",
            "CREATE TABLE other.t (a integer);",
            "CREATE TABLE public.t (a integer,b integer PRIMARY KEY);",
            "ALTER TABLE public.t ADD COLUMN a text DEFAULT lower('X');",
            "ALTER TABLE public.t DROP COLUMN a CASCADE;",
            "ALTER TABLE public.t DROP CONSTRAINT t_pkey CASCADE;",
            "ALTER TABLE public.t DROP CONSTRAINT IF EXISTS t_pkey CASCADE;",
            "ALTER TABLE public.t DROP CONSTRAINT c, DROP CONSTRAINT d;",
            "ALTER TABLE other.t DROP CONSTRAINT c;",
            "ALTER TABLE public.t DROP CONSTRAINT c RESTRICT; BEGIN;",
            "DROP TABLE public.t CASCADE;",
            "DROP TABLE public.t, public.u;",
            "DROP TABLE other.t;",
            "ALTER TABLE public.t RENAME TO other.u;",
            "CREATE TABLE public.t (a text) INHERITS (base);",
        ] {
            assert!(!supported(&format!("{create}{sql}")));
        }
    }

    #[test]
    fn composite_keys_only_use_supported_members() {
        let create = "CREATE TABLE public.events(id INT, note TEXT, tenant UUID, active BOOLEAN, issued DATE, price DECIMAL(12, 2), code VARCHAR(12), changed TIMESTAMP(3)";
        let key = "CONSTRAINT events_pk PRIMARY KEY (tenant, id)";
        let replace = "ALTER TABLE public.events DROP CONSTRAINT events_pk; ALTER TABLE public.events ADD PRIMARY KEY (id);";
        assert!(supported(&format!("{create}, {key});{replace}")));
        assert!(supported(&format!(
            "{create});ALTER TABLE public.events ADD {key};"
        )));
        for col in ["note", "active", "issued", "price", "code", "changed"] {
            let mixed = key.replace("tenant,", &format!("{col},"));
            assert!(supported(&format!("{create}, {mixed});{replace}")));
            assert!(supported(&format!(
                "{create});ALTER TABLE public.events ADD {mixed};"
            )));
        }
        for col in ["absent", "ID"] {
            let bad = key.replace("tenant,", &format!("{col},"));
            assert!(!supported(&format!("{create}, {bad});")));
            assert!(!supported(&format!(
                "{create});ALTER TABLE public.events ADD {bad};"
            )));
        }
    }

    #[test]
    fn attach_keys_only_to_proven_new_columns() {
        let create = "CREATE TABLE public.events(id INT, tenant bigint, label TEXT);";
        let key = "ALTER TABLE public.events ADD PRIMARY KEY (tenant, id);";
        assert!(supported(&format!("{create}{key}")));
        assert!(!supported(key));
        assert!(supported(&format!(
            "{create}{}",
            key.replace("ADD PRIMARY", "ADD CONSTRAINT custom_pk PRIMARY")
        )));
        for invalid in [
            format!("{create}{key}{key}"),
            format!("-- txn-mode=off\n{create}{key}"),
            format!("{create}ALTER TABLE public.events ADD PRIMARY KEY (id, ID);"),
            format!("{create}ALTER TABLE public.events ADD PRIMARY KEY (label, LABEL);"),
            format!("{create}ALTER TABLE public.events DROP COLUMN tenant;{key}"),
            format!("{}{key}", create.replace("TABLE ", "TABLE IF NOT EXISTS ")),
        ] {
            assert!(!supported(&invalid), "{invalid}");
        }
    }

    #[test]
    fn replace_only_explicit_keys_on_fresh_tables() {
        let drop = "ALTER TABLE public.t DROP CONSTRAINT IF EXISTS OLD_PK RESTRICT;";
        let add = "ALTER TABLE public.t ADD CONSTRAINT new_pk PRIMARY KEY (tenant, id);";
        for create in [
            "CREATE TABLE public.t(id UUID CONSTRAINT old_pk PRIMARY KEY, tenant SMALLINT);",
            "CREATE TABLE public.t(id UUID, tenant SMALLINT, CONSTRAINT old_pk PRIMARY KEY (id));",
            "CREATE TABLE public.t(id UUID, tenant SMALLINT);ALTER TABLE public.t ADD CONSTRAINT old_pk PRIMARY KEY (id);",
        ] {
            assert!(supported(&format!("{create}{drop}{add}")));
            for invalid in [
                format!("{create}{add}"),
                format!("{create}{drop}{add}{add}"),
                format!("{create}{}{add}", drop.replace("OLD_PK", "wrong")),
                format!("{create}{drop}{}", add.replace("tenant", "absent")),
                format!("{create}{drop}ALTER TABLE public.t DROP COLUMN tenant;{add}"),
                format!("-- txn-mode=off\n{create}{drop}{add}"),
            ] {
                assert!(!supported(&invalid), "{invalid}");
            }
        }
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

#[cfg(test)]
mod literal_defaults {
    use super::Script;
    #[test]
    fn table_comments_require_whole_commands() {
        let parsed = Script::parse(
            "COMMENT ON TABLE public.t IS 'O''Brien; text'; COMMENT ON COLUMN public.t.id IS NULL;",
        )
        .unwrap();
        assert!(parsed.changes_schema);
        assert_eq!(parsed.ends.len(), 2);
        for input in [
            "COMMENT ON TABLE public.t IS 'bad",
            "COMMENT ON COLUMN public.t.id IS lower('abc');",
            "COMMENT ON TABLE public.t IS 'ok'; SELECT 1;",
            "COMMENT ON INDEX public.ix IS NULL;",
        ] {
            assert!(Script::parse(input).is_none());
        }
    }
    #[test]
    fn constants_preserve_command_boundaries() {
        let script=Script::parse("CREATE TABLE public.t(a int DEFAULT 12 NOT NULL, active boolean DEFAULT false); ALTER TABLE public.t ADD COLUMN note text DEFAULT 'it''s; ok'; ALTER TABLE public.t ALTER COLUMN a SET DEFAULT 3; ALTER TABLE public.t ALTER COLUMN active DROP DEFAULT;").unwrap();
        assert_eq!(script.ends.len(), 4);
        assert!(Script::parse("ALTER TABLE public.t ADD COLUMN a boolean NOT NULL DEFAULT true; ALTER TABLE public.t ADD COLUMN note text DEFAULT 'O''Brien'::text;").is_some());
        for sql in [
            "now()",
            "1+2",
            "nextval('seq')",
            "false; SELECT 1",
            "'bad\\'quote'",
            "'x'::text[]",
            "'x'::regclass",
        ] {
            assert!(
                Script::parse(&format!(
                    "ALTER TABLE public.t ALTER COLUMN note SET DEFAULT {sql};"
                ))
                .is_none()
            );
        }
    }
}
