//! One release changelog spans per-file transactions. A version only
//! becomes skippable once its independent revision write has committed.
use super::{
    Attempt, Client, Error, Row, Value,
    execute::{Execution, Script},
    json, mysql, oneshot, redis,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use tokio_postgres::Transaction;
use tokio_postgres_rustls::MakeRustlsConnect;

#[derive(Clone, Copy)]
pub(super) enum Engine {
    Postgres,
    Mysql,
    Redis,
}

pub(super) struct Release {
    engine: Engine,
    name: String,
    entries: Vec<Value>,
    files: Vec<File>,
    skipped: HashSet<String>,
}

struct File {
    path: String,
    version: String,
    sha: String,
    script: FileScript,
}

enum FileScript {
    Postgres(Script),
    Mysql(mysql::Script),
    Redis(redis::Script),
}

pub(super) enum Target<'a> {
    Postgres(&'a mut Client, Option<MakeRustlsConnect>),
    Mysql(&'a str),
    Redis(&'a str),
}

impl Release {
    pub(super) fn is_redis(&self) -> bool {
        matches!(self.engine, Engine::Redis)
    }

    pub(super) async fn load(
        tx: &Transaction<'_>,
        row: &Row,
        retries: u32,
        engine: Engine,
    ) -> Option<Self> {
        let mut payload: Value = serde_json::from_str(row.get(17)).ok()?;
        let entries = std::mem::take(payload.get_mut("files")?.as_array_mut()?);
        if !(1..=16).contains(&entries.len()) {
            return None;
        }
        let project: &str = row.get(0);
        // A durable revision wins before any sheet lookup. A retry can
        // outlive archived sheet references from earlier release files.
        let mut versions = Vec::with_capacity(entries.len());
        for file in &entries {
            let version = file["version"].as_str().filter(|v| !v.is_empty())?;
            if versions.contains(&version) {
                return None;
            }
            versions.push(version);
        }
        let skipped = Self::applied(tx, row.get(4), row.get(5), &versions)
            .await
            .ok()?;
        let files = Self::pending(tx, project, &entries, &skipped, retries, engine).await?;
        Some(Self {
            engine,
            name: row.get(16),
            entries,
            files,
            skipped,
        })
    }

    async fn pending(
        db: &impl tokio_postgres::GenericClient,
        project: &str,
        entries: &[Value],
        skipped: &HashSet<String>,
        retries: u32,
        engine: Engine,
    ) -> Option<Vec<File>> {
        let mut pending = Vec::new();
        let mut hashes = Vec::new();
        for entry in entries {
            let version = entry["version"].as_str()?;
            if skipped.contains(version) {
                continue;
            }
            let path = entry["path"].as_str().filter(|v| !v.is_empty())?;
            let sha = entry["sheetSha256"]
                .as_str()
                .filter(|sha| sha.len() == 64 && sha.bytes().all(|c| c.is_ascii_hexdigit()))?;
            pending.push((version, path, sha));
            hashes.push(sha);
        }
        if pending.is_empty() {
            return Some(Vec::new());
        }
        // Fetch each blob once, even when several versions use the same sheet.
        let mut sheets = HashMap::new();
        for sheet in db
            .query(
                "SELECT encode(b.sha256,'hex'),b.content FROM sheet_blob b
            JOIN sheet_blob_ref ref USING(sha256) WHERE ref.project=$1 AND b.sha256 IN
            (SELECT decode(hash,'hex') FROM unnest($2::text[]) AS hash)
            AND octet_length(b.content) BETWEEN 1 AND 8192",
                &[&project, &hashes],
            )
            .await
            .ok()?
        {
            let text: String = sheet.get(1);
            let sha: String = sheet.get(0);
            if data_encoding::HEXLOWER.encode(&Sha256::digest(text.as_bytes())) != sha {
                return None;
            }
            sheets.insert(sha, text);
        }
        let mut files = Vec::new();
        for (version, path, sha) in pending {
            let text = sheets.get(&sha.to_ascii_lowercase())?;
            let script = match engine {
                Engine::Redis => FileScript::Redis(redis::Script::parse(text, false)?),
                Engine::Mysql => FileScript::Mysql(mysql::Script::parse(text)?),
                Engine::Postgres => {
                    let script = Script::parse(text)?;
                    if !script.can_execute(retries) {
                        return None;
                    }
                    FileScript::Postgres(script)
                }
            };
            files.push(File {
                path: path.into(),
                version: version.into(),
                sha: sha.into(),
                script,
            });
        }
        Some(files)
    }

    pub(super) fn supports_mysql(&self, metadata: &str) -> bool {
        Self::supports_files(&self.files, metadata)
    }

    fn supports_files(files: &[File], metadata: &str) -> bool {
        let scripts = files
            .iter()
            .map(|file| match &file.script {
                FileScript::Mysql(script) => Some(script),
                FileScript::Postgres(_) | FileScript::Redis(_) => None,
            })
            .collect::<Option<Vec<_>>>();
        scripts.is_some_and(|scripts| mysql::Script::supports_sequence(metadata, scripts))
    }

    // The preflight catalog read releases the metadata transaction. Keep
    // project references live through the subsequent claim transaction.
    pub(super) async fn still_referenced(
        &self,
        tx: &Transaction<'_>,
        job: &Attempt,
    ) -> Result<bool, Error> {
        if self.current_versions(tx, job).await? != self.skipped {
            return Ok(false);
        }
        if self.files.is_empty() {
            return Ok(true);
        }
        let project = &job.project;
        let hashes: Vec<&str> = self.files.iter().map(|f| f.sha.as_str()).collect();
        let refs = tx
            .query(
                "SELECT 1 FROM unnest($2::text[]) AS hash JOIN sheet_blob_ref ref
            ON ref.sha256=decode(hash,'hex') WHERE ref.project=$1 FOR KEY SHARE OF ref",
                &[project, &hashes],
            )
            .await?;
        Ok(refs.len() == hashes.len())
    }

    async fn record_revision(&self, db: &Client, job: &Attempt, file: &File) -> Result<(), Error> {
        let payload = json!({
            "type": "VERSIONED", "release": self.name, "file": file.path,
            "sheetSha256": file.sha, "taskRun": job.task_run(), "project": job.project
        });
        let written = db.execute(
            "INSERT INTO revision(instance,db_name,version,payload)
             SELECT instance,name,$3,$4::text::jsonb FROM db
             WHERE instance=$1 AND name=$2 AND project=$5 AND NOT deleted FOR UPDATE",
            &[&job.instance, &job.database, &file.version, &payload.to_string(), &job.project],
        ).await.map_err(|err| {
            let version = &file.version;
            let cause = Error::Database(err);
            Error::Other(format!(
                "failed to create revision for version {version}: failed to query and scan: {cause}"
            ))
        })?;
        if written != 1 {
            return Err(Error::Other("release target changed".into()));
        }
        Ok(())
    }

    async fn current_versions(
        &self,
        db: &impl tokio_postgres::GenericClient,
        job: &Attempt,
    ) -> Result<HashSet<String>, Error> {
        let versions: Vec<&str> = self
            .files
            .iter()
            .map(|f| f.version.as_str())
            .chain(self.skipped.iter().map(String::as_str))
            .collect();
        Self::applied(db, &job.instance, &job.database, &versions).await
    }

    async fn applied(
        db: &impl tokio_postgres::GenericClient,
        instance: &str,
        database: &str,
        versions: &[&str],
    ) -> Result<HashSet<String>, Error> {
        let applied: HashSet<String> = db
            .query(
                "SELECT version FROM revision WHERE instance=$1 AND db_name=$2
            AND version=ANY($3) AND deleted_at IS NULL AND payload->>'type'='VERSIONED'",
                &[&instance, &database, &versions],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        Ok(applied)
    }

    pub(super) async fn run(
        &self,
        job: &Attempt,
        db: &mut Client,
        mut target: Target<'_>,
        canceled: &mut oneshot::Receiver<()>,
        history: &str,
    ) -> Result<(), Error> {
        let applied = self.current_versions(db, job).await?;
        let result = async {
            // Reconcile both directions. A revision may have been retired
            // or committed while the worker was claiming this attempt.
            let refreshed;
            let files = if applied == self.skipped {
                &self.files
            } else {
                refreshed = Self::pending(
                    db,
                    &job.project,
                    &self.entries,
                    &applied,
                    job.retries,
                    self.engine,
                )
                .await
                .ok_or_else(|| Error::Other("release sheets unavailable after claim".into()))?;
                if let Target::Mysql(secret) = &target {
                    let backup = mysql::Script::backup_available(db, job).await?;
                    let schema = mysql::Script::snapshot(job, secret, backup).await?;
                    if !Self::supports_files(&refreshed, &schema.metadata) {
                        return Err(Error::Other("release schema changed after claim".into()));
                    }
                }
                &refreshed
            };
            for file in files {
                if !job.owned(db).await? {
                    return Err(Error::Cancelled);
                }
                job.log(
                    db,
                    json!({
                        "type": "RELEASE_FILE_EXECUTE",
                        "releaseFileExecute": {"version": file.version, "filePath": file.path}
                    }),
                )
                .await?;
                let result = match (&file.script, &mut target) {
                    (FileScript::Postgres(script), Target::Postgres(client, tls)) => {
                        Execution {
                            attempt: job,
                            script,
                        }
                        .with_retries(db, client, canceled, tls.clone())
                        .await
                    }
                    (FileScript::Mysql(script), Target::Mysql(secret)) => {
                        match mysql::Script::connect(job, db, secret).await {
                            Ok(session) => script.execute_file(job, db, session, canceled).await,
                            Err(err) => Err(err),
                        }
                    }
                    (FileScript::Redis(script), Target::Redis(secret)) => {
                        script.commands(job, db, secret, canceled).await
                    }
                    _ => return Err(Error::Other("release engine mismatch".into())),
                };
                match result {
                    Ok(()) => self.record_revision(db, job, file).await?,
                    Err(Error::Cancelled) => return Err(Error::Cancelled),
                    Err(err) => {
                        return Err(Error::Other(format!(
                            "failed to execute release file {} (version {}): {err}",
                            file.path, file.version
                        )));
                    }
                }
            }
            Ok(())
        }
        .await;
        match target {
            Target::Postgres(client, _) => {
                job.finish_with_snapshot(db, client, history, result.is_ok())
                    .await?
            }
            Target::Redis(secret) => {
                redis::Script::finish(job, db, secret, history, result.is_ok()).await?
            }
            Target::Mysql(secret) => {
                mysql::Script::finish(job, db, secret, history, result.is_ok()).await?
            }
        }
        result?;
        set_release(db, job, &self.name).await
    }
}

pub(super) async fn set_release(db: &Client, job: &Attempt, name: &str) -> Result<(), Error> {
    if db
        .execute(
            "UPDATE db SET metadata=metadata||jsonb_build_object('release',$3::text)
            WHERE instance=$1 AND name=$2 AND project=$4 AND NOT deleted",
            &[&job.instance, &job.database, &name, &job.project],
        )
        .await?
        != 1
    {
        return Err(Error::Other("release target changed".into()));
    }
    Ok(())
}
