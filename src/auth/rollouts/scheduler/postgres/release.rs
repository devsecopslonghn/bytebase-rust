//! One release changelog spans per-file transactions. A version only
//! becomes skippable once its independent revision write has committed.
use super::{
    Attempt, Client, Error, Row, Value, baseline,
    execute::{Execution, Script},
    json, oneshot,
};
use crate::store::schema_history::Database;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use tokio_postgres::Transaction;
use tokio_postgres_rustls::MakeRustlsConnect;

pub(super) struct Release {
    name: String,
    files: Vec<File>,
}

struct File {
    path: String,
    version: String,
    sha: String,
    script: Script,
}

impl Release {
    pub(super) async fn load(tx: &Transaction<'_>, row: &Row, retries: u32) -> Option<Self> {
        let payload: Value = serde_json::from_str(row.get(17)).ok()?;
        let entries = payload["files"].as_array()?;
        if !(1..=16).contains(&entries.len()) {
            return None;
        }
        let project: &str = row.get(0);
        let hashes: Vec<&str> = entries
            .iter()
            .map(|file| {
                file["sheetSha256"]
                    .as_str()
                    .filter(|sha| sha.len() == 64 && sha.bytes().all(|c| c.is_ascii_hexdigit()))
            })
            .collect::<Option<_>>()?;
        // Fetch each blob once, even when several versions use the same sheet.
        let mut sheets = HashMap::new();
        for sheet in tx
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
        let mut versions = HashSet::new();
        for (entry, sha) in entries.iter().zip(hashes) {
            let path = entry["path"].as_str().filter(|v| !v.is_empty())?;
            let version = entry["version"].as_str().filter(|v| !v.is_empty())?;
            if !versions.insert(version) {
                return None;
            }
            let text = sheets.get(sha)?;
            let script = Script::parse(text)?;
            if !script.can_execute(retries) {
                return None;
            }
            files.push(File {
                path: path.into(),
                version: version.into(),
                sha: sha.into(),
                script,
            });
        }
        Some(Self {
            name: row.get(16),
            files,
        })
    }

    // The preflight catalog read releases the metadata transaction. Keep
    // project references live through the subsequent claim transaction.
    pub(super) async fn still_referenced(
        &self,
        tx: &Transaction<'_>,
        project: &str,
    ) -> Result<bool, Error> {
        let hashes: Vec<&str> = self.files.iter().map(|f| f.sha.as_str()).collect();
        let refs = tx
            .query(
                "SELECT 1 FROM unnest($2::text[]) AS hash JOIN sheet_blob_ref ref
            ON ref.sha256=decode(hash,'hex') WHERE ref.project=$1 FOR KEY SHARE OF ref",
                &[&project, &hashes],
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

    pub(super) async fn run(
        &self,
        job: &Attempt,
        db: &mut Client,
        client: &mut Client,
        canceled: &mut oneshot::Receiver<()>,
        tls: Option<MakeRustlsConnect>,
        history: &str,
    ) -> Result<(), Error> {
        let versions: Vec<&str> = self.files.iter().map(|f| f.version.as_str()).collect();
        let applied: HashSet<String> = db
            .query(
                "SELECT version FROM revision WHERE instance=$1 AND db_name=$2
            AND version=ANY($3) AND deleted_at IS NULL AND payload->>'type'='VERSIONED'",
                &[&job.instance, &job.database, &versions],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        let target = Database {
            instance: &job.instance,
            name: &job.database,
            project: &job.project,
        };
        let result = async {
            for file in &self.files {
                if applied.contains(&file.version) {
                    continue;
                }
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
                let execution = Execution {
                    attempt: job,
                    script: &file.script,
                };
                match execution
                    .with_retries(db, client, canceled, tls.clone())
                    .await
                {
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
        // Explicit cancellation only stops the driver. Like Go, finish
        // the failed release history, but never finalize a reaped attempt.
        if !job.owned(db).await?
            && db
                .query_opt(
                    "SELECT 1 FROM task_run
            WHERE project=$1 AND id=$2 AND replica_id=$3 AND status='CANCELED'",
                    &[&job.project, &job.id, &job.replica],
                )
                .await?
                .is_none()
        {
            return Err(Error::Cancelled);
        }
        job.log(
            db,
            json!({"type":"DATABASE_SYNC_START","databaseSyncStart":{}}),
        )
        .await?;
        let sync = async {
            let snapshot = baseline::read(client)
                .await?
                .ok_or_else(|| Error::Other("unsupported release schema".into()))?;
            target.record(db, &snapshot).await
        }
        .await;
        let mut end = json!({});
        if let Err(err) = &sync {
            end["error"] = json!(err.to_string());
        }
        job.log(
            db,
            json!({"type":"DATABASE_SYNC_END","databaseSyncEnd":end}),
        )
        .await?;
        let status = if result.is_ok() { "DONE" } else { "FAILED" };
        db.execute("UPDATE changelog SET status=$2,sync_history=$3 WHERE resource_id=$1 AND status='PENDING'",
            &[&history,&status,&sync.ok()]).await?;
        result?;
        if db
            .execute(
                "UPDATE db SET metadata=metadata||jsonb_build_object('release',$3::text)
            WHERE instance=$1 AND name=$2 AND project=$4 AND NOT deleted",
                &[&job.instance, &job.database, &self.name, &job.project],
            )
            .await?
            != 1
        {
            return Err(Error::Other("release target changed".into()));
        }
        Ok(())
    }
}
