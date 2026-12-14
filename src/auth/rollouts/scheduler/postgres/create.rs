//! DATABASE_CREATE reserves the metadata name before managed DDL.
//! PostgreSQL must execute CREATE DATABASE outside a transaction.
use super::{Attempt, Client, Digest, Error, Row, Sha256, Value, baseline, oneshot, preview};
use crate::auth::rollouts::create::pipeline::database::statement;
use crate::store::schema_history::Database as Projection;

pub(super) struct Database {
    commands: [String; 2],
    environment: Option<String>,
    versions: [String; 3],
}

impl Database {
    pub(super) fn parse(row: &Row) -> Option<Self> {
        let plan: Value = serde_json::from_str(row.get(20)).ok()?;
        let [spec] = plan["specs"].as_array()?.as_slice() else {
            return None;
        };
        if spec["id"].as_str() != row.get::<_, Option<&str>>(22) {
            return None;
        }
        let cfg = &spec["createDatabaseConfig"];
        let instance: &str = row.get(4);
        let project: &str = row.get(0);
        let expected = if row.get::<_, bool>(13) {
            format!("projects/{project}/instances/{instance}")
        } else {
            format!("instances/{instance}")
        };
        if cfg["target"] != expected {
            return None;
        }
        let environment = match cfg["environment"].as_str() {
            None | Some("") => None,
            Some(s) => Some(s.strip_prefix("environments/")?.to_owned()),
        };
        if environment
            .as_deref()
            .or(row.get::<_, Option<&str>>(21))
            .unwrap_or_default()
            != row.get::<_, &str>(6)
        {
            return None;
        }
        let script: &str = row.get(7);
        if Sha256::digest(script.as_bytes())[..] != *row.get::<_, &[u8]>(8) {
            return None;
        }
        let commands = commands(cfg, row.get(5), script)?;
        let versions: Vec<String> = row.get(15);
        let [_, task, _, plan, instance, ..] = versions.as_slice() else {
            return None;
        };
        Some(Self {
            commands,
            environment,
            versions: [instance.clone(), plan.clone(), task.clone()],
        })
    }

    async fn reserve(&self, job: &Attempt, db: &mut Client) -> Result<(), Error> {
        let tx = db.transaction().await?;
        tx.query_opt(
            "SELECT 1 FROM db WHERE instance=$1 AND name=$2 FOR UPDATE",
            &[&job.instance, &job.database],
        )
        .await?;
        // The instance, plan and task must still match the validated sheet.
        let current=tx.query_opt("SELECT 1 FROM instance i JOIN project p ON p.workspace=i.workspace
            JOIN plan pl ON pl.project=p.resource_id JOIN task t ON t.project=p.resource_id AND t.plan_id=pl.id
            JOIN task_run r ON r.project=t.project AND r.task_id=t.id
            WHERE i.resource_id=$1 AND p.resource_id=$2 AND pl.id=$3 AND t.id=$4
              AND r.id=$5 AND r.replica_id=$6 AND r.status='RUNNING'
              AND i.xmin::text=$7 AND pl.xmin::text=$8 AND t.xmin::text=$9
              AND NOT p.deleted AND NOT i.deleted AND NOT pl.deleted
              AND (i.project IS NULL OR i.project=p.resource_id)
            FOR SHARE OF i,pl,t,p,r",
            &[&job.instance,&job.project,&job.plan,&job.task,&job.id,&job.replica,
              &self.versions[0],&self.versions[1],&self.versions[2]]).await?;
        if current.is_none() {
            return Err(Error::Other("database creation inputs changed".into()));
        }
        let stored = tx
            .execute(
                "INSERT INTO db(instance,project,environment,name,deleted,metadata)
            VALUES ($1,$2,$3,$4,false,'{}') ON CONFLICT(instance,name) DO UPDATE
            SET environment=excluded.environment,metadata=excluded.metadata
            WHERE db.project=excluded.project",
                &[
                    &job.instance,
                    &job.project,
                    &self.environment,
                    &job.database,
                ],
            )
            .await?;
        if stored != 1 {
            return Err(Error::Other(if job.scoped {
                format!(
                    "database on project instance must belong to project {}",
                    job.project
                )
            } else {
                "a database with this name already belongs to another project on this instance"
                    .into()
            }));
        }
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn run(
        &self,
        job: &Attempt,
        db: &mut Client,
        secret: &str,
        mut cancel: oneshot::Receiver<()>,
    ) -> Result<(), Error> {
        self.reserve(job, db).await?;
        let (client, tls) = job.connect_target(secret).await?;
        // The pinned driver skips both DDL commands if the database is
        // already present, including after a partial owner-change failure.
        if !job.owned(db).await? {
            return Err(Error::Cancelled);
        }
        let existing = client
            .query_opt(
                "SELECT 1 FROM pg_catalog.pg_database WHERE datname=$1",
                &[&job.database],
            )
            .await?
            .is_some();
        if !existing {
            for sql in &self.commands {
                if !job.owned(db).await? {
                    return Err(Error::Cancelled);
                }
                tokio::select! {
                    biased;
                    _=&mut cancel=>{
                        let token=client.cancel_token();
                        let _=tokio::time::timeout(std::time::Duration::from_secs(5),async{
                            if let Some(tls)=tls.clone(){token.cancel_query(tls).await}
                            else{token.cancel_query(tokio_postgres::NoTls).await}
                        }).await;
                        return Err(Error::Cancelled)
                    }
                    result=client.batch_execute(sql)=>result?,
                }
            }
        }
        drop(client);
        // A failed best-effort projection cannot undo a committed database.
        let sync = async {
            let mut managed = preview::source_client(
                &job.source,
                secret,
                Some(&job.database),
                "bytebase-create-sync",
            )
            .await
            .ok()?;
            let snapshot = baseline::read(&mut managed).await.ok()??;
            Projection {
                instance: &job.instance,
                name: &job.database,
                project: &job.project,
            }
            .project(db, &snapshot)
            .await
            .ok()
        };
        if !matches!(
            tokio::time::timeout(std::time::Duration::from_secs(15), sync).await,
            Ok(Some(()))
        ) {
            job.schema_syncs
                .enqueue(
                    &job.workspace,
                    &job.project,
                    job.scoped,
                    &job.instance,
                    &job.database,
                )
                .await;
        }
        Ok(())
    }
}

fn commands(cfg: &Value, name: &str, script: &str) -> Option<[String; 2]> {
    let identifier = |s: &str| !s.is_empty() && s.len() <= 63 && !s.chars().any(char::is_control);
    if !identifier(name)
        || !identifier(cfg["owner"].as_str()?)
        || !cfg["characterSet"].as_str()?.eq_ignore_ascii_case("UTF8")
        || cfg["collation"].as_str().is_some_and(|s| !s.is_empty())
    {
        return None;
    }
    let (db, expected) = statement("POSTGRES", cfg, false, "").ok()?;
    if db != name || script != expected {
        return None;
    }
    // Control characters were excluded from both quoted identifiers.
    let (first, second) = expected.split_once('\n')?;
    Some([first.into(), second.into()])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_reconstructed_postgres_database_sheets_are_admitted() {
        let cfg =
            serde_json::json!({"database":"Sales\"DB","owner":"db owner","characterSet":"UTF8"});
        let (db, sql) = statement("POSTGRES", &cfg, false, "").unwrap();
        let commands_ok = commands(&cfg, &db, &sql).unwrap();
        assert_eq!(commands_ok.join("\n"), sql);
        assert!(commands(&cfg, "different", &sql).is_none());
        assert!(commands(&cfg, &db, &format!("{sql} SELECT 1;")).is_none());
        let bad = serde_json::json!({"database":"a\nb","owner":"user","characterSet":"UTF8"});
        assert!(commands(&bad, "a\nb", &sql).is_none());
    }
}
