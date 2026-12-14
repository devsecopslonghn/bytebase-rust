//! Prior backup for bounded PostgreSQL migration sheets.
use super::{Attempt, Client, Duration, Error, Value, json, oneshot};
use regex::Regex;
use std::sync::LazyLock;

pub(super) enum Plan {
    Disabled,
    Inserts,
    Copy {
        schema: String,
        table: String,
        condition: String,
        end: usize,
        scoped: bool,
    },
}

impl Plan {
    // The caller has already validated the complete execution grammar.
    // Only one canonical statement with a literal predicate can be copied.
    pub(super) fn copy(sheet: &str, scoped: bool) -> Option<Self> {
        static SINGLE: LazyLock<Regex> = LazyLock::new(|| {
            let id = "[a-z_][a-z_0-9]*";
            let value = crate::auth::rollouts::postgres_dml::LITERAL;
            let assignment = format!(r"{id} *= *{value}");
            let predicate = crate::auth::rollouts::postgres_dml::predicate();
            Regex::new(&format!(
                r"(?-u)\A(UPDATE|DELETE FROM) ({id})\.({id})( SET {assignment}(?: *, *{assignment})*)? WHERE ((?i:{predicate}));\z"
            )).unwrap()
        });
        if !sheet.is_ascii() || sheet.contains(['\n', '\r', '\t']) {
            return None;
        }
        let fields = SINGLE.captures(sheet)?;
        if (fields[1] == *"UPDATE") != fields.get(4).is_some()
            || fields[2].len() + fields[3].len() > 46
        {
            return None;
        }
        Some(Self::Copy {
            schema: fields[2].into(),
            table: fields[3].into(),
            condition: fields[5].into(),
            end: sheet.len(),
            scoped,
        })
    }
}

impl Attempt {
    pub(super) async fn backup(
        &self,
        db: &Client,
        client: &Client,
        canceled: &mut oneshot::Receiver<()>,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) -> Result<(), Error> {
        self.log(
            db,
            json!({"type":"PRIOR_BACKUP_START","priorBackupStart":{}}),
        )
        .await?;
        let outcome = tokio::select! {
            biased;
            _ = canceled => {
                let token = client.cancel_token();
                let interrupt = async {
                    if let Some(secure) = tls {token.cancel_query(secure).await}
                    else {token.cancel_query(super::NoTls).await}
                };
                let _ = tokio::time::timeout(Duration::from_secs(3), interrupt).await;
                Err(Error::Cancelled)
            },
            result = self.copy_rows(db,client) => result,
        };
        let detail = match &outcome {
            Ok(data) => json!({"priorBackupDetail":data}),
            Err(error) => json!({"error":error.to_string()}),
        };
        self.log(
            db,
            json!({"type":"PRIOR_BACKUP_END","priorBackupEnd":detail}),
        )
        .await?;
        outcome.map(|_| ())
    }

    async fn copy_rows(&self, db: &Client, client: &Client) -> Result<Value, Error> {
        // The Go generator resolves metadata even for an INSERT-only sheet.
        if db
            .query_opt(
                "SELECT 1 FROM db_schema WHERE instance=$1 AND db_name=$2",
                &[&self.instance, &self.database],
            )
            .await?
            .is_none()
        {
            return Err(Error::Other(format!(
                "failed to transform DML to select: failed to prepare transformation: database metadata for database {:?} not found (database not synced)",
                self.database
            )));
        }
        let Plan::Copy {
            schema,
            table,
            condition,
            end,
            scoped,
        } = &self.prior_backup
        else {
            return Ok(json!({}));
        };
        if !self.owned(db).await? {
            return Err(Error::Cancelled);
        }
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S").to_string();
        let target = format!("_{stamp}_{table}_{schema}");
        let create = format!(
            "CREATE TABLE \"bbdataarchive\".\"{target}\" AS\n  SELECT \"{schema}\".\"{table}\".* FROM {schema}.{table} WHERE {condition};"
        );
        client.batch_execute(&create).await.map_err(|e| {
            Error::Other(format!(
                "failed to execute backup statement {create:?}: {}",
                Error::Database(e)
            ))
        })?;
        let comment = format!(
            "COMMENT ON TABLE \"bbdataarchive\".\"{target}\" IS 'task {}, source table ({schema}, {table})'",
            self.task
        );
        client.batch_execute(&comment).await.map_err(|e| {
            Error::Other(format!(
                "failed to set table comment: {}",
                Error::Database(e)
            ))
        })?;
        let prefix = if *scoped {
            format!("projects/{}/", self.project)
        } else {
            String::new()
        };
        let name = format!(
            "{prefix}instances/{}/databases/{}",
            self.instance, self.database
        );
        Ok(json!({"items":[{
            "sourceTable":{"database":name,"schema":schema,"table":table},
            "targetTable":{"database":name,"schema":"bbdataarchive","table":target},
            "startPosition":{"line":1},"endPosition":{"line":1,"column":end}
        }]}))
    }
}
