//! Prior backup for bounded PostgreSQL migration sheets.
use super::{Attempt, Client, Duration, Error, Value, json, oneshot};
use regex::Regex;
use std::sync::LazyLock;

pub(super) enum Plan {
    Disabled,
    Inserts,
    Copy { groups: Vec<Group>, scoped: bool },
}

pub(super) struct Group {
    schema: String,
    table: String,
    delete: bool,
    mixed: bool,
    conditions: Vec<String>,
    start: Value,
    end: Value,
}

impl Plan {
    // Reuse the executor's validated boundaries. A semicolon in a
    // literal must never start a separate copy or change a log range.
    pub(super) fn copy(script: &super::execute::Script, scoped: bool) -> Option<Self> {
        static SINGLE: LazyLock<Regex> = LazyLock::new(|| {
            let id = "[a-z_][a-z_0-9]*";
            let value = crate::auth::rollouts::postgres_dml::LITERAL;
            let assignment = format!(r"{id} *= *{value}");
            let predicate = crate::auth::rollouts::postgres_dml::predicate();
            Regex::new(&format!(
                r"(?-u)\A(UPDATE|DELETE FROM) ({id})\.({id})( SET {assignment}(?: *, *{assignment})*)? WHERE ((?i:{predicate}));\z"
            )).unwrap()
        });
        let mut groups: Vec<Group> = Vec::new();
        let (mut line, mut column) = (1usize, 0usize);
        for raw in script.archive_statements()? {
            let statement = raw.trim_start_matches([' ', '\r', '\n', '\t']);
            if !statement.is_ascii() || statement.contains(['\n', '\r', '\t']) {
                return None;
            }
            let prefix = &raw[..raw.len() - statement.len()];
            for ch in prefix.replace("\r\n", "\n").chars() {
                if matches!(ch, '\r' | '\n') {
                    line += 1;
                    column = 0;
                } else {
                    column += 1;
                }
            }
            let mut start = json!({"line":line});
            if column != 0 {
                start["column"] = json!(column);
            }
            column += statement.len();
            let end = json!({"line":line,"column":column});
            let fields = SINGLE.captures(statement)?;
            let delete = &fields[1] == "DELETE FROM";
            if delete == fields.get(4).is_some() || fields[2].len() + fields[3].len() > 46 {
                return None;
            }
            if let Some(group) = groups
                .iter_mut()
                .find(|g| g.schema == fields[2] && g.table == fields[3])
            {
                group.end = end;
                group.mixed |= group.delete != delete;
                group.conditions.push(fields[5].into());
            } else {
                let suffix = format!("{}_{}", &fields[3], &fields[2]);
                if groups
                    .iter()
                    .any(|g| format!("{}_{}", g.table, g.schema) == suffix)
                {
                    return None;
                }
                groups.push(Group {
                    schema: fields[2].into(),
                    table: fields[3].into(),
                    delete,
                    mixed: false,
                    conditions: vec![fields[5].into()],
                    start,
                    end,
                });
            }
        }
        Some(Self::Copy { groups, scoped })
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
        // Preserve the in-flight operation in the backup event while
        // keeping the terminal task state CANCELED.
        let mut context = String::new();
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
            result = self.copy_rows(db,client,&mut context) => result,
        };
        let detail = match &outcome {
            Ok(data) => json!({"priorBackupDetail":data}),
            Err(Error::Cancelled) => json!({"error":format!("{context}context canceled")}),
            Err(error) => json!({"error":error.to_string()}),
        };
        self.log(
            db,
            json!({"type":"PRIOR_BACKUP_END","priorBackupEnd":detail}),
        )
        .await?;
        outcome.map(|_| ())
    }

    async fn copy_rows(
        &self,
        db: &Client,
        client: &Client,
        context: &mut String,
    ) -> Result<Value, Error> {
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
        let Plan::Copy { groups, scoped } = &self.prior_backup else {
            return Ok(json!({}));
        };
        if let Some(group) = groups.iter().find(|group| group.mixed) {
            return Err(Error::Other(format!(
                "failed to transform DML to select: The statement type is not the same for all statements on the same table \"{}.{}\"",
                group.schema, group.table
            )));
        }
        let prefix = if *scoped {
            format!("projects/{}/", self.project)
        } else {
            String::new()
        };
        let name = format!(
            "{prefix}instances/{}/databases/{}",
            self.instance, self.database
        );
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S").to_string();
        let mut items = Vec::with_capacity(groups.len());
        for group in groups {
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            items.push(
                self.copy_group(client, group, &name, &stamp, context)
                    .await?,
            );
        }
        if !items.is_empty() {
            self.schema_syncs
                .enqueue(
                    &self.workspace,
                    &self.project,
                    self.scoped,
                    &self.instance,
                    &self.database,
                )
                .await;
        }
        Ok(json!({"items":items}))
    }

    async fn copy_group(
        &self,
        client: &Client,
        group: &Group,
        name: &str,
        stamp: &str,
        context: &mut String,
    ) -> Result<Value, Error> {
        let schema = &group.schema;
        let table = &group.table;
        let target = format!("_{stamp}_{table}_{schema}");
        let selects = group
            .conditions
            .iter()
            .map(|condition| {
                format!(
                    "  SELECT \"{schema}\".\"{table}\".* FROM {schema}.{table} WHERE {condition}"
                )
            })
            .collect::<Vec<_>>()
            .join("\n  UNION\n");
        let create = format!("CREATE TABLE \"bbdataarchive\".\"{target}\" AS\n{selects};");
        *context = format!("failed to execute backup statement {create:?}: ");
        client
            .batch_execute(&create)
            .await
            .map_err(|e| Error::Other(format!("{context}{}", Error::Database(e))))?;
        let comment = format!(
            "COMMENT ON TABLE \"bbdataarchive\".\"{target}\" IS 'task {}, source table ({schema}, {table})'",
            self.task
        );
        *context = "failed to set table comment: ".into();
        client
            .batch_execute(&comment)
            .await
            .map_err(|e| Error::Other(format!("{context}{}", Error::Database(e))))?;
        context.clear();
        Ok(json!({
            "sourceTable":{"database":name,"schema":schema,"table":table},
            "targetTable":{"database":name,"schema":"bbdataarchive","table":target},
            "startPosition":group.start,"endPosition":group.end
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{super::execute::Script, Plan};
    #[test]
    fn defer_collisions_and_unclassified_writes() {
        for sql in [
            "DELETE FROM c.a_b WHERE id=1; DELETE FROM b_c.a WHERE id=2;",
            "INSERT INTO public.t(id) VALUES (2); DELETE FROM public.t WHERE id=2;",
            "-- txn-mode=off\nDELETE FROM public.t WHERE id=2;",
        ] {
            assert!(Plan::copy(&Script::parse(sql).unwrap(), false).is_none());
        }
    }
}
