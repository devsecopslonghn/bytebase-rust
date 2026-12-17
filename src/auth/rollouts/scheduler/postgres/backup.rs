//! Prior backup for bounded PostgreSQL migration sheets.
use super::{Attempt, Client, Duration, Error, Value, json, oneshot};
use crate::auth::rollouts::postgres_dml::{
    IDENTIFIER, advance, assigned_value, identifier, predicate,
};
use regex::Regex;
use std::sync::LazyLock;

pub(super) enum Plan {
    Disabled,
    NoRows,
    MysqlUnsupportedUpsert,
    MysqlRows { groups: Vec<MysqlGroup> },
    Copy { groups: Vec<Group>, scoped: bool },
}

pub(super) struct MysqlGroup {
    pub table: String,
    pub delete: bool,
    pub mixed: bool,
    pub keys: Vec<i64>,
    pub statements: Vec<usize>,
    pub start: (u64, u64),
    pub end: (u64, u64),
}

pub(super) struct Group {
    schema: String,
    table: String,
    delete: bool,
    mixed: bool,
    sources: Vec<(String, String)>,
    start: Value,
    end: Value,
}

impl Plan {
    // Reuse the executor's validated boundaries. A semicolon in a
    // literal must never start a separate copy or change a log range.
    pub(super) fn copy(script: &super::execute::Script, scoped: bool) -> Option<Self> {
        static SINGLE: LazyLock<Regex> = LazyLock::new(|| {
            // Relation names also appear in generated archive names and comments.
            // Only accept simple names there, even when quoted.
            let relation = r#"(?:[a-z_][a-z_0-9]*|"[a-z_][a-z_0-9]*")"#;
            let value = assigned_value(IDENTIFIER);
            let assignment = format!(r"{IDENTIFIER}\s*=\s*{value}");
            let predicate = predicate();
            Regex::new(&format!(
                r"(?i-u)\A(UPDATE|DELETE\s+FROM)\s+({relation})\.({relation})(\s+SET\s+{assignment}(?:\s*,\s*{assignment})*)?\s+WHERE\s+({predicate});\z"
            )).unwrap()
        });
        let mut groups: Vec<Group> = Vec::new();
        let mut position = (1, 0);
        for raw in script.archive_statements()? {
            let statement = raw.trim_ascii_start();
            let (line, column) = advance(position, &raw[..raw.len() - statement.len()]);
            let mut start = json!({"line":line});
            if column != 0 {
                start["column"] = json!(column);
            }
            position = advance((line, column), statement);
            let end = json!({"line":position.0,"column":position.1});
            let fields = SINGLE.captures(statement)?;
            let delete = !fields[1].eq_ignore_ascii_case("UPDATE");
            let schema = identifier(&fields[2]);
            let table = identifier(&fields[3]);
            let source = (
                format!("{}.{}", &fields[2], &fields[3]),
                fields[5].to_owned(),
            );
            if delete == fields.get(4).is_some() || schema.len() + table.len() > 46 {
                return None;
            }
            if let Some(group) = groups
                .iter_mut()
                .find(|g| g.schema == schema && g.table == table)
            {
                group.end = end;
                group.mixed |= group.delete != delete;
                group.sources.push(source);
            } else {
                let suffix = format!("{table}_{schema}");
                if groups
                    .iter()
                    .any(|g| format!("{}_{}", g.table, g.schema) == suffix)
                {
                    return None;
                }
                groups.push(Group {
                    schema,
                    table,
                    delete,
                    mixed: false,
                    sources: vec![source],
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
                let interrupt = super::cancel_target(client.cancel_token(), tls);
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
        self.enter_tenant(client, true).await?;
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
            .sources
            .iter()
            .map(|(relation, condition)| {
                format!("  SELECT \"{schema}\".\"{table}\".* FROM {relation} WHERE {condition}")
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
    fn preserve_relation_spelling_for_each_copy() {
        let sql = "UPDATE Public.\"Mix\" SET a='梨' WHERE id=1; update public.\"Mix\" SET a=2 WHERE id=3;";
        let Plan::Copy { groups, .. } = Plan::copy(&Script::parse(sql).unwrap(), false).unwrap()
        else {
            panic!()
        };
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].table, "Mix");
        assert_eq!(groups[0].schema, "public");
        assert_eq!(groups[0].sources[0].0, "Public.\"Mix\"");
        assert_eq!(groups[0].sources[1].0, "public.\"Mix\"");
        assert_eq!(groups[0].end["column"], sql.chars().count());
    }
    #[test]
    fn defer_collisions_and_unclassified_writes() {
        for sql in [
            "DELETE FROM public.\"a'b\" WHERE id=1;",
            "DELETE FROM c.a_b WHERE id=1; DELETE FROM b_c.a WHERE id=2;",
            "INSERT INTO public.t(id) VALUES (2); DELETE FROM public.t WHERE id=2;",
            "-- txn-mode=off\nDELETE FROM public.t WHERE id=2;",
        ] {
            assert!(Plan::copy(&Script::parse(sql).unwrap(), false).is_none());
        }
    }
}
