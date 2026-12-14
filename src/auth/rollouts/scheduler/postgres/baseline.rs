//! Capture only schemas we can represent completely, before or after a migration.
//! No metadata locks are held while a managed database is being inspected.
use super::{Attempt, Client, Error, json};
use crate::store::schema_history::{Database, Snapshot};
use serde_json::Value;
use std::time::SystemTime;
use tokio_postgres::IsolationLevel;

// Ordinary permanent tables in the standard public schema. Supporting
// additional objects requires both the catalog projection and restore DDL.
const DATABASE: &str = r#"SELECT current_database(),pg_get_userbyid(d.datdba),
    pg_encoding_to_char(d.encoding),d.datcollate,current_setting('search_path'),
    pg_get_userbyid(n.nspowner),obj_description(n.oid,'pg_namespace')
 FROM pg_database d CROSS JOIN pg_namespace n
 WHERE d.datname=current_database() AND n.nspname='public'
   AND pg_encoding_to_char(d.encoding)='UTF8' AND current_setting('standard_conforming_strings')='on'
   AND obj_description(n.oid,'pg_namespace')='standard public schema'
   AND NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('information_schema','public')
       AND nspname !~ '^pg_')
   AND NOT EXISTS (SELECT FROM pg_extension WHERE extname<>'plpgsql')
   AND NOT EXISTS (SELECT FROM pg_proc WHERE pronamespace=n.oid)
   AND NOT EXISTS (SELECT FROM pg_type WHERE typnamespace=n.oid AND typtype<>'c' AND typelem=0)
   AND NOT EXISTS (SELECT FROM pg_collation WHERE collnamespace=n.oid)
   AND NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace=n.oid AND (
       c.relkind NOT IN ('r','i') OR c.relpersistence<>'p' OR c.relispartition OR c.relrowsecurity
       OR c.relforcerowsecurity OR c.relhasrules OR c.relhastriggers OR c.reloptions IS NOT NULL
       OR c.reltablespace<>0 OR obj_description(c.oid,'pg_class') IS NOT NULL
       OR c.relname !~ '^[a-z_][a-z0-9_]*$'
       OR (c.relkind='i' AND NOT EXISTS (SELECT FROM pg_index i JOIN pg_constraint k ON k.conindid=i.indexrelid
          WHERE i.indexrelid=c.oid AND i.indisprimary AND i.indisvalid AND i.indnatts=1
          AND k.contype='p' AND NOT k.condeferrable))))
   AND NOT EXISTS (SELECT FROM pg_constraint WHERE connamespace=n.oid AND (contype NOT IN ('p','n')
       OR (contype='n' AND (connoinherit OR NOT convalidated OR NOT conislocal))))
   AND NOT EXISTS (SELECT FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE c.relnamespace=n.oid)
   AND NOT EXISTS (SELECT FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
       WHERE c.relnamespace=n.oid AND c.relkind='r' AND a.attnum>0 AND (
       a.attisdropped OR a.atthasdef OR a.attidentity<>'' OR a.attname !~ '^[a-z_][a-z0-9_]*$'
       OR a.atttypid NOT IN ('int2'::regtype,'int4'::regtype,'int8'::regtype,'text'::regtype,
          'bool'::regtype,'uuid'::regtype,'date'::regtype,'timestamp'::regtype,'timestamptz'::regtype,
          'varchar'::regtype,'numeric'::regtype)
       OR a.attcollation NOT IN (0,'"default"'::regcollation)
       OR col_description(c.oid,a.attnum) IS NOT NULL))"#;

const TABLES: &str = "SELECT c.relname,pg_get_userbyid(c.relowner),GREATEST(c.reltuples::bigint,0),
    pg_table_size(c.oid),pg_indexes_size(c.oid),c.oid
 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relkind='r'
 ORDER BY c.relname LIMIT 33";
const COLUMNS: &str = "SELECT a.attname,a.attnum,format_type(a.atttypid,a.atttypmod),a.attnotnull,
    i.indexrelid::regclass::text,pg_get_indexdef(i.indexrelid),op.opcname,quote_ident(a.attname),
    nn.conname
 FROM pg_attribute a
 LEFT JOIN pg_constraint nn ON nn.conrelid=a.attrelid AND nn.contype='n' AND nn.conkey[1]=a.attnum
 LEFT JOIN pg_index i ON i.indrelid=a.attrelid AND i.indisprimary AND i.indkey[0]=a.attnum
 LEFT JOIN pg_opclass op ON op.oid=i.indclass[0]
 WHERE a.attrelid=$1 AND a.attnum>0 ORDER BY a.attnum LIMIT 129";

const HEADER: &str = r#"
SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

COMMENT ON SCHEMA "public" IS 'standard public schema';

SET default_tablespace = '';

"#;

pub(super) async fn read(client: &mut Client) -> Result<Option<Snapshot>, Error> {
    let read_at = SystemTime::now();
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    tx.batch_execute("SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'")
        .await?;
    let Some(db) = tx.query_opt(DATABASE, &[]).await? else {
        return Ok(None);
    };
    if db.get::<_, &str>(4) != "\"$user\", public" {
        return Ok(None);
    }
    let mut schema =
        json!({"name":"public","owner":db.get::<_,&str>(5),"comment":db.get::<_,&str>(6)});
    let mut tables = Vec::new();
    let mut dump = HEADER.to_owned();
    let rows = tx.query(TABLES, &[]).await?;
    if rows.len() > 32 {
        return Ok(None);
    }
    for row in rows {
        let mut constraints = String::new();
        let name: &str = row.get(0);
        let owner: &str = row.get(1);
        if owner.contains(['"', '\n', '\r']) {
            return Ok(None);
        }
        let mut table = json!({"name":name,"owner":owner});
        for (idx, key) in [(2, "rowCount"), (3, "dataSize"), (4, "indexSize")] {
            let Some(value) = row.get::<_, Option<i64>>(idx) else {
                return Ok(None);
            };
            if value > 0 {
                table[key] = json!(value.to_string())
            }
        }
        let oid: u32 = row.get(5);
        let columns = tx.query(COLUMNS, &[&oid]).await?;
        if columns.is_empty() || columns.len() > 128 {
            return Ok(None);
        }
        let mut definitions = Vec::new();
        let mut fields = Vec::new();
        for col in columns {
            let field: &str = col.get(0);
            let original: &str = col.get(2);
            // Omni omits the redundant zero scale from numeric(p,0).
            let normalized;
            let ty = if original.starts_with("numeric(")
                && let Some(prefix) = original.strip_suffix(",0)")
            {
                normalized = format!("{prefix})");
                &normalized
            } else {
                original
            };
            let mut value = json!({"name":field,"position":col.get::<_,i16>(1),"type":ty});
            // PostgreSQL 18 catalogs NOT NULL constraints separately. Earlier
            // servers expose only attnotnull, so never synthesize a name.
            let mut constraint = String::new();
            if let Some(nn) = col.get::<_, Option<&str>>(8) {
                value["notNullConstraintName"] = json!(nn);
                let default = format!("{name}_{field}_not_null");
                if default.len() > 63 {
                    return Ok(None);
                }
                if nn != default {
                    constraint = format!(" CONSTRAINT \"{}\"", nn.replace('"', "\"\""));
                }
            }
            let nullable = if col.get::<_, bool>(3) {
                " NOT NULL"
            } else {
                value["nullable"] = json!(true);
                ""
            };
            definitions.push(format!("    \"{field}\" {ty}{constraint}{nullable}"));
            fields.push(value);
            if let Some(index) = col.get::<_, Option<&str>>(4) {
                if !matches!(ty, "smallint" | "integer" | "bigint" | "uuid")
                    || col.get::<_, &str>(7) != field
                    || index.contains(['.', '"'])
                {
                    return Ok(None);
                }
                table["indexes"] = json!([{"name":index,"expressions":[field],"descending":[false],"type":"btree",
                    "unique":true,"primary":true,"definition":format!("{};",col.get::<_,&str>(5)),
                    "isConstraint":true,"opclassNames":[col.get::<_,&str>(6)],"opclassDefaults":[true]}]);
                constraints.push_str(&format!("ALTER TABLE ONLY \"public\".\"{name}\" ADD CONSTRAINT \"{index}\" PRIMARY KEY ({field});\n\n"));
            }
        }
        table["columns"] = Value::Array(fields);
        tables.push(table);
        dump.push_str(&format!("CREATE TABLE \"public\".\"{name}\" (\n{}\n);\n\nALTER TABLE \"public\".\"{name}\" OWNER TO \"{owner}\";\n\n",definitions.join(",\n")));
        dump.push_str(&constraints);
    }
    tx.commit().await?;
    if !tables.is_empty() {
        schema["tables"] = Value::Array(tables);
    }
    let metadata = json!({"name":db.get::<_,&str>(0),"owner":db.get::<_,&str>(1),
        "characterSet":db.get::<_,&str>(2),"collation":db.get::<_,&str>(3),
        "searchPath":db.get::<_,&str>(4),"schemas":[schema]})
    .to_string();
    Ok(Some(Snapshot {
        read_at,
        metadata,
        dump,
    }))
}

impl Attempt {
    pub(super) async fn finish_with_snapshot(
        &self,
        db: &mut Client,
        client: &mut Client,
        history: &str,
        success: bool,
    ) -> Result<(), Error> {
        let target = Database {
            instance: &self.instance,
            name: &self.database,
            project: &self.project,
        };
        // Explicit cancellation only stops the driver. Like Go, finish
        // the failed migration history, but never finalize a reaped attempt.
        if !self.owned(db).await?
            && db
                .query_opt(
                    "SELECT 1 FROM task_run
            WHERE project=$1 AND id=$2 AND replica_id=$3 AND status='CANCELED'",
                    &[&self.project, &self.id, &self.replica],
                )
                .await?
                .is_none()
        {
            return Err(Error::Cancelled);
        }
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_START","databaseSyncStart":{}}),
        )
        .await?;
        let sync = async {
            let snapshot = read(client)
                .await?
                .ok_or_else(|| Error::Other("unsupported migration schema".into()))?;
            target.record(db, &snapshot).await
        }
        .await;
        let mut end = json!({});
        if let Err(err) = &sync {
            end["error"] = json!(err.to_string());
        }
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_END","databaseSyncEnd":end}),
        )
        .await?;
        let status = if success { "DONE" } else { "FAILED" };
        db.execute("UPDATE changelog SET status=$2,sync_history=$3 WHERE resource_id=$1 AND status='PENDING'",
            &[&history, &status, &sync.ok()]).await?;
        Ok(())
    }

    pub(super) async fn baseline(&self, db: &mut Client, snapshot: &Snapshot) -> Result<(), Error> {
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_START","databaseSyncStart":{}}),
        )
        .await?;
        let target = Database {
            instance: &self.instance,
            name: &self.database,
            project: &self.project,
        };
        let mut synced = false;
        let result = async {
            let history = target.record(db, snapshot).await?;
            synced = true;
            if !self.owned(db).await? {
                return Err(Error::Cancelled);
            }
            let payload =
                json!({"gitCommit":option_env!("BYTEBASE_GIT_COMMIT").unwrap_or("unknown")});
            db.execute(
                "INSERT INTO changelog(instance,db_name,status,sync_history,payload)
                VALUES($1,$2,'DONE',$3,$4::text::jsonb)",
                &[
                    &self.instance,
                    &self.database,
                    &history,
                    &payload.to_string(),
                ],
            )
            .await
            .map_err(|err| Error::Other(format!("failed to insert: {}", Error::Database(err))))?;
            Ok::<_, Error>(())
        }
        .await;
        let mut end = json!({});
        if let Err(err) = &result {
            end["error"] = json!(err.to_string());
        }
        self.log(
            db,
            json!({"type":"DATABASE_SYNC_END","databaseSyncEnd":end}),
        )
        .await?;
        match result {
            Ok(()) => Ok(()),
            Err(Error::Cancelled) => Err(Error::Cancelled),
            Err(err) => {
                let context = if synced {
                    "failed to create baseline changelog"
                } else {
                    "failed to sync database schema for baseline"
                };
                Err(Error::Other(format!(
                    "failed to ensure baseline changelog: {context}: {err}"
                )))
            }
        }
    }
}
