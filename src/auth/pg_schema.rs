//! Capture only schemas we can represent completely, before or after a migration.
//! No metadata locks are held while a managed database is being inspected.
use crate::store::request::Error;
use crate::store::schema_history::Snapshot;
use serde_json::Value;
use serde_json::json;
use std::time::SystemTime;
use tokio_postgres::Client;
use tokio_postgres::IsolationLevel;

// Ordinary permanent tables in public and generated backup tables. Supporting
// additional objects requires both the catalog projection and restore DDL.
const DATABASE: &str = r#"SELECT current_database(),pg_get_userbyid(d.datdba),
    pg_encoding_to_char(d.encoding),d.datcollate,current_setting('search_path'),
    pg_get_userbyid(n.nspowner),obj_description(n.oid,'pg_namespace'),
    n.nspname,n.oid,to_regnamespace('bbdataarchive') IS NOT NULL
 FROM pg_database d CROSS JOIN pg_namespace n
 WHERE d.datname=current_database() AND n.nspname IN ('public','bbdataarchive')
   AND pg_encoding_to_char(d.encoding)='UTF8' AND current_setting('standard_conforming_strings')='on'
   AND ((n.nspname='public' AND COALESCE(obj_description(n.oid,'pg_namespace'),'standard public schema')='standard public schema')
       OR (n.nspname='bbdataarchive' AND obj_description(n.oid,'pg_namespace') IS NULL))
   AND NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('information_schema','public','bbdataarchive')
       AND nspname !~ '^pg_')
   AND NOT EXISTS (SELECT FROM pg_extension WHERE extname<>'plpgsql')
   AND NOT EXISTS (SELECT FROM pg_proc WHERE pronamespace=n.oid)
   AND NOT EXISTS (SELECT FROM pg_type WHERE typnamespace=n.oid AND typtype<>'c' AND typelem=0)
   AND NOT EXISTS (SELECT FROM pg_collation WHERE collnamespace=n.oid)
   AND NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace=n.oid AND (
       c.relkind NOT IN ('r','i') OR c.relpersistence<>'p' OR c.relispartition OR c.relrowsecurity
       OR c.relforcerowsecurity OR c.relhasrules OR c.reloptions IS NOT NULL
       -- relhastriggers can stay set after the last trigger is dropped.
       -- Only the built-in recheck of a represented deferred key is safe.
       OR (c.relhastriggers AND EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=c.oid
          AND NOT EXISTS (SELECT FROM pg_constraint k WHERE k.oid=t.tgconstraint
              AND k.conrelid=c.oid AND k.conindid=t.tgconstrindid AND k.contype IN ('p','u')
              AND k.condeferrable AND t.tgisinternal AND t.tgenabled='O'
              AND t.tgfoid='pg_catalog.unique_key_recheck'::regproc)))
       OR c.reltablespace<>0 OR (n.nspname='public' AND obj_description(c.oid,'pg_class') IS NOT NULL
         AND (c.relkind<>'r' OR octet_length(obj_description(c.oid,'pg_class'))>1024))
       OR (n.nspname='bbdataarchive' AND (c.relkind<>'r'
         OR c.relname !~ '^_[0-9]{14}_[a-z_][a-z0-9_]*$'
         OR COALESCE(obj_description(c.oid,'pg_class'),'') !~ '^task [0-9]+, source table [(][a-z_][a-z0-9_]*, [a-z_][a-z0-9_]*[)]$'))
       OR c.relname !~ '^[a-z_][a-z0-9_]*$'
       OR (c.relkind='i' AND NOT EXISTS (SELECT FROM pg_index i JOIN pg_am am ON am.oid=c.relam
          LEFT JOIN pg_constraint k ON k.conindid=i.indexrelid
          WHERE i.indexrelid=c.oid AND i.indisvalid AND i.indisready AND i.indislive
          AND i.indnatts=i.indnkeyatts AND i.indnatts BETWEEN 1 AND 16
          AND am.amname='btree' AND i.indexprs IS NULL AND i.indpred IS NULL
          AND NOT i.indisreplident AND NOT i.indisclustered
          AND ((k.contype IN ('p','u') AND k.conrelid=i.indrelid AND k.convalidated
              AND obj_description(k.oid,'pg_constraint') IS NULL)
            OR (NOT i.indisprimary AND k.oid IS NULL))))))
   AND NOT EXISTS (SELECT FROM pg_constraint WHERE connamespace=n.oid AND (contype NOT IN ('p','n','u')
       OR (contype='n' AND (connoinherit OR NOT convalidated OR NOT conislocal))))
   AND NOT EXISTS (SELECT FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE c.relnamespace=n.oid)
   AND NOT EXISTS (SELECT FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
       WHERE c.relnamespace=n.oid AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped AND (
       a.attgenerated<>'' OR a.attidentity<>'' OR a.attname !~ '^[a-z_][a-z0-9_]*$'
       OR a.atttypid NOT IN ('int2'::regtype,'int4'::regtype,'int8'::regtype,'text'::regtype,
          'bool'::regtype,'uuid'::regtype,'date'::regtype,'timestamp'::regtype,'timestamptz'::regtype,
          'varchar'::regtype,'numeric'::regtype)
       OR a.attcollation NOT IN (0,'"default"'::regcollation)
       OR (col_description(c.oid,a.attnum) IS NOT NULL
           AND (n.nspname<>'public' OR octet_length(col_description(c.oid,a.attnum))>1024)))) ORDER BY n.nspname"#;

const TABLES: &str = "SELECT c.relname,pg_get_userbyid(c.relowner),GREATEST(c.reltuples::bigint,0),
    pg_table_size(c.oid),pg_indexes_size(c.oid),c.oid,obj_description(c.oid,'pg_class')
 FROM pg_class c WHERE c.relnamespace=$1 AND c.relkind='r'
 ORDER BY c.relname LIMIT 33";
const COLUMNS: &str = "SELECT a.attname,a.attnum,format_type(a.atttypid,a.atttypmod),a.attnotnull,
    nn.conname,
    a.atthasdef,CASE WHEN octet_length(ad.adbin::text)<=4096 THEN pg_get_expr(ad.adbin,a.attrelid) END,
    a.attrelid,col_description(a.attrelid,a.attnum)
 FROM pg_attribute a
 LEFT JOIN pg_attrdef ad ON ad.adrelid=a.attrelid AND ad.adnum=a.attnum
 LEFT JOIN pg_constraint nn ON nn.conrelid=a.attrelid AND nn.contype='n' AND nn.conkey[1]=a.attnum
 WHERE a.attrelid=ANY($1::oid[]) AND a.attnum>0 AND NOT a.attisdropped
 ORDER BY a.attrelid,a.attnum LIMIT 1025";

// Read index keys in index order. A join against the column query would
// duplicate columns shared by several indexes and lose their key order.
// DATABASE already restricts all indexed columns to supported built-ins
// and default collations. Retain PostgreSQL's default operator class
// for each key position, including constraints backed by text_ops.
const INDEXES: &str = "SELECT c.relname, i.indisprimary, i.indisunique, pg_get_indexdef(c.oid),
    array_agg(a.attname::text ORDER BY k),
    array_agg(op.opcname::text ORDER BY k),
    array_agg(i.indoption[k] ORDER BY k),
    count(*) = i.indnkeyatts AND bool_and(op.opcdefault AND a.attcollation=i.indcollation[k]
        AND quote_ident(a.attname)=a.attname),i.indrelid,
    con.oid IS NOT NULL, COALESCE(con.condeferrable,false), COALESCE(con.condeferred,false)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 LEFT JOIN pg_constraint con ON con.conindid=i.indexrelid AND con.conrelid=i.indrelid
     AND con.contype IN ('p','u')
 CROSS JOIN LATERAL generate_subscripts(i.indkey,1) k
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=i.indkey[k]
 JOIN pg_opclass op ON op.oid=i.indclass[k]
 WHERE c.relnamespace=$1
 GROUP BY c.oid,con.oid,con.condeferrable,con.condeferred,i.indrelid,i.indisprimary,i.indisunique,i.indnkeyatts
 ORDER BY i.indrelid,c.relname LIMIT 1025";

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
    let namespaces = tx.query(DATABASE, &[]).await?;
    let Some(db) = namespaces.iter().find(|r| r.get::<_, &str>(7) == "public") else {
        return Ok(None);
    };
    let backup_available: bool = db.get(9);
    // Never publish a partial projection when an archive object fails preflight.
    if namespaces.len() != 1 + usize::from(backup_available)
        || db.get::<_, &str>(4) != "\"$user\", public"
    {
        return Ok(None);
    }
    let mut schemas = Vec::new();
    let mut dump = HEADER.to_owned();
    if db.get::<_, Option<&str>>(6).is_some() {
        dump.push_str("COMMENT ON SCHEMA \"public\" IS 'standard public schema';\n\n");
    }
    dump.push_str("SET default_tablespace = '';\n\n");
    for ns in &namespaces {
        let name: &str = ns.get(7);
        let mut schema = json!({"name":name,"owner":ns.get::<_,&str>(5)});
        if let Some(comment) = ns.get::<_, Option<&str>>(6) {
            schema["comment"] = json!(comment);
        }
        let Some(tables) = tables(&tx, ns.get(8), name == "bbdataarchive", &mut dump).await? else {
            return Ok(None);
        };
        if !tables.is_empty() {
            schema["tables"] = Value::Array(tables);
        }
        schemas.push(schema);
    }
    tx.commit().await?;
    let metadata = json!({"name":db.get::<_,&str>(0),"owner":db.get::<_,&str>(1),
        "characterSet":db.get::<_,&str>(2),"collation":db.get::<_,&str>(3),
        "searchPath":db.get::<_,&str>(4),"schemas":schemas})
    .to_string();
    Ok(Some(Snapshot {
        read_at,
        backup_available,
        metadata,
        dump,
    }))
}

// Reproduce only simple, server-deparsed constants. Reject a schema with
// an unknown default rather than emitting an incomplete restore statement.
pub(super) fn column_default(ty: &str, expression: &str) -> bool {
    match ty {
        "integer" | "smallint" | "bigint" => expression
            .parse::<i32>()
            .is_ok_and(|n| n >= 0 && n.to_string() == expression),
        "boolean" => matches!(expression, "true" | "false"),
        "text" => expression
            .strip_suffix("::text")
            .and_then(|s| s.strip_prefix('\''))
            .and_then(|s| s.strip_suffix('\''))
            .is_some_and(|s| {
                s.len() <= 512
                    && s.bytes().all(|b| matches!(b, 32..=126) && b != b'\\')
                    && !s.replace("''", "").contains('\'')
            }),
        _ => false,
    }
}

async fn tables(
    tx: &tokio_postgres::Transaction<'_>,
    oid: u32,
    archive: bool,
    dump: &mut String,
) -> Result<Option<Vec<Value>>, Error> {
    let mut tables = Vec::new();
    let rows = tx.query(TABLES, &[&oid]).await?;
    if rows.len() > 32 {
        return Ok(None);
    }
    // Fetch all keys in one catalog round trip for the schema. The
    // archive namespace admits plain tables only.
    let mut by_table = std::collections::HashMap::<u32, Vec<tokio_postgres::Row>>::new();
    if !archive && !rows.is_empty() {
        for index in tx.query(INDEXES, &[&oid]).await? {
            let keys = by_table.entry(index.get(8)).or_default();
            if keys.len() == 32 {
                return Ok(None);
            }
            keys.push(index);
        }
    }
    // Keep one batch live at a time. The extra result beyond 8 * 128
    // makes overflow observable even when the last table is too wide.
    let mut columns_by_table = std::collections::HashMap::<u32, Vec<tokio_postgres::Row>>::new();
    for (position, row) in rows.iter().enumerate() {
        if position % 8 == 0 {
            let ids: Vec<u32> = rows[position..].iter().take(8).map(|r| r.get(5)).collect();
            for column in tx.query(COLUMNS, &[&ids]).await? {
                let fields = columns_by_table.entry(column.get(7)).or_default();
                if fields.len() == 128 {
                    return Ok(None);
                }
                fields.push(column);
            }
        }
        let mut constraints = String::new();
        let name: &str = row.get(0);
        let owner: &str = row.get(1);
        if owner.contains(['"', '\n', '\r']) {
            return Ok(None);
        }
        let mut table = json!({"name":name,"owner":owner});
        if let Some(comment) = row.get::<_, Option<&str>>(6) {
            table["comment"] = json!(comment);
        }
        for (idx, key) in [(2, "rowCount"), (3, "dataSize"), (4, "indexSize")] {
            let Some(value) = row.get::<_, Option<i64>>(idx) else {
                return Ok(None);
            };
            if value > 0 {
                table[key] = json!(value.to_string())
            }
        }
        let oid: u32 = row.get(5);
        let Some(columns) = columns_by_table.remove(&oid) else {
            return Ok(None);
        };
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
            if let Some(comment) = col.get::<_, Option<&str>>(8) {
                value["comment"] = json!(comment);
            }
            let default = if col.get::<_, bool>(5) {
                let Some(expr) = col
                    .get::<_, Option<&str>>(6)
                    .filter(|s| column_default(ty, s))
                else {
                    return Ok(None);
                };
                value["default"] = json!(expr);
                format!(" DEFAULT {expr}")
            } else {
                String::new()
            };
            // PostgreSQL 18 catalogs NOT NULL constraints separately. Earlier
            // servers expose only attnotnull, so never synthesize a name.
            let mut constraint = String::new();
            if let Some(nn) = col.get::<_, Option<&str>>(4) {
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
            definitions.push(format!(
                "    \"{field}\" {ty}{default}{constraint}{nullable}"
            ));
            fields.push(value);
        }
        let mut indexes = Vec::new();
        let mut unique_keys = String::new();
        let mut standalone = String::new();
        for row in by_table.remove(&oid).unwrap_or_default() {
            let index: &str = row.get(0);
            let primary: bool = row.get(1);
            let unique: bool = row.get(2);
            let definition: &str = row.get(3);
            if !row.get::<_, bool>(7) || definition.contains(" NULLS NOT DISTINCT") {
                return Ok(None);
            }
            let fields: Vec<String> = row.get(4);
            let classes: Vec<String> = row.get(5);
            let options: Vec<i16> = row.get(6);
            let mut keys = Vec::new();
            for (field, option) in fields.iter().zip(&options) {
                let suffix = match option {
                    0 => "",
                    1 => " DESC NULLS LAST",
                    2 => " NULLS FIRST",
                    3 => " DESC",
                    _ => return Ok(None),
                };
                keys.push(format!("{field}{suffix}"));
            }
            let mut metadata = json!({"name":index,"expressions":fields,
                "descending":options.iter().map(|v|v & 1 != 0).collect::<Vec<_>>(),
                "type":"btree","definition":format!("{definition};"),
                "opclassNames":classes,"opclassDefaults":vec![true;keys.len()]});
            if unique {
                metadata["unique"] = json!(true);
            }
            let list = keys.join(", ");
            if row.get::<_, bool>(9) {
                if options.iter().any(|option| *option != 0) {
                    return Ok(None);
                }
                metadata["isConstraint"] = json!(true);
                let (ddl, kind) = if primary {
                    metadata["primary"] = json!(true);
                    (&mut constraints, "PRIMARY KEY")
                } else {
                    (&mut unique_keys, "UNIQUE")
                };
                let timing = if row.get::<_, bool>(10) {
                    metadata["deferrable"] = json!(true);
                    if row.get::<_, bool>(11) {
                        metadata["initiallyDeferred"] = json!(true);
                        " DEFERRABLE INITIALLY DEFERRED"
                    } else {
                        " DEFERRABLE"
                    }
                } else {
                    ""
                };
                ddl.push_str(&format!("ALTER TABLE ONLY \"public\".\"{name}\" ADD CONSTRAINT \"{index}\" {kind} ({list}){timing};\n\n"));
            } else {
                let qualifier = if unique { "UNIQUE " } else { "" };
                standalone.push_str(&format!(
                    "CREATE {qualifier}INDEX \"{index}\" ON \"public\".\"{name}\" ({list});\n\n"
                ));
            }
            indexes.push(metadata);
        }
        if !indexes.is_empty() {
            table["indexes"] = Value::Array(indexes);
        }
        table["columns"] = Value::Array(fields);
        if archive {
            tables.push(table);
            continue;
        }
        dump.push_str(&format!("CREATE TABLE \"public\".\"{name}\" (\n{}\n);\n\nALTER TABLE \"public\".\"{name}\" OWNER TO \"{owner}\";\n\n",definitions.join(",\n")));
        crate::auth::database::definition::table_comments(
            dump,
            &table,
            &format!(r#""public"."{name}""#),
        );
        dump.push_str(&constraints);
        dump.push_str(&unique_keys);
        dump.push_str(&standalone);
        tables.push(table);
    }
    Ok(by_table.is_empty().then_some(tables))
}

#[cfg(test)]
mod tests {
    use super::column_default;

    #[test]
    fn preserves_literal_catalog_defaults_only() {
        assert!(column_default("integer", "0"));
        assert!(column_default("boolean", "false"));
        assert!(column_default("text", "'it''s; ready'::text"));
        for expr in [
            "'a' || 'b'::text",
            "'a'::text; SELECT 'b'::text",
            "now()",
            "nextval('seq'::regclass)",
            "NULL",
        ] {
            assert!(!column_default("text", expr));
        }
        assert!(!column_default("integer", "2 + 3"));
        assert!(!column_default("integer", "nextval('seq'::regclass)"));
    }
}
