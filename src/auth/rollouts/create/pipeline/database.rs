//! Translate a create spec into a stored sheet and a DATABASE_CREATE task.
//! Syntax follows the DatabaseCreator implementations pinned by Go's go.mod.
use super::{ConnectError, RequestDb, Task, Value, invalid, json, resource_ids};
use crate::auth::{rollouts::stored, sheets};
use sha2::{Digest, Sha256};

fn field<'a>(cfg: &'a Value, name: &str) -> &'a str {
    cfg[name].as_str().unwrap_or_default()
}

fn identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub(in crate::auth::rollouts) fn statement(
    engine: &str,
    cfg: &Value,
    lower: bool,
    user: &str,
) -> Result<(String, String), ConnectError> {
    let mut name = field(cfg, "database").to_owned();
    let charset = field(cfg, "characterSet");
    let collation = field(cfg, "collation");
    let owner = field(cfg, "owner");
    let cluster = field(cfg, "cluster");
    if matches!(engine, "POSTGRES" | "COCKROACHDB" | "REDSHIFT") && owner.is_empty() {
        let label = match engine {
            "POSTGRES" => "PostgreSQL",
            "REDSHIFT" => "Redshift",
            _ => "CockroachDB",
        };
        return Err(invalid(format!("database owner is required for {label}")));
    }
    if matches!(engine, "MYSQL" | "MARIADB" | "OCEANBASE" | "TIDB" | "HIVE") {
        if charset.is_empty() {
            return Err(invalid(format!("character set missing for {engine}")));
        }
        if collation.is_empty() {
            return Err(invalid(format!("collation missing for {engine}")));
        }
    }
    if matches!(engine, "SNOWFLAKE" | "CLICKHOUSE") {
        let label = if engine == "SNOWFLAKE" {
            "Snowflake"
        } else {
            "ClickHouse"
        };
        if !charset.is_empty() {
            return Err(invalid(format!(
                "{label} does not support character set, but got {charset}"
            )));
        }
        if !collation.is_empty() {
            return Err(invalid(format!(
                "{label} does not support collation, but got {collation}"
            )));
        }
    }
    let sql = match engine {
        "POSTGRES" | "COCKROACHDB" => {
            let db = identifier(&name);
            let suffix = if collation.is_empty() {
                String::new()
            } else {
                format!(" LC_COLLATE {}", identifier(collation))
            };
            format!(
                "CREATE DATABASE {db} ENCODING {}{suffix};\nALTER DATABASE {db} OWNER TO {};",
                identifier(charset),
                identifier(owner)
            )
        }
        "REDSHIFT" if !user.is_empty() && user != owner => format!(
            "CREATE DATABASE {} WITH\n\tOWNER={};",
            identifier(&name),
            identifier(owner)
        ),
        "REDSHIFT" | "MSSQL" => format!("CREATE DATABASE {};", identifier(&name)),
        "MYSQL" | "MARIADB" | "OCEANBASE" | "TIDB" => {
            if lower && engine != "TIDB" {
                name = name.to_lowercase()
            }
            format!(
                "CREATE DATABASE `{}` CHARACTER SET {charset} COLLATE {collation};",
                name.replace('`', "``")
            )
        }
        "STARROCKS" => format!("CREATE DATABASE `{}`;", name.replace('`', "``")),
        "HIVE" | "DORIS" => format!("CREATE DATABASE {name};"),
        "SNOWFLAKE" => {
            name = name.to_uppercase();
            format!("CREATE DATABASE {name};")
        }
        "CLICKHOUSE" => {
            let quote = |s: &str| format!("`{}`", s.replace('\\', "\\\\").replace('`', "\\`"));
            let suffix = if cluster.is_empty() {
                String::new()
            } else {
                format!(" ON CLUSTER {}", quote(cluster))
            };
            format!("CREATE DATABASE {}{suffix};", quote(&name))
        }
        "MONGODB" => {
            let table = field(cfg, "table");
            if table.is_empty() {
                return Err(invalid("collection name is required for MongoDB".into()));
            }
            let table = table
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r");
            format!("db.createCollection(\"{table}\");")
        }
        _ => return Err(invalid(format!("unsupported database type {engine}"))),
    };
    Ok((name, sql))
}

const INSTANCE: &str = "SELECT i.metadata::text,i.environment,p.deleted FROM instance i
 LEFT JOIN project p ON p.resource_id=i.project AND p.workspace=i.workspace
 WHERE i.workspace=$1 AND i.resource_id=$2 AND i.project IS NOT DISTINCT FROM $3";

pub(super) async fn build(
    db: &RequestDb,
    ws: &str,
    project: &str,
    spec: &Value,
    cfg: &Value,
) -> Result<Task, ConnectError> {
    if field(cfg, "database").is_empty() {
        return Err(invalid("database name is required".into()));
    }
    let target = field(cfg, "target");
    let (scope, instance) = if let Ok([p, i]) = resource_ids(target, ["projects", "instances"]) {
        (Some(p.to_owned()), i)
    } else if let Ok([i]) = resource_ids(target, ["instances"]) {
        (None, i)
    } else {
        return Err(invalid(format!(
            "invalid_argument: invalid instance name {target:?}"
        )));
    };
    let rows = db
        .query(
            INSTANCE.into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(instance.to_owned()),
                Box::new(scope.clone()),
            ],
        )
        .await
        .map_err(|_| invalid("internal: failed to get instance".into()))?;
    let row = rows
        .first()
        .ok_or_else(|| invalid(format!("not_found: instance {target:?} not found")))?;
    if let Some(p) = scope
        && row.get::<_, Option<bool>>(2) != Some(false)
    {
        return Err(invalid(format!("not_found: project {p:?} not found")));
    }
    let meta = stored("bytebase.store.Instance", row.get(0))
        .map_err(|_| invalid("internal: failed to get instance".into()))?;
    let engine = meta["engine"].as_str().unwrap_or("ENGINE_UNSPECIFIED");
    if !matches!(
        engine,
        "MYSQL"
            | "MARIADB"
            | "OCEANBASE"
            | "TIDB"
            | "HIVE"
            | "POSTGRES"
            | "COCKROACHDB"
            | "REDSHIFT"
            | "MSSQL"
            | "STARROCKS"
            | "DORIS"
            | "CLICKHOUSE"
            | "SNOWFLAKE"
            | "MONGODB"
    ) {
        return Err(invalid(format!(
            "creating database is not supported for engine {engine}"
        )));
    }
    let admin = meta["dataSources"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|v| v["type"] == "ADMIN")
        .ok_or_else(|| {
            invalid(format!(
                "admin data source not found for instance {instance:?}"
            ))
        })?;
    let lower = meta["mysqlLowerCaseTableNames"]
        .as_i64()
        .unwrap_or_default()
        != 0;
    let (database, sql) = statement(engine, cfg, lower, field(admin, "username"))?;
    let hash = Sha256::digest(sql.as_bytes());
    // Go commits the sheet before opening the rollout transaction.
    sheets::persist(
        db,
        ws.into(),
        project.into(),
        vec![hash.to_vec()],
        vec![sql],
    )
    .await
    .map_err(|e| invalid(format!("failed to create database creation sheet: {e}")))?;
    let mut payload = json!({"sheetSha256":data_encoding::HEXLOWER.encode(&hash)});
    if !field(spec, "id").is_empty() {
        payload["specId"] = spec["id"].clone()
    }
    let env = field(cfg, "environment");
    let env = env.strip_prefix("environments/").unwrap_or(env);
    let environment = if env.is_empty() {
        row.get::<_, Option<String>>(1).unwrap_or_default()
    } else {
        env.to_owned()
    };
    Ok(Task {
        kind: "DATABASE_CREATE",
        instance: instance.into(),
        database,
        environment,
        payload,
    })
}
