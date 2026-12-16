//! Read only server-observed fields. Never round-trip connection secrets
//! through the metadata patch.
use super::preview;
use connectrpc::ConnectError;
use serde_json::{Value, json};
use tokio_postgres::Client;

pub(super) struct Catalog {
    pub metadata: Value,
    pub names: Vec<String>,
}

async fn read(client: &Client, neon: bool) -> Result<Catalog, ConnectError> {
    let failure = |_| ConnectError::unknown("failed to sync PostgreSQL instance");
    let num: i32 = client
        .query_one("SELECT current_setting('server_version_num')::integer", &[])
        .await
        .map_err(failure)?
        .get(0);
    let mut metadata = json!({"version":format!("{}.{}.{}", num/10000, num/100%100, num%100)});
    let rows = client
        .query(
            "SELECT rolname, rolsuper, NOT rolinherit, rolcreaterole, rolcreatedb,
        NOT rolcanlogin, rolreplication, CASE WHEN isfinite(rolvaliduntil) THEN rolvaliduntil END,
        rolbypassrls, CASE WHEN NOT isfinite(rolvaliduntil) THEN rolvaliduntil::text END FROM pg_catalog.pg_roles WHERE rolname !~ '^(pg_|alloydb)' ORDER BY rolname",
            &[],
        )
        .await
        .map_err(failure)?;
    let mut roles = Vec::new();
    for row in rows {
        let mut attributes = Vec::new();
        for (i, label) in [
            "Superuser",
            "No inheritance",
            "Create role",
            "Create DB",
            "Cannot login",
            "Replication",
        ]
        .iter()
        .enumerate()
        {
            if row.get::<_, bool>(i + 1) {
                attributes.push((*label).to_owned());
            }
        }
        // The Go driver scans timestamptz into a local time and formats
        // it using RFC3339Nano, trimming fractional trailing zeros.
        let until = row
            .get::<_, Option<std::time::SystemTime>>(7)
            .map(|stamp| {
                let local = chrono::DateTime::<chrono::Local>::from(stamp);
                let fraction = format!("{:09}", local.timestamp_subsec_nanos());
                let fraction = fraction.trim_end_matches('0');
                let dot = if fraction.is_empty() { "" } else { "." };
                let zone = if local.offset().local_minus_utc() == 0 {
                    "Z".to_owned()
                } else {
                    local.format("%:z").to_string()
                };
                format!("{}{dot}{fraction}{zone}", local.format("%Y-%m-%dT%H:%M:%S"))
            })
            .or_else(|| row.get::<_, Option<String>>(9));
        if let Some(until) = until {
            attributes.push(format!("Password valid until {until}"));
        }
        if row.get::<_, bool>(8) {
            attributes.push("Bypass RLS+".into());
        }
        roles.push(json!({"name":row.get::<_,&str>(0),"attribute":attributes.join(" ")}));
    }
    if !roles.is_empty() {
        metadata["roles"] = Value::Array(roles);
    }
    let mut names = preview::databases(client).await?;
    if neon {
        names.retain(|s| s != "postgres");
    }
    Ok(Catalog { metadata, names })
}

pub(super) async fn discover(
    meta: &Value,
    secret: &str,
    instance: &str,
) -> Result<Catalog, ConnectError> {
    if meta["engine"] == "REDIS" {
        return super::redis::discover(preview::admin_source(meta, instance)?, secret, instance)
            .await;
    }
    if matches!(meta["engine"].as_str(), Some("MYSQL" | "MARIADB")) {
        return super::mysql::discover(
            meta["engine"] == "MARIADB",
            preview::admin_source(meta, instance)?,
            secret,
        )
        .await;
    }
    let client = preview::sync_client(meta, secret, instance, None).await?;
    read(&client, meta["vendor"] == "NEON").await
}
