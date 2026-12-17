//! Compute the creation-time release snapshot without a query per file.
use super::{RequestDb, Task, Value, json, resource_ids};
use crate::auth::login_session::timestamp_now;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const RELEASE: &str =
    "SELECT payload::text FROM release WHERE project=$1 AND release_id=$2 AND NOT deleted";
// A live revision takes precedence over deletion history. Otherwise the
// most recent deletion wins, with resource ID as the deterministic tie break.
const REVISIONS: &str = r#"SELECT DISTINCT ON (db_name,version) db_name,version,
 to_char(deleted_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),COALESCE(deleter,'')
 FROM revision WHERE instance=$1 AND db_name=ANY($2) AND version=ANY($3)
 AND payload->>'type'='VERSIONED'
 ORDER BY db_name,version,deleted_at DESC NULLS FIRST,resource_id DESC"#;

enum Revision {
    Applied,
    Deleted(Value),
}

type History = HashMap<String, Revision>;

fn state(versions: &[String], history: Option<&History>, now: &Value) -> Value {
    let mut result = json!({"computeTime":now});
    let mut applied = 0;
    let mut deleted = Vec::new();
    let mut ranges = Vec::new();
    let mut start = None;
    for (i, version) in versions.iter().enumerate() {
        match history.and_then(|entries| entries.get(version)) {
            Some(Revision::Applied) => {
                applied += 1;
                if let Some(first) = start.take() {
                    ranges.push(span(first, i))
                }
            }
            pending => {
                start.get_or_insert(i);
                if let Some(Revision::Deleted(entry)) = pending {
                    deleted.push(entry.clone());
                }
            }
        }
    }
    if let Some(first) = start {
        ranges.push(span(first, versions.len()))
    }
    if applied > 0 {
        result["appliedCount"] = json!(applied)
    }
    if !ranges.is_empty() {
        result["pendingRanges"] = Value::Array(ranges)
    }
    if !deleted.is_empty() {
        result["deletedRevisions"] = Value::Array(deleted)
    }
    result
}

fn span(first: usize, end: usize) -> Value {
    if first == 0 {
        json!({"end":end})
    } else {
        json!({"start":first,"end":end})
    }
}

async fn attach_one(db: &RequestDb, name: &str, tasks: &mut [&mut Task]) -> Option<()> {
    let [project, id] = resource_ids(name, ["projects", "releases"]).ok()?;
    let rows = db
        .query(
            RELEASE.into(),
            vec![Box::new(project.to_owned()), Box::new(id.to_owned())],
        )
        .await
        .ok()?;
    let [row] = rows.as_slice() else { return None };
    let payload: Value = serde_json::from_str(row.get(0)).ok()?;
    if payload["type"] != "VERSIONED" && payload["type"] != 1 {
        return None;
    }
    let versions = payload["files"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|file| file["version"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>();
    let mut targets = BTreeMap::<&str, BTreeSet<&str>>::new();
    for task in tasks.iter() {
        targets
            .entry(&task.instance)
            .or_default()
            .insert(&task.database);
    }
    let mut history = HashMap::new();
    for (instance, databases) in targets {
        if versions.is_empty() {
            break;
        }
        let names = databases.into_iter().map(str::to_owned).collect::<Vec<_>>();
        let rows = db
            .query(
                REVISIONS.into(),
                vec![
                    Box::new(instance.to_owned()),
                    Box::new(names),
                    Box::new(versions.clone()),
                ],
            )
            .await
            .ok()?;
        let mut revisions = HashMap::<String, History>::new();
        for row in rows {
            let version: String = row.get(1);
            let entry = if let Some(raw) = row.get::<_, Option<&str>>(2) {
                let time = super::super::super::stored(
                    "google.protobuf.Timestamp",
                    &json!(raw).to_string(),
                )
                .ok()?;
                let mut entry = json!({"deleteTime":time});
                if !version.is_empty() {
                    entry["version"] = json!(version)
                }
                let actor: &str = row.get(3);
                if !actor.is_empty() {
                    entry["deleter"] = json!(actor)
                }
                Revision::Deleted(entry)
            } else {
                Revision::Applied
            };
            revisions
                .entry(row.get(0))
                .or_default()
                .insert(version, entry);
        }
        history.insert(instance.to_owned(), revisions);
    }
    // Attach only after every instance succeeded, with one time per release.
    let now = json!(timestamp_now());
    for task in tasks {
        let entries = history
            .get(&task.instance)
            .and_then(|r| r.get(&task.database));
        task.payload["releaseState"] = state(&versions, entries, &now);
    }
    Some(())
}

pub(super) async fn attach(db: &RequestDb, tasks: &mut [Task]) {
    let mut groups = BTreeMap::<String, Vec<&mut Task>>::new();
    for task in tasks {
        if let Some(name) = task.payload["release"].as_str() {
            groups.entry(name.to_owned()).or_default().push(task);
        }
    }
    for (name, mut group) in groups {
        // Missing, non-versioned and unreadable releases still create tasks.
        attach_one(db, &name, &mut group).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_files_need_one_range() {
        let versions = (0..500).map(|v| v.to_string()).collect::<Vec<_>>();
        let state = state(&versions, None, &json!("2026-01-01T00:00:00Z"));
        assert_eq!(state["pendingRanges"], json!([{"end":500}]));
        assert!(state.get("appliedCount").is_none());
    }
}
