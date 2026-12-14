//! Go dispatches grant completion after committing the vote. A failed effect
//! leaves the approved issue open and must never replay the decision.
use super::{Issue, SELECT, issue};
use crate::{
    auth::session_policy::duration,
    store::{
        metadata_json, project_policy,
        request::{Error, RequestDb},
    },
};
use serde_json::{Value, json};

enum Kind {
    Access,
    Role,
}

pub(super) struct Completion {
    kind: Kind,
    from: String,
    data: Value,
}

impl Completion {
    pub(super) fn new(kind: &str, from: String, data: Value) -> Option<Self> {
        let kind = match kind {
            "ACCESS_GRANT" => Kind::Access,
            "ROLE_GRANT" => Kind::Role,
            _ => return None,
        };
        Some(Self { kind, from, data })
    }

    pub(super) async fn complete(
        self,
        db: &RequestDb,
        ws: &str,
        project: &str,
        id: i64,
        email: &str,
    ) -> Option<Issue> {
        match self.kind {
            Kind::Access => activate(db, ws, project, self.data["accessGrantId"].as_str()?).await?,
            Kind::Role => assign(db, ws, project, id, &self.data["roleGrant"]).await?,
        }
        let select = SELECT.replace("FROM issue i", "FROM changed i");
        let rows=db.query(format!("WITH changed AS (
            UPDATE issue SET status='DONE',updated_at=clock_timestamp()
            WHERE project=$1 AND id=$2::bigint AND EXISTS (SELECT 1 FROM project WHERE resource_id=$1 AND workspace=$3)
            RETURNING *) {select}"),
            vec![Box::new(project.to_owned()),Box::new(id),Box::new(ws.to_owned())]).await.ok()?;
        let result = issue(rows.first()?).ok()?;
        let event = json!({"issueUpdate":{"fromStatus":self.from,"toStatus":"DONE"}});
        if db.query_static("INSERT INTO issue_comment(creator,project,issue_id,payload) VALUES($1,$2,$3::bigint,$4::text::jsonb)",
            vec![Box::new(email.to_owned()),Box::new(project.to_owned()),Box::new(id),Box::new(event.to_string())]).await.is_err(){
            eprintln!("failed to append grant status event")
        }
        Some(result)
    }
}

async fn activate(db: &RequestDb, ws: &str, project: &str, id: &str) -> Option<()> {
    if id.is_empty() || id.contains('/') {
        return None;
    }
    let args = || -> crate::store::request::Parameters {
        vec![
            Box::new(project.to_owned()),
            Box::new(ws.to_owned()),
            Box::new(id.to_owned()),
        ]
    };
    let rows = db
        .query_static(
            "SELECT payload::text FROM access_grant WHERE project=$1 AND id=$3
        AND EXISTS (SELECT 1 FROM project WHERE resource_id=$1 AND workspace=$2)",
            args(),
        )
        .await
        .ok()?;
    let raw = rows.first()?.get::<_, &str>(0);
    let payload = metadata_json::decode("bytebase.store.AccessGrantPayload", raw).ok()?;
    let ttl = payload
        .has_field_by_name("requested_duration")
        .then(|| duration(&payload, "requested_duration").1);
    let mut params = args();
    params.push(Box::new(ttl));
    params.push(Box::new(raw.to_owned()));
    db.query_static(
        "UPDATE access_grant SET status='ACTIVE', updated_at=clock_timestamp(),
        expire_time=CASE WHEN $4::bigint IS NULL THEN expire_time
        ELSE clock_timestamp()+($4::bigint / 1000)*interval '1 microsecond' END
        WHERE project=$1 AND id=$3 AND payload=$5::text::jsonb
        AND EXISTS (SELECT 1 FROM project WHERE resource_id=$1 AND workspace=$2) RETURNING id",
        params,
    )
    .await
    .ok()?
    .first()?;
    Some(())
}

async fn assign(db: &RequestDb, ws: &str, project: &str, id: i64, grant: &Value) -> Option<()> {
    let (prefix, email) = grant["user"].as_str()?.split_once('/')?;
    if !matches!(prefix, "users" | "serviceAccounts" | "workloadIdentities") || email.is_empty() {
        return None;
    }
    let rows=db.query_static("SELECT 'users'::text FROM principal WHERE email=$1
        UNION ALL SELECT 'serviceAccounts' FROM service_account WHERE email=$1 AND workspace=$2
        UNION ALL SELECT 'workloadIdentities' FROM workload_identity WHERE email=$1 AND workspace=$2",
        vec![Box::new(email.to_owned()),Box::new(ws.to_owned())]).await.ok()?;
    let [row] = rows.as_slice() else { return None };
    let member = format!("{}/{email}", row.get::<_, &str>(0));
    let grant = grant.clone();
    project_policy::patch_project(
        db,
        ws.to_owned(),
        format!("projects/{project}"),
        move |policy| bind(policy, id, &grant, member),
    )
    .await
    .ok()
}

fn bind(policy: &mut Value, id: i64, grant: &Value, member: String) -> Result<(), Error> {
    let invalid = || Error::Other("invalid role grant policy".into());
    let role = grant["role"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?;
    let mut condition = grant["condition"].clone();
    let bindings = policy
        .as_object_mut()
        .ok_or_else(invalid)?
        .entry("bindings")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(invalid)?;
    for binding in &mut *bindings {
        if binding["role"] == role
            && binding["condition"]["expression"]
                .as_str()
                .unwrap_or_default()
                == condition["expression"].as_str().unwrap_or_default()
        {
            binding
                .as_object_mut()
                .ok_or_else(invalid)?
                .entry("members")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(invalid)?
                .push(json!(member));
            return Ok(());
        }
    }
    condition["description"] = json!(format!("#{id}"));
    bindings.push(json!({"role":role,"members":[member],"condition":condition}));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_patch_keeps_scoped_binding_separate() {
        let mut policy = json!({"bindings":[{"role":"roles/projectViewer","condition":{"expression":"false"},"members":["users/a"]}]});
        let grant = json!({"role":"roles/projectViewer"});
        bind(&mut policy, 42, &grant, "users/b".into()).unwrap();
        bind(&mut policy, 43, &grant, "users/c".into()).unwrap();
        assert_eq!(policy["bindings"][0]["members"], json!(["users/a"]));
        assert_eq!(
            policy["bindings"][1],
            json!({"role":"roles/projectViewer","condition":{"description":"#42"},"members":["users/b","users/c"]})
        );
    }
}
