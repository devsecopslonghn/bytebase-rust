use super::{
    database_target::DatabaseTarget,
    project_create::ProjectAudit,
    projects::resource_ids,
    service::AuthService,
    wire::bytebase::v1::{
        BatchCreateRevisionsRequest, BatchCreateRevisionsResponse, DeleteRevisionRequest,
        GetRevisionRequest, ListRevisionsRequest, ListRevisionsResponse, Revision,
    },
};
use crate::store::pagination::Page;
use buffa_types::google::protobuf::Empty;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use std::{collections::HashSet, fmt::Write, time::Instant};

pub(super) const LIST: &str = "/bytebase.v1.RevisionService/ListRevisions";
pub(super) const GET: &str = "/bytebase.v1.RevisionService/GetRevision";
pub(super) const DELETE: &str = "/bytebase.v1.RevisionService/DeleteRevision";
pub(super) const BATCH: &str = "/bytebase.v1.RevisionService/BatchCreateRevisions";

const READ: &str = r#"SELECT r.resource_id,r.version,r.payload::text,
    to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    r.deleter,to_char(r.deleted_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    FROM revision r JOIN db d ON d.instance=r.instance AND d.name=r.db_name
    JOIN instance i ON i.resource_id=d.instance
    WHERE r.instance=$1 AND r.db_name=$2 AND ($3::text IS NULL OR r.resource_id=$3)
    AND ($4 OR r.deleted_at IS NULL) AND d.project=$7 AND i.workspace=$8
    AND i.project IS NOT DISTINCT FROM $9::text
    ORDER BY r.version DESC,r.resource_id DESC LIMIT $5 OFFSET $6"#;
const REMOVE: &str = "UPDATE revision r SET deleter=$1,deleted_at=now()
    FROM db d JOIN instance i ON i.resource_id=d.instance
    WHERE r.resource_id=$2 AND r.instance=$3 AND r.db_name=$4
    AND d.instance=r.instance AND d.name=r.db_name AND d.project=$5
    AND i.workspace=$6 AND i.project IS NOT DISTINCT FROM $7::text RETURNING r.resource_id";
const INSERT: &str = r#"INSERT INTO revision(instance,db_name,version,payload)
    VALUES ($1,$2,$3,$4::text::jsonb) RETURNING resource_id,version,payload::text,
    to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),deleter,
    to_char(deleted_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#;

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}
fn decode_file(encoded: &str) -> Option<String> {
    let mut bytes = encoded.bytes();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
        } else {
            out.push(b)
        }
    }
    String::from_utf8(out).ok()
}
fn encode_file(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&b) {
            out.push(char::from(b))
        } else {
            write!(out, "%{b:02X}").unwrap()
        }
    }
    out
}
fn render(parent: &str, row: tokio_postgres::Row) -> Result<Revision, ConnectError> {
    let data: Value = serde_json::from_str(row.get(2)).map_err(internal)?;
    let get = |k: &str| data[k].as_str().unwrap_or_default();
    let project = get("project");
    let hash = get("sheetSha256");
    let release = get("release");
    let file = get("file");
    let id: &str = row.get(0);
    let mut value = json!({"name":format!("{parent}/revisions/{id}"),"version":row.get::<_,&str>(1),
        "createTime":row.get::<_,&str>(3),"release":release,"sheetSha256":hash,
        "taskRun":get("taskRun"),"file":file});
    if !project.is_empty() {
        value["sheet"] = json!(format!("projects/{project}/sheets/{hash}"))
    }
    if !file.is_empty() && !release.is_empty() {
        value["file"] = json!(format!("{release}/files/{}", encode_file(file)))
    }
    if matches!(get("type"), "VERSIONED" | "DECLARATIVE") {
        value["type"] = data["type"].clone()
    }
    if let Some(user) = row.get::<_, Option<&str>>(4) {
        value["deleter"] = json!(format!("users/{user}"))
    }
    if let Some(time) = row.get::<_, Option<&str>>(5) {
        value["deleteTime"] = json!(time)
    }
    serde_json::from_value(value).map_err(internal)
}

async fn read(
    target: DatabaseTarget,
    parent: &str,
    key: Option<&str>,
    deleted: bool,
    limit: i32,
    offset: i32,
) -> Result<Vec<Revision>, ConnectError> {
    let rows = target
        .db
        .query(
            READ.into(),
            vec![
                Box::new(target.instance),
                Box::new(target.database),
                Box::new(key.map(str::to_owned)),
                Box::new(deleted),
                Box::new(i64::from(limit)),
                Box::new(i64::from(offset)),
                Box::new(target.project),
                Box::new(target.access.claims.workspace_id),
                Box::new(target.owner),
            ],
        )
        .await
        .map_err(internal)?;
    rows.into_iter().map(|r| render(parent, r)).collect()
}

fn split(name: &str) -> Result<(&str, &str), ConnectError> {
    name.rsplit_once("/revisions/")
        .filter(|(_, id)| !id.is_empty() && !id.contains('/'))
        .ok_or_else(|| ConnectError::invalid_argument(format!("invalid request {name:?}")))
}

impl AuthService {
    pub(super) async fn list_revisions(
        &self,
        ctx: RequestContext,
        req: ListRevisionsRequest,
    ) -> ServiceResult<ListRevisionsResponse> {
        let target = self
            .database_target(&ctx, &req.parent, LIST, "bb.revisions.list", "")
            .await?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut revisions = read(
            target,
            &req.parent,
            None,
            req.show_deleted,
            page.limit + 1,
            page.offset,
        )
        .await?;
        let next_page_token = if revisions.len() > page.limit as usize {
            revisions.pop();
            page.next_token()
        } else {
            String::new()
        };
        Ok(Response::new(ListRevisionsResponse {
            revisions,
            next_page_token,
            ..Default::default()
        }))
    }
    pub(super) async fn get_revision(
        &self,
        ctx: RequestContext,
        req: GetRevisionRequest,
    ) -> ServiceResult<Revision> {
        let (parent, key) = split(&req.name)?;
        let target = self
            .database_target(&ctx, parent, GET, "bb.revisions.get", "")
            .await?;
        let revision = read(target, parent, Some(key), true, 1, 0)
            .await?
            .pop()
            .ok_or_else(|| {
                ConnectError::not_found(format!(
                    "revision {} not found: revision not found: {key}",
                    req.name
                ))
            })?;
        Ok(Response::new(revision))
    }
    pub(super) async fn delete_revision(
        &self,
        ctx: RequestContext,
        req: DeleteRevisionRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let (parent, key) = split(&req.name)?;
        let t = self
            .database_target(&ctx, parent, DELETE, "bb.revisions.delete", "")
            .await?;
        let result =
            t.db.query(
                REMOVE.into(),
                vec![
                    Box::new(t.access.user.email.clone()),
                    Box::new(key.to_owned()),
                    Box::new(t.instance),
                    Box::new(t.database),
                    Box::new(t.project.clone()),
                    Box::new(t.access.claims.workspace_id.clone()),
                    Box::new(t.owner),
                ],
            )
            .await
            .map(|_| Empty::default())
            .map_err(|e| {
                internal(format!(
                    "failed to delete revision {}: failed to exec: {e}",
                    req.name
                ))
            });
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("projects/{}", t.project),
            resource: req.name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &t.access.user, t.access.claims, &result)
        .await;
        result.map(Response::new)
    }
    pub(super) async fn batch_create_revisions(
        &self,
        ctx: RequestContext,
        req: BatchCreateRevisionsRequest,
    ) -> ServiceResult<BatchCreateRevisionsResponse> {
        let started = Instant::now();
        let t = self
            .database_target(&ctx, &req.parent, BATCH, "bb.revisions.create", "")
            .await?;
        let result = create(&t, &req).await;
        ProjectAudit {
            started,
            method: BATCH,
            parent: format!("projects/{}", t.project),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &t.access.user, t.access.claims, &result)
        .await;
        result.map(Response::new)
    }
}

fn validate_version(version: &str) -> Result<(), ConnectError> {
    if version.is_empty() {
        return Err(ConnectError::invalid_argument(
            "failed to parse version \"\": version cannot be empty",
        ));
    }
    if version
        .split('.')
        .any(|p| !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u64>().is_err())
    {
        return Err(ConnectError::invalid_argument(format!(
            "failed to parse version {version:?}: invalid version {version:?}"
        )));
    }
    Ok(())
}
async fn task(t: &DatabaseTarget, name: &str) -> Result<(), ConnectError> {
    let invalid = || ConnectError::invalid_argument(format!("failed to get taskRun from {name:?}"));
    let missing = || ConnectError::not_found(format!("taskRun {name:?} not found"));
    let parts = name.split('/').collect::<Vec<_>>();
    let [
        "projects",
        project,
        "plans",
        plan,
        "rollout",
        "stages",
        stage,
        "tasks",
        task,
        "taskRuns",
        run,
    ] = parts.as_slice()
    else {
        return Err(invalid());
    };
    let plan = plan.parse::<i64>().map_err(|_| invalid())?;
    let task = task.parse::<i64>().map_err(|_| invalid())?;
    let run = run.parse::<i64>().map_err(|_| invalid())?;
    if *project != t.project {
        return Err(missing());
    }
    let environment = if *stage == "-" { "" } else { *stage };
    let sql="SELECT 1 FROM task_run r JOIN task t ON r.project=t.project AND r.task_id=t.id
        WHERE r.project=$1 AND r.id=$2 AND t.id=$3 AND t.plan_id=$4 AND COALESCE(t.environment,'')=$5";
    let rows =
        t.db.query(
            sql.into(),
            vec![
                Box::new(t.project.clone()),
                Box::new(run),
                Box::new(task),
                Box::new(plan),
                Box::new(environment.to_owned()),
            ],
        )
        .await
        .map_err(internal)?;
    if rows.is_empty() {
        return Err(missing());
    }
    Ok(())
}

async fn linked_file(t: &DatabaseTarget, r: &Revision) -> Result<String, ConnectError> {
    let release = &r.release;
    let file = &r.file;
    if release.is_empty() != file.is_empty() {
        return Err(ConnectError::invalid_argument(
            "revision.release and revision.file must be set or unset",
        ));
    }
    if release.is_empty() {
        return Ok(String::new());
    }
    if !file.starts_with(release) {
        return Err(ConnectError::invalid_argument(format!(
            "file {file:?} is not in release {release:?}"
        )));
    }
    let invalid =
        || ConnectError::invalid_argument(format!("failed to get release and file from {file:?}"));
    let missing = || ConnectError::not_found(format!("release {release:?} not found"));
    let (path, encoded) = file.split_once("/files/").ok_or_else(invalid)?;
    let [project, id] = resource_ids(path, ["projects", "releases"]).map_err(|_| invalid())?;
    let file_id = decode_file(encoded).ok_or_else(invalid)?;
    if project != t.project {
        return Err(missing());
    }
    let sql =
        "SELECT payload::text FROM release WHERE project=$1 AND release_id=$2 AND NOT deleted";
    let rows =
        t.db.query(
            sql.into(),
            vec![Box::new(t.project.clone()), Box::new(id.to_owned())],
        )
        .await
        .map_err(internal)?;
    let row = rows.first().ok_or_else(missing)?;
    let data: Value = serde_json::from_str(row.get(0)).map_err(internal)?;
    let entry = data["files"]
        .as_array()
        .and_then(|files| files.iter().find(|f| f["path"] == file_id))
        .ok_or_else(|| {
            ConnectError::invalid_argument(format!(
                "file {file_id:?} not found in release {release:?}"
            ))
        })?;
    let sha = entry["sheetSha256"].as_str().unwrap_or_default();
    if r.sheet != format!("projects/{project}/sheets/{sha}") {
        return Err(ConnectError::invalid_argument(format!(
            "the sheet in file {file_id:?} is different from revision.sheet {:?}",
            r.sheet
        )));
    }
    Ok(file_id)
}

async fn append(
    t: &DatabaseTarget,
    parent: &str,
    r: &Revision,
    hash: String,
) -> Result<Revision, ConnectError> {
    if !r.task_run.is_empty() {
        task(t, &r.task_run).await?
    }
    let kind = json!(r)["type"].clone();
    if kind.is_null() {
        return Err(ConnectError::invalid_argument(
            "revision.type cannot be TYPE_UNSPECIFIED",
        ));
    }
    let file = linked_file(t, r).await?;
    let mut payload = json!({"project":t.project,"sheetSha256":hash,"type":kind});
    for (key, text) in [
        ("taskRun", &r.task_run),
        ("release", &r.release),
        ("file", &file),
    ] {
        if !text.is_empty() {
            payload[key] = json!(text)
        }
    }
    let (instance, database, project, owner, ws, version) = (
        t.instance.clone(),
        t.database.clone(),
        t.project.clone(),
        t.owner.clone(),
        t.access.claims.workspace_id.clone(),
        r.version.clone(),
    );
    let sql = "SELECT 1 FROM db d JOIN instance i ON i.resource_id=d.instance
        WHERE d.instance=$1 AND d.name=$2 AND d.project=$3 AND i.workspace=$4
        AND i.project IS NOT DISTINCT FROM $5::text AND NOT i.deleted FOR UPDATE OF d";
    let row =
        t.db.run(move |client| {
            Box::pin(async move {
                let tx = client.transaction().await?;
                tx.query_one(sql, &[&instance, &database, &project, &ws, &owner])
                    .await?;
                let row = tx
                    .query_one(
                        INSERT,
                        &[&instance, &database, &version, &payload.to_string()],
                    )
                    .await?;
                tx.commit().await?;
                Ok(row)
            })
        })
        .await
        .map_err(|e| {
            internal(format!(
                "failed to create revision: failed to query and scan: {e}"
            ))
        })?;
    render(parent, row)
}

async fn create(
    t: &DatabaseTarget,
    req: &BatchCreateRevisionsRequest,
) -> Result<BatchCreateRevisionsResponse, ConnectError> {
    for item in &req.requests {
        if item.parent != req.parent {
            return Err(ConnectError::invalid_argument(format!(
                "request parent {:?} does not match batch parent {:?}",
                item.parent, req.parent
            )));
        }
    }
    let mut prepared = Vec::new();
    for item in &req.requests {
        let r = item
            .revision
            .as_option()
            .ok_or_else(|| ConnectError::invalid_argument("request.Revision is not set"))?;
        validate_version(&r.version)?;
        let [_, hash] = resource_ids(&r.sheet, ["projects", "sheets"]).map_err(|e| {
            ConnectError::invalid_argument(format!(
                "failed to get sheet from {}: {}",
                r.sheet,
                e.message.unwrap_or_default()
            ))
        })?;
        prepared.push((r, hash.to_lowercase()));
    }
    let hashes: Vec<_> = prepared.iter().map(|(_, hash)| hash.clone()).collect();
    let sql = "SELECT encode(sha256,'hex') FROM sheet_blob_ref WHERE project=$1 AND sha256 IN (SELECT decode(h,'hex') FROM unnest($2::text[]) h WHERE h ~ '^[0-9a-f]{64}$')";
    let rows =
        t.db.query(
            sql.into(),
            vec![Box::new(t.project.clone()), Box::new(hashes)],
        )
        .await
        .map_err(internal)?;
    let allowed: HashSet<&str> = rows.iter().map(|row| row.get(0)).collect();
    for (_, hash) in &prepared {
        if !allowed.contains(hash.as_str()) {
            let name = format!("projects/{}/sheets/{hash}", t.project);
            return Err(ConnectError::not_found(format!("sheet {name:?} not found")));
        }
    }
    // The Go store commits each revision after validating that item's links.
    let mut revisions = Vec::new();
    for (r, hash) in prepared {
        revisions.push(append(t, &req.parent, r, hash).await?);
    }
    Ok(BatchCreateRevisionsResponse {
        revisions,
        ..Default::default()
    })
}
