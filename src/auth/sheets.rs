use super::{
    project_create::ProjectAudit,
    projects::{ResolvedProjects, resource_ids},
    service::AuthService,
    wire::bytebase::v1::{
        BatchCreateSheetsRequest, BatchCreateSheetsResponse, CreateSheetRequest, GetSheetRequest,
        Sheet,
    },
};
use crate::store::request::{Error, RequestDb};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Instant;

pub(super) const CREATE: &str = "/bytebase.v1.SheetService/CreateSheet";
pub(super) const BATCH: &str = "/bytebase.v1.SheetService/BatchCreateSheets";
pub(super) const GET: &str = "/bytebase.v1.SheetService/GetSheet";

fn active_project(id: &str, resolved: &ResolvedProjects) -> Result<(), ConnectError> {
    let row = resolved.rows.iter().find(|p| p.id == id).ok_or_else(|| {
        ConnectError::not_found(format!("project with resource id {id:?} not found"))
    })?;
    if row.deleted {
        return Err(ConnectError::not_found(format!(
            "project with resource id {id:?} had deleted"
        )));
    }
    Ok(())
}

// Project only the fields that the source permits in audit records.
fn metadata(sheet: &Sheet) -> Value {
    json!(Sheet {
        name: sheet.name.clone(),
        content_size: sheet.content_size,
        ..Default::default()
    })
}

fn request_metadata(request: &CreateSheetRequest) -> Value {
    let mut value = json!({});
    if !request.parent.is_empty() {
        value["parent"] = json!(request.parent)
    }
    if let Some(sheet) = request.sheet.as_option() {
        value["sheet"] = metadata(sheet)
    }
    value
}

impl AuthService {
    pub(super) async fn get_sheet(
        &self,
        ctx: RequestContext,
        req: GetSheetRequest,
    ) -> ServiceResult<Sheet> {
        let resolved = self
            .authorize_projects(&ctx, GET, "bb.sheets.get", std::slice::from_ref(&req.name))
            .await?;
        let [id, hash] = resource_ids(&req.name, ["projects", "sheets"])?;
        active_project(id, &resolved)?;
        let hash = hash.to_ascii_lowercase();
        let missing = || ConnectError::not_found("cannot find the sheet");
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(missing());
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let query = "SELECT CASE WHEN $3 THEN content ELSE left(content,2097152) END,
                    octet_length(content)
             FROM sheet_blob JOIN sheet_blob_ref USING (sha256)
             WHERE project=$1 AND sha256=decode($2,'hex')";
        let rows = db
            .query(
                query.into(),
                vec![
                    Box::new(id.to_string()),
                    Box::new(hash.clone()),
                    Box::new(req.raw),
                ],
            )
            .await
            .map_err(|e| ConnectError::internal(format!("failed to get sheet: {e}")))?;
        let row = rows.first().ok_or_else(missing)?;
        Ok(Response::new(Sheet {
            name: format!("projects/{id}/sheets/{hash}"),
            content: row.get::<_, String>(0).into_bytes(),
            content_size: i64::from(row.get::<_, i32>(1)),
            ..Default::default()
        }))
    }
    pub(super) async fn create_sheet(
        &self,
        ctx: RequestContext,
        req: CreateSheetRequest,
    ) -> ServiceResult<Sheet> {
        let parent = req.parent.clone();
        let mut sheets = self.write_sheets(ctx, parent, vec![req], CREATE).await?;
        Ok(Response::new(sheets.remove(0)))
    }
    pub(super) async fn batch_create_sheets(
        &self,
        ctx: RequestContext,
        req: BatchCreateSheetsRequest,
    ) -> ServiceResult<BatchCreateSheetsResponse> {
        let sheets = self
            .write_sheets(ctx, req.parent, req.requests, BATCH)
            .await?;
        Ok(Response::new(BatchCreateSheetsResponse {
            sheets,
            ..Default::default()
        }))
    }
    async fn write_sheets(
        &self,
        ctx: RequestContext,
        parent: String,
        requests: Vec<CreateSheetRequest>,
        method: &'static str,
    ) -> Result<Vec<Sheet>, ConnectError> {
        let started = Instant::now();
        let mut seen = std::collections::HashSet::from([parent.as_str()]);
        let mut names = vec![parent.clone()];
        for req in &requests {
            if seen.insert(req.parent.as_str()) {
                names.push(req.parent.clone())
            }
        }
        let resolved = self
            .authorize_projects(&ctx, method, "bb.sheets.create", &names)
            .await?;
        let request = if method == CREATE {
            request_metadata(&requests[0])
        } else {
            let mut value = json!({"parent":parent});
            if !requests.is_empty() {
                value["requests"] = Value::Array(requests.iter().map(request_metadata).collect())
            }
            value
        };
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let result = insert(db, &resolved, &parent, requests).await;
        let summary = result
            .as_ref()
            .map(|rows| {
                if method == CREATE {
                    metadata(&rows[0])
                } else {
                    json!({"sheets":rows.iter().map(metadata).collect::<Vec<_>>()})
                }
            })
            .map_err(Clone::clone);
        let parents = names
            .iter()
            .map(|name| {
                match name
                    .strip_prefix("projects/")
                    .and_then(|s| s.split('/').next())
                {
                    Some(id) if id != "-" => format!("projects/{id}"),
                    _ => format!("workspaces/{}", resolved.claims.workspace_id),
                }
            })
            .collect::<std::collections::BTreeSet<_>>();
        for target in parents {
            ProjectAudit {
                started,
                method,
                parent: target,
                resource: parent.clone(),
                request: request.clone(),
            }
            .write(
                self,
                &ctx,
                &resolved.user,
                resolved.claims.clone(),
                &summary,
            )
            .await;
        }
        result
    }
}

pub(super) async fn insert(
    db: RequestDb,
    resolved: &ResolvedProjects,
    parent: &str,
    requests: Vec<CreateSheetRequest>,
) -> Result<Vec<Sheet>, ConnectError> {
    if requests.is_empty() {
        return Err(ConnectError::invalid_argument("requests must be set"));
    }
    let [id] = resource_ids(parent, ["projects"])?;
    active_project(id, resolved)?;
    let id = id.to_owned();
    let mut sheets = vec![];
    let mut hashes = vec![];
    let mut contents = vec![];
    for req in requests {
        if !req.parent.is_empty() && req.parent != parent {
            return Err(ConnectError::invalid_argument(format!(
                "Sheet Parent {:?} does not match BatchCreateSheetsRequest.Parent {parent:?}",
                req.parent
            )));
        }
        let content = req
            .sheet
            .ok_or_else(|| ConnectError::invalid_argument("sheet must be set"))?
            .content;
        let hash = Sha256::digest(&content);
        let text = std::str::from_utf8(&content)
            .map_err(|_| ConnectError::invalid_argument("sheet content must be UTF-8"))?;
        contents.push(text.to_string());
        hashes.push(hash.to_vec());
        let hash = axum::body::Bytes::copy_from_slice(&hash);
        sheets.push(Sheet {
            name: format!("{parent}/sheets/{hash:x}"),
            content_size: content.len() as i64,
            content,
            ..Default::default()
        });
    }
    let ws = resolved.claims.workspace_id.clone();
    persist(&db, ws, id, hashes, contents)
        .await
        .map_err(|e| ConnectError::internal(format!("failed to create sheet: {e}")))?;
    Ok(sheets)
}

pub(super) async fn persist(
    db: &RequestDb,
    ws: String,
    id: String,
    hashes: Vec<Vec<u8>>,
    contents: Vec<String>,
) -> Result<(), Error> {
    const ACTIVE: &str =
        "SELECT 1 FROM project WHERE resource_id=$1 AND workspace=$2 AND NOT deleted FOR SHARE";
    const BLOBS: &str = "INSERT INTO sheet_blob(sha256,content)
                   SELECT * FROM unnest($1::bytea[],$2::text[]) ON CONFLICT DO NOTHING";
    const REFS: &str = "INSERT INTO sheet_blob_ref(project,sha256)
                  SELECT $1,unnest($2::bytea[]) ON CONFLICT DO NOTHING";
    db.run(move |client| {
        Box::pin(async move {
            let tx = client.transaction().await?;
            if tx.query_opt(ACTIVE, &[&id, &ws]).await?.is_none() {
                return Err(Error::Other(format!("project {id} is deleted")));
            }
            tx.execute(BLOBS, &[&hashes, &contents])
                .await
                .map_err(|e| {
                    Error::Other(format!("failed to insert sheet blobs: {}", Error::from(e)))
                })?;
            tx.execute(REFS, &[&id, &hashes]).await.map_err(|e| {
                Error::Other(format!(
                    "failed to insert sheet blob refs: {}",
                    Error::from(e)
                ))
            })?;
            tx.commit().await?;
            Ok(())
        })
    })
    .await
}

pub(super) async fn check_refs(
    db: &RequestDb,
    project: &str,
    hashes: Vec<String>,
) -> Result<(), ConnectError> {
    if hashes.is_empty() {
        return Ok(());
    }
    let sql = "SELECT encode(sha256,'hex') FROM sheet_blob_ref WHERE project=$1 AND sha256 IN (SELECT decode(h,'hex') FROM unnest($2::text[]) h WHERE h ~ '^[0-9a-f]{64}$')";
    let rows = db
        .query(
            sql.into(),
            vec![Box::new(project.to_owned()), Box::new(hashes.clone())],
        )
        .await
        .map_err(|e| ConnectError::internal(e.to_string()))?;
    let allowed: std::collections::HashSet<&str> = rows.iter().map(|row| row.get(0)).collect();
    for hash in &hashes {
        if !allowed.contains(hash.as_str()) {
            let name = format!("projects/{}/sheets/{hash}", project);
            return Err(ConnectError::not_found(format!("sheet {name:?} not found")));
        }
    }
    Ok(())
}
