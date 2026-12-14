mod check;
use super::{
    project_create::ProjectAudit,
    projects::{ResolvedProjects, resource_ids},
    service::AuthService,
    sheets,
    wire::bytebase::v1::{
        CreateReleaseRequest, CreateSheetRequest, DeleteReleaseRequest, GetReleaseRequest,
        ListReleaseCategoriesRequest, ListReleaseCategoriesResponse, ListReleasesRequest,
        ListReleasesResponse, Release, Sheet, UndeleteReleaseRequest, UpdateReleaseRequest,
    },
};
use crate::store::{pagination::Page, release_filter, request::RequestDb};
use buffa_types::google::protobuf::Empty;
pub(super) use check::CHECK;
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Instant;

pub(super) const GET: &str = "/bytebase.v1.ReleaseService/GetRelease";
pub(super) const LIST: &str = "/bytebase.v1.ReleaseService/ListReleases";
pub(super) const CATEGORIES: &str = "/bytebase.v1.ReleaseService/ListReleaseCategories";
pub(super) const DELETE: &str = "/bytebase.v1.ReleaseService/DeleteRelease";
pub(super) const UNDELETE: &str = "/bytebase.v1.ReleaseService/UndeleteRelease";
pub(super) const UPDATE: &str = "/bytebase.v1.ReleaseService/UpdateRelease";

const FIELDS: &str = r#"release_id,creator,category,deleted,payload::text,
to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#;

fn internal(e: impl std::fmt::Display) -> ConnectError {
    ConnectError::internal(e.to_string())
}
fn render(project: &str, row: tokio_postgres::Row) -> Result<Release, ConnectError> {
    let mut data: Value = serde_json::from_str(row.get(4)).map_err(internal)?;
    data["name"] = json!(format!(
        "projects/{project}/releases/{}",
        row.get::<_, &str>(0)
    ));
    data["creator"] = json!(format!("users/{}", row.get::<_, &str>(1)));
    data["category"] = json!(row.get::<_, &str>(2));
    data["state"] = json!(if row.get(3) { "DELETED" } else { "ACTIVE" });
    data["createTime"] = json!(row.get::<_, &str>(5));
    if let Some(files) = data["files"].as_array_mut() {
        for file in files {
            let hash = file["sheetSha256"].as_str().unwrap_or_default();
            file["sheet"] = json!(format!("projects/{project}/sheets/{hash}"))
        }
    }
    serde_json::from_value(data).map_err(internal)
}
fn missing(project: &str, id: &str) -> ConnectError {
    ConnectError::not_found(format!("release {id} not found in project {project}"))
}
async fn find(
    db: &RequestDb,
    project: &str,
    id: &str,
    show_deleted: bool,
) -> Result<tokio_postgres::Row, ConnectError> {
    let sql = format!(
        "SELECT {FIELDS} FROM release WHERE project=$1 AND release_id=$2 AND ($3 OR NOT deleted)"
    );
    let mut rows = db
        .query(
            sql,
            vec![
                Box::new(project.to_owned()),
                Box::new(id.to_owned()),
                Box::new(show_deleted),
            ],
        )
        .await
        .map_err(internal)?;
    if rows.len() > 1 {
        return Err(internal(format!(
            "failed to get release: found {} releases, expect 1",
            rows.len()
        )));
    }
    rows.pop().ok_or_else(|| missing(project, id))
}

async fn set_deleted(
    db: &RequestDb,
    project: &str,
    id: &str,
    deleted: bool,
) -> Result<Release, ConnectError> {
    // release_id is indexed but not unique across trains.
    find(db, project, id, !deleted).await?;
    let sql = format!(
        "UPDATE release SET deleted=$3 WHERE project=$1 AND release_id=$2 AND (NOT deleted OR NOT $3) RETURNING {FIELDS}"
    );
    let row = db
        .query(
            sql,
            vec![
                Box::new(project.to_owned()),
                Box::new(id.to_owned()),
                Box::new(deleted),
            ],
        )
        .await
        .map_err(internal)?
        .pop()
        .ok_or_else(|| missing(project, id))?;
    render(project, row)
}

impl AuthService {
    pub(super) async fn list_releases(
        &self,
        ctx: RequestContext,
        req: ListReleasesRequest,
    ) -> ServiceResult<ListReleasesResponse> {
        self.authorize_projects(
            &ctx,
            LIST,
            "bb.releases.list",
            std::slice::from_ref(&req.parent),
        )
        .await?;
        if req.page_size < 0 {
            return Err(ConnectError::invalid_argument(format!(
                "page size must be non-negative: {}",
                req.page_size
            )));
        }
        let [project] = resource_ids(&req.parent, ["projects"])?;
        let page = Page::parse(req.page_size, &req.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let category = release_filter::category(&req.filter)
            .map_err(|e| ConnectError::invalid_argument(format!("invalid filter: {e}")))?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let sql = format!(
            "SELECT {FIELDS} FROM release WHERE project=$1 AND ($2 OR NOT deleted) AND ($3='' OR category=$3) ORDER BY created_at DESC,train DESC,iteration DESC LIMIT $4 OFFSET $5"
        );
        let mut rows = db
            .query(
                sql,
                vec![
                    Box::new(project.to_owned()),
                    Box::new(req.show_deleted),
                    Box::new(category),
                    Box::new(i64::from(page.limit + 1)),
                    Box::new(i64::from(page.offset)),
                ],
            )
            .await
            .map_err(internal)?;
        let next_page_token = if rows.len() > page.limit as usize {
            rows.pop();
            page.next_token()
        } else {
            String::new()
        };
        let releases = rows
            .into_iter()
            .map(|r| render(project, r))
            .collect::<Result<_, _>>()?;
        Ok(Response::new(ListReleasesResponse {
            releases,
            next_page_token,
            ..Default::default()
        }))
    }
    pub(super) async fn list_release_categories(
        &self,
        ctx: RequestContext,
        req: ListReleaseCategoriesRequest,
    ) -> ServiceResult<ListReleaseCategoriesResponse> {
        self.authorize_projects(
            &ctx,
            CATEGORIES,
            "bb.releases.list",
            std::slice::from_ref(&req.parent),
        )
        .await?;
        let [project] = resource_ids(&req.parent, ["projects"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let categories=db.query("SELECT DISTINCT category FROM release WHERE project=$1 AND NOT deleted AND category!='' ORDER BY category".into(),vec![Box::new(project.to_owned())]).await.map_err(internal)?.iter().map(|r|r.get(0)).collect();
        Ok(Response::new(ListReleaseCategoriesResponse {
            categories,
            ..Default::default()
        }))
    }
    pub(super) async fn get_release(
        &self,
        ctx: RequestContext,
        req: GetReleaseRequest,
    ) -> ServiceResult<Release> {
        self.authorize_projects(
            &ctx,
            GET,
            "bb.releases.get",
            std::slice::from_ref(&req.name),
        )
        .await?;
        let [project, id] = resource_ids(&req.name, ["projects", "releases"])?;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let row = find(&db, project, id, false).await?;
        render(project, row).map(Response::new)
    }

    pub(super) async fn update_release(
        &self,
        ctx: RequestContext,
        req: UpdateReleaseRequest,
    ) -> ServiceResult<Release> {
        let started = Instant::now();
        let name = &req.release.name;
        let access = self
            .authorize_projects(
                &ctx,
                UPDATE,
                "bb.releases.update",
                std::slice::from_ref(name),
            )
            .await?;
        let [project, _] = resource_ids(name, ["projects", "releases"])?;
        let result: Result<Release, ConnectError> = Err(ConnectError::unimplemented(
            "update release is not supported, create a new release iteration instead",
        ));
        ProjectAudit {
            started,
            method: UPDATE,
            parent: format!("projects/{project}"),
            resource: name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }

    pub(super) async fn delete_release(
        &self,
        ctx: RequestContext,
        req: DeleteReleaseRequest,
    ) -> ServiceResult<Empty> {
        let started = Instant::now();
        let name = &req.name;
        let access = self
            .authorize_projects(
                &ctx,
                DELETE,
                "bb.releases.delete",
                std::slice::from_ref(name),
            )
            .await?;
        let [project, id] = resource_ids(name, ["projects", "releases"])?;
        let result: Result<Empty, ConnectError> = set_deleted(
            &RequestDb::new(self.pool.clone(), ctx.deadline()),
            project,
            id,
            true,
        )
        .await
        .map(|_| Empty::default());
        ProjectAudit {
            started,
            method: DELETE,
            parent: format!("projects/{project}"),
            resource: name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }

    pub(super) async fn undelete_release(
        &self,
        ctx: RequestContext,
        req: UndeleteReleaseRequest,
    ) -> ServiceResult<Release> {
        let started = Instant::now();
        let name = &req.name;
        let access = self
            .authorize_projects(
                &ctx,
                UNDELETE,
                "bb.releases.undelete",
                std::slice::from_ref(name),
            )
            .await?;
        let [project, id] = resource_ids(name, ["projects", "releases"])?;
        let result: Result<Release, ConnectError> = set_deleted(
            &RequestDb::new(self.pool.clone(), ctx.deadline()),
            project,
            id,
            false,
        )
        .await;
        ProjectAudit {
            started,
            method: UNDELETE,
            parent: format!("projects/{project}"),
            resource: name.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}

pub(super) const CREATE: &str = "/bytebase.v1.ReleaseService/CreateRelease";

async fn train(db: &RequestDb, template: &str, zone: &str) -> Result<String, ConnectError> {
    let template = if template.is_empty() {
        "release_{date}-RC{iteration}"
    } else {
        template
    };
    let zone = if zone.is_empty() { "UTC" } else { zone };
    let invalid = |s: &str| ConnectError::invalid_argument(format!("failed to render train: {s}"));
    if !template.contains("{iteration}") {
        return Err(invalid("template must contain {iteration} placeholder"));
    }
    if !template.ends_with("{iteration}") {
        return Err(invalid("{iteration} must be at the end of the template"));
    }
    if !["{date}", "{time}", "{timestamp}"]
        .iter()
        .any(|v| template.contains(v))
    {
        return Err(invalid(
            "template must contain at least one of: {date}, {time}, {timestamp}",
        ));
    }
    let sql = "SELECT to_char(now() AT TIME ZONE name,'YYYYMMDD_HH24MI') FROM pg_timezone_names WHERE name=$1";
    let row = db
        .query(sql.into(), vec![Box::new(zone.to_owned())])
        .await
        .map_err(internal)?
        .pop()
        .ok_or_else(|| {
            invalid(&format!(
                "invalid timezone: {zone}: unknown time zone {zone}"
            ))
        })?;
    let stamp: &str = row.get(0);
    Ok(template
        .replace("{date}", &stamp[..8])
        .replace("{time}", &stamp[9..])
        .replace("{timestamp}", stamp)
        .replace("{iteration}", ""))
}

struct Files {
    refs: Vec<String>,
    inline: Vec<CreateSheetRequest>,
    payload: Value,
}

fn prepare(release: &mut Release) -> Result<Files, ConnectError> {
    let invalid = |s: String| ConnectError::invalid_argument(format!("invalid release files: {s}"));
    let mut versions = std::collections::HashSet::new();
    let mut refs = vec![];
    let mut inline = vec![];
    let mut payload = json!(Release {
        r#type: release.r#type,
        vcs_source: release.vcs_source.clone(),
        ..Default::default()
    });
    let kind = payload["type"].as_str().unwrap_or_default();
    if release.files.is_empty() {
        return Err(invalid("release files cannot be empty".into()));
    }
    for f in &mut release.files {
        if f.sheet.is_empty() {
            if f.statement.is_empty() && kind != "DECLARATIVE" {
                return Err(invalid(format!(
                    "either sheet or statement must be set for file {:?}",
                    f.path
                )));
            }
            f.sheet_sha256 = format!(
                "{:x}",
                axum::body::Bytes::copy_from_slice(&Sha256::digest(&f.statement))
            );
            inline.push(CreateSheetRequest {
                sheet: Sheet {
                    content: std::mem::take(&mut f.statement),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            });
        } else {
            if !f.statement.is_empty() {
                return Err(invalid(format!(
                    "cannot set both sheet and statement for file {:?}",
                    f.path
                )));
            }
            let [_, hash] = resource_ids(&f.sheet, ["projects", "sheets"]).map_err(|e| {
                invalid(format!(
                    "failed to get sheet SHA256 from {:?}: {}",
                    f.sheet,
                    e.message.unwrap_or_default()
                ))
            })?;
            f.sheet_sha256 = hash.to_lowercase();
            refs.push(f.sheet_sha256.clone());
        }
        if kind == "VERSIONED" && !versions.insert(&f.version) {
            return Err(invalid(format!("found duplicate version {:?}", f.version)));
        }
    }
    let mut sorted = Vec::new();
    for f in &release.files {
        if f.version.is_empty() {
            return Err(invalid("version cannot be empty".into()));
        }
        let parts = f
            .version
            .split('.')
            .map(|s| {
                s.parse::<u64>()
                    .ok()
                    .filter(|_| s.bytes().all(|c| c.is_ascii_digit()))
                    .ok_or_else(|| invalid(format!("invalid version {:?}", f.version)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut file = json!({"version":f.version,"sheetSha256":f.sheet_sha256});
        if !f.path.is_empty() {
            file["path"] = json!(f.path)
        }
        sorted.push((parts, file));
    }
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    payload["files"] = Value::Array(sorted.into_iter().map(|(_, f)| f).collect());
    Ok(Files {
        refs,
        inline,
        payload,
    })
}

async fn create(
    db: RequestDb,
    access: &ResolvedProjects,
    req: &mut CreateReleaseRequest,
) -> Result<Release, ConnectError> {
    let release = req
        .release
        .as_option_mut()
        .ok_or_else(|| ConnectError::invalid_argument("request.Release cannot be nil"))?;
    let [project] = resource_ids(&req.parent, ["projects"])?;
    let files = prepare(release)?;
    sheets::check_refs(&db, project, files.refs).await?;
    let train = train(&db, &req.release_id_template, &req.release_id_timezone).await?;
    if !files.inline.is_empty() {
        sheets::insert(db.clone(), access, &req.parent, files.inline).await?;
    }
    let category = release.category.clone();
    let creator = access.user.email.clone();
    let id = project.to_owned();
    let row=db.run(move|client|Box::pin(async move{
        let tx=client.transaction().await?;
        let max:i32=tx.query_one("SELECT COALESCE(MAX(iteration),-1) FROM (SELECT iteration FROM release WHERE project=$1 AND train=$2 FOR UPDATE) locked",&[&id,&train]).await?.get(0);
        let iteration=max.checked_add(1).ok_or_else(||crate::store::request::Error::Other("iteration overflow".into()))?;
        let key=format!("{train}{iteration:02}");
        let sql=format!("INSERT INTO release(project,creator,train,iteration,release_id,category,payload) VALUES($1,$2,$3,$4,$5,$6,$7::text::jsonb) RETURNING {FIELDS}");
        let row=tx.query_one(&sql,&[&id,&creator,&train,&iteration,&key,&category,&files.payload.to_string()]).await?;
        tx.commit().await?;
        Ok(row)
    })).await.map_err(|e|internal(format!("failed to create release: {e}")))?;
    render(project, row)
}

impl AuthService {
    pub(super) async fn create_release(
        &self,
        ctx: RequestContext,
        mut req: CreateReleaseRequest,
    ) -> ServiceResult<Release> {
        let started = Instant::now();
        let access = self
            .authorize_projects(
                &ctx,
                CREATE,
                "bb.releases.create",
                std::slice::from_ref(&req.parent),
            )
            .await?;
        let result = create(
            RequestDb::new(self.pool.clone(), ctx.deadline()),
            &access,
            &mut req,
        )
        .await;
        if let Some(release) = req.release.as_option_mut() {
            for f in &mut release.files {
                f.statement.clear()
            }
        }
        ProjectAudit {
            started,
            method: CREATE,
            parent: req.parent.clone(),
            resource: req.parent.clone(),
            request: json!(req),
        }
        .write(self, &ctx, &access.user, access.claims, &result)
        .await;
        result.map(Response::new)
    }
}
