use super::{
    AuthService, CREATE, ConnectError, PrincipalResolver, RequestContext, RequestDb, Response,
    SavedQuery, ServiceResult, UPDATE, headers, internal, json, load, missing, organize::folder,
    resolve_project, resource_ids,
};
use crate::auth::{
    project_create::{AuditDetail, ProjectAudit},
    validation,
    wire::bytebase::v1::{CreateSavedQueryRequest, UpdateSavedQueryRequest},
};
use std::time::Instant;

fn metadata(query: &SavedQuery) -> serde_json::Value {
    // Avoid even encoding the statement for the audit path.
    json!(SavedQuery {
        name: query.name.clone(),
        project: query.project.clone(),
        database: query.database.clone(),
        title: query.title.clone(),
        creator: query.creator.clone(),
        create_time: query.create_time.clone(),
        update_time: query.update_time.clone(),
        content_size: query.content_size,
        starred: query.starred,
        folder: query.folder.clone(),
        ..Default::default()
    })
}

async fn database(db: &RequestDb, ws: &str, project: &str, name: &str) -> Result<(), ConnectError> {
    let (target, instance, dbname) =
        if let Ok([i, d]) = resource_ids(name, ["instances", "databases"]) {
            (None, i, d)
        } else {
            let [p, i, d] =
                resource_ids(name, ["projects", "instances", "databases"]).map_err(|e| {
                    ConnectError::invalid_argument(format!(
                        "failed to parse {name:?}: {}",
                        e.message.as_deref().unwrap_or_default()
                    ))
                })?;
            (Some(p), i, d)
        };
    let absent = || {
        ConnectError::not_found(format!(
            "database {name:?} not found in project {project:?}"
        ))
    };
    if target.is_some_and(|p| p != project) {
        return Err(absent());
    }
    let sql="SELECT i.project FROM db d JOIN instance i ON i.resource_id=d.instance
 WHERE i.workspace=$1 AND i.resource_id=$2 AND d.name=$3 AND d.project=$4 AND NOT i.deleted AND NOT d.deleted";
    let rows = db
        .query(
            sql.into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(instance.to_owned()),
                Box::new(dbname.to_owned()),
                Box::new(project.to_owned()),
            ],
        )
        .await
        .map_err(internal)?;
    let row = rows.first().ok_or_else(absent)?;
    if row.get::<_, Option<&str>>(0) != target {
        return Err(ConnectError::invalid_argument(format!(
            "database name {name:?} is not canonical for its instance"
        )));
    }
    Ok(())
}

async fn insert(
    db: &RequestDb,
    ws: &str,
    project: &str,
    email: &str,
    q: &SavedQuery,
) -> Result<SavedQuery, ConnectError> {
    if !q.database.is_empty() {
        database(db, ws, project, &q.database).await?
    }
    let path = folder(&q.folder)?;
    let sql = r#"INSERT INTO saved_query(creator,project,name,statement,folder,payload)
 SELECT $3,p.resource_id,$4,convert_from($5::bytea,'UTF8'),$6,CASE WHEN $7::text='' THEN '{}'::jsonb ELSE jsonb_build_object('database',$7::text) END
 FROM project p WHERE p.workspace=$1 AND p.resource_id=$2 AND NOT p.deleted
 RETURNING resource_id,
 to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#;
    let rows = db
        .query(
            sql.into(),
            vec![
                Box::new(ws.to_owned()),
                Box::new(project.to_owned()),
                Box::new(email.to_owned()),
                Box::new(q.title.clone()),
                Box::new(q.content.clone()),
                Box::new(path.to_owned()),
                Box::new(q.database.clone()),
            ],
        )
        .await
        .map_err(|e| ConnectError::internal(format!("failed to create saved query: {e}")))?;
    let row = rows
        .first()
        .ok_or_else(|| ConnectError::not_found(format!("project {project:?} not found")))?;
    let mut saved: SavedQuery = serde_json::from_value(json!({
    "name":format!("projects/{project}/savedQueries/{}",row.get::<_,&str>(0)),
    "project":format!("projects/{project}"),"creator":format!("users/{email}"),
    "title":q.title,"database":q.database,"folder":path,
    "createTime":row.get::<_,&str>(1),"updateTime":row.get::<_,&str>(2)
    }))
    .map_err(internal)?;
    saved.content.clone_from(&q.content);
    saved.content_size = q.content.len() as i64;
    Ok(saved)
}

async fn patch(
    db: &RequestDb,
    ws: &str,
    project: &str,
    id: &str,
    previous: &SavedQuery,
    q: &SavedQuery,
    paths: &[String],
) -> Result<(), ConnectError> {
    let (mut title, mut content, mut path, mut link) = (None, None, None, None);
    for field in paths {
        match field.as_str() {
            "title" => title = Some(q.title.clone()),
            "content" => content = Some(q.content.clone()),
            "folder" => path = Some(folder(&q.folder)?.to_owned()),
            "database" => {
                if q.database != previous.database {
                    if !q.database.is_empty() {
                        database(db, ws, project, &q.database).await?
                    }
                    link = Some(q.database.clone());
                }
            }
            _ => {
                return Err(ConnectError::invalid_argument(format!(
                    "invalid update mask path {field:?}"
                )));
            }
        }
    }
    let sql="UPDATE saved_query SET updated_at=now(),name=coalesce($3,name),statement=coalesce(convert_from($4::bytea,'UTF8'),statement),
 folder=coalesce($5,folder),payload=CASE WHEN $6::text IS NULL THEN payload WHEN $6='' THEN payload-'database'
 ELSE payload||jsonb_build_object('database',$6::text) END WHERE project=$1 AND resource_id=$2";
    db.query(
        sql.into(),
        vec![
            Box::new(project.to_owned()),
            Box::new(id.to_owned()),
            Box::new(title),
            Box::new(content),
            Box::new(path),
            Box::new(link),
        ],
    )
    .await
    .map_err(|e| ConnectError::internal(format!("failed to update saved query: {e}")))?;
    Ok(())
}

impl AuthService {
    pub(in crate::auth) async fn create_saved_query(
        &self,
        ctx: RequestContext,
        req: CreateSavedQueryRequest,
    ) -> ServiceResult<SavedQuery> {
        const PERM: &str = "bb.savedQueries.create";
        let started = Instant::now();
        let resolved = self
            .authorize_projects(&ctx, CREATE, PERM, std::slice::from_ref(&req.parent))
            .await?;
        let ws = &resolved.claims.workspace_id;
        let [project] = resource_ids(&req.parent, ["projects"])?;
        if let Some(q) = req.saved_query.as_option() {
            validation::saved_query(q, true)?;
        }
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let mut detail = None;
        let result = async {
            let q = req
                .saved_query
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("saved query must be set"))?;
            if !resolved.rows.iter().any(|r| !r.deleted) {
                return Err(ConnectError::not_found(format!(
                    "project {project:?} not found"
                )));
            }
            if !PrincipalResolver::new(self.pool.clone())
                .project_wide_permission(ws, &resolved.user, self.saas, PERM, Some(project))
                .await
                .map_err(internal)?
            {
                detail = Some(AuditDetail::HiddenDenial);
                return Err(ConnectError::permission_denied(
                    "permission denied: bb.savedQueries.create",
                ));
            }
            insert(&db, ws, project, &resolved.user.email, q).await
        }
        .await;
        let mut request = json!({"parent":req.parent});
        if let Some(q) = req.saved_query.as_option() {
            request["savedQuery"] = metadata(q)
        }
        let parent = if project == "-" {
            format!("workspaces/{ws}")
        } else {
            req.parent.clone()
        };
        let summary = result.as_ref().map(metadata).map_err(Clone::clone);
        ProjectAudit {
            started,
            method: CREATE,
            parent,
            resource: req.parent,
            request,
        }
        .write_with_data(
            self,
            &ctx,
            &resolved.user,
            resolved.claims,
            &summary,
            detail,
        )
        .await;
        result.map(Response::new)
    }

    pub(in crate::auth) async fn update_saved_query(
        &self,
        ctx: RequestContext,
        req: UpdateSavedQueryRequest,
    ) -> ServiceResult<SavedQuery> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let ws = &claims.workspace_id;
        let db = RequestDb::new(self.pool.clone(), ctx.deadline());
        let name = &req.saved_query.name;
        let project = name
            .strip_prefix("projects/")
            .and_then(|rest| rest.split('/').next())
            .filter(|id| !id.is_empty());
        let parent = if let Some(id) = project {
            if id == "-" {
                return Err(ConnectError::not_found(r#"project "-" not found"#));
            }
            resolve_project(&db, ws, id).await?;
            format!("projects/{id}")
        } else {
            format!("workspaces/{ws}")
        };
        if let Some(q) = req.saved_query.as_option() {
            validation::saved_query(q, false)?;
        }
        let mut detail = None;
        let result = async {
            let q = req
                .saved_query
                .as_option()
                .ok_or_else(|| ConnectError::invalid_argument("saved query cannot be empty"))?;
            let paths = &req.update_mask.paths;
            if paths.is_empty() {
                return Err(ConnectError::invalid_argument(
                    "update mask must name at least one field",
                ));
            }
            if name.is_empty() {
                return Err(ConnectError::invalid_argument(
                    "saved query name cannot be empty",
                ));
            }
            let [project, id] = resource_ids(name, ["projects", "savedQueries"])?;
            let previous = load(&db, ws, &user.email, project, id, false).await?;
            if !self
                .saved_permission(ws, &user, &previous, "bb.savedQueries.update")
                .await?
            {
                detail = Some(AuditDetail::HiddenDenial);
                return Err(missing());
            }
            patch(&db, ws, project, id, &previous.query, q, paths).await?;
            load(&db, ws, &user.email, project, id, true)
                .await
                .map(|row| row.query)
        }
        .await;
        let mut request = json!({});
        if let Some(q) = req.saved_query.as_option() {
            request["savedQuery"] = metadata(q)
        }
        if req.update_mask.as_option().is_some() {
            request["updateMask"] = json!(req.update_mask)
        }
        let summary = result.as_ref().map(metadata).map_err(Clone::clone);
        ProjectAudit {
            started,
            method: UPDATE,
            parent,
            resource: name.clone(),
            request,
        }
        .write_with_data(self, &ctx, &user, claims, &summary, detail)
        .await;
        result.map(Response::new)
    }
}
