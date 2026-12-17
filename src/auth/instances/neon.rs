//! Bounded Neon project and branch discovery for instance onboarding.
mod admission;
mod client;
mod error;
mod import;
mod outcome;
mod token;
use self::{
    client::Client,
    error::Failure,
    token::{Cursor, Scope},
};
use super::{AuthService, DISCOVER_NEON, RequestDb, headers, internal, resource_ids};
use crate::auth::{
    project_create::ProjectAudit,
    wire::bytebase::v1::{
        DiscoverNeonBranchesRequest as Request, DiscoverNeonBranchesResponse as Page,
        NeonProjectDiscoveryFailure,
    },
};
use connectrpc::{ConnectError, RequestContext, Response, ServiceResult};
use serde_json::json;
use std::time::{Duration, Instant};

fn valid_id(id: &str) -> bool {
    (1..=60).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
fn failed(page: &mut Page, id: &str, failure: Failure) {
    page.failures.push(NeonProjectDiscoveryFailure {
        project_id: id.to_owned(),
        status: failure.status().into(),
        ..Default::default()
    });
}
impl Cursor {
    fn next_project(&mut self) {
        self.i += 1;
        self.j = 0;
        self.b.clear();
    }
}
async fn discover(scope: Scope<'_>, req: &Request) -> Result<Page, Failure> {
    let mut c = scope.decode(&req.page_token)?;
    let size = if req.page_size == 0 {
        50
    } else {
        req.page_size.min(100) as usize
    };
    let api = Client::new(&req.api_key)?;
    let mut page = Page::default();
    let mut orgs = Vec::new();
    let scoped = if scope.project.is_empty() {
        orgs = api.organizations().await?;
        None
    } else {
        match api.project(scope.project).await {
            Ok(project) => Some(project),
            Err(e) if !e.shared() => {
                failed(&mut page, scope.project, e);
                return Ok(page);
            }
            Err(e) => return Err(e),
        }
    };
    // The provider can return empty pages. Match the ten-step work budget
    // even when a page has only errors and no branches.
    for _ in 0..10 {
        let project = if let Some(p) = &scoped {
            p.clone()
        } else {
            let Some(org) = orgs.get(c.o) else {
                return Ok(page);
            };
            let response = api.projects(org, &c.p).await?;
            if response.projects.len() > 100 {
                return Err(Failure::Response);
            }
            if c.i == 0 && c.b.is_empty() && c.j == 0 {
                for id in response.unavailable_project_ids.unwrap_or_default() {
                    if !valid_id(&id) {
                        return Err(Failure::Response);
                    }
                    failed(&mut page, &id, Failure::Unavailable);
                }
            }
            let Some(project) = response.projects.get(c.i) else {
                let next = response.pagination.cursor;
                if !response.projects.is_empty() && !next.is_empty() {
                    if c.p == next {
                        return Err(Failure::Response);
                    }
                    c.p = next;
                } else {
                    c.o += 1;
                    c.p.clear();
                }
                c.i = 0;
                c.b.clear();
                c.j = 0;
                continue;
            };
            project.validate()?;
            project.clone()
        };
        let response = match api.branches(&project.id, &c.b).await {
            Ok(result) => result,
            Err(e) if !e.shared() => {
                failed(&mut page, &project.id, e);
                if scoped.is_some() {
                    return Ok(page);
                }
                c.next_project();
                continue;
            }
            Err(e) => return Err(e),
        };
        let branches = response.branches;
        if branches.len() > 100 {
            return Err(Failure::Response);
        }
        let end = branches.len().min(c.j + size - page.branches.len());
        if c.j < end {
            page.branches
                .extend(api.inspect_page(&project, &branches[c.j..end]).await?);
            c.j = end;
        }
        if c.j >= branches.len() {
            c.j = 0;
            let next = response.pagination.next;
            if !next.is_empty() {
                if next == c.b {
                    return Err(Failure::Response);
                }
                c.b = next;
            } else if scoped.is_some() {
                return Ok(page);
            } else {
                c.next_project();
            }
        }
        if page.branches.len() >= size {
            break;
        }
    }
    page.next_page_token = scope.encode(&c)?;
    Ok(page)
}

impl AuthService {
    pub(in crate::auth) async fn discover_neon_branches(
        &self,
        ctx: RequestContext,
        req: Request,
    ) -> ServiceResult<Page> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let parent = req.parent.as_deref().unwrap_or_default();
        let ws = claims.workspace_id.as_str();
        let default_parent =
            parent == "projects/default" || parent == format!("projects/default-{ws}");
        let scope = if default_parent {
            String::new()
        } else {
            parent.to_owned()
        };
        self.authorize_project_principal(
            &ctx,
            DISCOVER_NEON,
            "bb.instances.create",
            std::slice::from_ref(&scope),
            &user,
            &claims,
        )
        .await?;
        let project = resource_ids(parent, ["projects"])
            .ok()
            .filter(|[id]| *id != "-");
        let mut request = json!(req);
        if let Some(fields) = request.as_object_mut() {
            fields.remove("apiKey");
        }
        let audit = ProjectAudit {
            started,
            method: DISCOVER_NEON,
            request,
            resource: parent.to_owned(),
            parent: if project.is_some() && !default_parent {
                parent.to_owned()
            } else {
                format!("workspaces/{ws}")
            },
        };
        let result=async {
            let mut fields=Vec::new();
            if req.api_key.trim().is_empty()||req.api_key.len()>8192||req.api_key.contains(['\r','\n']){
                fields.push(json!({"field":"api_key","description":"enter a valid Neon API key"}))
            }
            if !req.project_id.is_empty() && !valid_id(&req.project_id){
                fields.push(json!({"field":"project_id","description":"must be a valid Neon project ID"}))
            }
            if req.page_size<0{fields.push(json!({"field":"page_size","description":"must not be negative"}))}
            if !fields.is_empty(){return Err(error::invalid(fields))}
            if req.parent.is_some(){
                let invalid=|message:String|error::invalid(vec![json!({"field":"parent","description":message})]);
                let Some([id])=project else{return Err(invalid(format!("invalid instance parent {parent:?}")))};
                if default_parent{return Err(invalid(format!("default project {parent:?} cannot own instances")))}
                let db=RequestDb::new(self.pool.clone(),ctx.deadline());
                if db.query_static("SELECT 1 FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted",vec![Box::new(ws.to_owned()),Box::new(id.to_owned())]).await.map_err(internal)?.is_empty(){
                    return Err(error::reason(ConnectError::not_found(format!("project {parent:?} not found")),"DESTINATION_NOT_FOUND",false))
                }
            }
            let scope=Scope{secret:&self.secret,workspace:ws,parent,project:&req.project_id};
            tokio::time::timeout(Duration::from_secs(120),discover(scope,&req)).await.unwrap_or(Err(Failure::Timeout)).map_err(Failure::connect)
        }.await;
        // Go audit_redact.go excludes provider details from stored statuses.
        // Keep the original details on the wire for the onboarding UI.
        let audited = result
            .as_ref()
            .map(|page| {
                let mut value = json!(page);
                for (list, field) in [("branches", "discoveryError"), ("failures", "status")] {
                    for entry in value
                        .get_mut(list)
                        .and_then(serde_json::Value::as_array_mut)
                        .into_iter()
                        .flatten()
                    {
                        if let Some(status) = entry
                            .get_mut(field)
                            .and_then(serde_json::Value::as_object_mut)
                        {
                            status.remove("details");
                        }
                    }
                }
                value
            })
            .map_err(Clone::clone);
        audit.write(self, &ctx, &user, claims, &audited).await;
        result.map(Response::new)
    }
}
