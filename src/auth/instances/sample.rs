//! Admission for sample provisioning with an external metadata database.
use super::{AuthService, Instance, PREPARE_SAMPLE, RequestDb, headers, internal, resource_ids};
use crate::auth::{
    project_create::ProjectAudit, wire::bytebase::v1::PrepareSampleProjectInstanceRequest,
};
use connectrpc::{ConnectError, RequestContext, ServiceResult};
use serde_json::json;
use std::time::Instant;

impl AuthService {
    pub(in crate::auth) async fn prepare_sample_project_instance(
        &self,
        ctx: RequestContext,
        req: PrepareSampleProjectInstanceRequest,
    ) -> ServiceResult<Instance> {
        let started = Instant::now();
        let token = headers::access_token(ctx.headers()).map_err(ConnectError::unauthenticated)?;
        let (user, claims) = self.authenticate_access(&token).await?;
        let parent = &req.parent;
        let ws = &claims.workspace_id;
        let default_parent =
            parent == "projects/default" || parent == &format!("projects/default-{ws}");
        let scope = if default_parent {
            String::new()
        } else {
            parent.clone()
        };
        self.authorize_project_principal(
            &ctx,
            PREPARE_SAMPLE,
            "bb.instances.create",
            std::slice::from_ref(&scope),
            &user,
            &claims,
        )
        .await?;

        let project = resource_ids(parent, ["projects"])
            .ok()
            .filter(|[id]| *id != "-");
        let audit = ProjectAudit {
            started,
            method: PREPARE_SAMPLE,
            request: json!(req),
            resource: parent.clone(),
            parent: if !default_parent && project.is_some() {
                parent.clone()
            } else {
                format!("workspaces/{ws}")
            },
        };
        let result:Result<Instance,ConnectError>=async {
            let Some([id])=project else {
                return Err(ConnectError::invalid_argument(format!("invalid instance parent {parent:?}")));
            };
            if default_parent {
                return Err(ConnectError::invalid_argument(format!("default project {parent:?} cannot own instances")));
            }
            let db=RequestDb::new(self.pool.clone(),ctx.deadline());
            let rows=db.query_static(
                "SELECT EXISTS(SELECT FROM project WHERE workspace=$1 AND resource_id=$2 AND NOT deleted),
                    EXISTS(SELECT FROM sample_instance_setup WHERE workspace=$1)",
                vec![Box::new(ws.clone()), Box::new(id.to_owned())]
            ).await.map_err(internal)?;
            let row=rows.first().ok_or_else(||internal("missing sample admission result"))?;
            if !row.get::<_,bool>(0) {
                if row.get::<_,bool>(1) {
                    return Err(ConnectError::failed_precondition("Sample Project Instance entitlement is already consumed"));
                }
                return Err(ConnectError::not_found(format!("project {parent:?} not found")));
            }
            // The external metadata server has no embedded PostgreSQL
            // manager. SaaS also needs a configured sample target.
            Err(ConnectError::failed_precondition(if self.saas {
                "Sample Project Instance is not configured"
            } else {
                "self-host sample requires embedded PostgreSQL"
            }))
        }.await;
        audit.write(self, &ctx, &user, claims, &result).await;
        result.map(connectrpc::Response::new)
    }
}
