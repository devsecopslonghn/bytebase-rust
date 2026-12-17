//! Parent scope, filtering and stable pagination for machine principals.
use crate::store::{account_filter::AccountFilter, pagination::Page, request::RequestDb};
use connectrpc::ConnectError;

pub(super) fn scope(parent: &str) -> Result<Option<&str>, ConnectError> {
    if let Some(id) = parent.strip_prefix("projects/") {
        if id.contains('/') {
            return Err(ConnectError::invalid_argument(format!(
                "invalid parent {parent:?}: invalid request {parent:?}"
            )));
        }
        Ok(Some(id))
    } else if parent.starts_with("workspaces/") {
        Ok(None)
    } else {
        Err(ConnectError::invalid_argument(format!(
            "invalid parent format {parent:?}, expected projects/{{project}} or workspaces/{{id}}"
        )))
    }
}

pub(super) enum Collection {
    ServiceAccounts,
    WorkloadIdentities,
}
pub(super) struct AccountPage {
    pub parent: String,
    pub page_size: i32,
    pub page_token: String,
    pub filter: String,
    pub show_deleted: bool,
}
impl AccountPage {
    pub async fn fetch(
        self,
        db: &RequestDb,
        workspace: String,
        collection: Collection,
    ) -> Result<(Vec<tokio_postgres::Row>, String), ConnectError> {
        let (table, fields, label) = match collection {
            Collection::ServiceAccounts => (
                "service_account",
                super::service_accounts::FIELDS,
                "service accounts",
            ),
            Collection::WorkloadIdentities => (
                "workload_identity",
                super::workload_identities::FIELDS,
                "workload identities",
            ),
        };
        let project = scope(&self.parent)?;
        let page = Page::parse(self.page_size, &self.page_token, 1000)
            .map_err(ConnectError::invalid_argument)?;
        let mut filter = tokio::task::spawn_blocking(move || AccountFilter::parse(&self.filter))
            .await
            .map_err(|_| ConnectError::internal("failed to parse filter"))?
            .map_err(ConnectError::invalid_argument)?;
        let ws = filter.bind(workspace);
        let project = filter.bind(project.map(str::to_owned));
        let deleted = filter.bind(self.show_deleted);
        let limit = filter.bind(i64::from(page.limit) + 1);
        let offset = filter.bind(i64::from(page.offset));
        let sql = format!(
            "SELECT {fields} FROM {table} WHERE workspace={ws}
             AND project IS NOT DISTINCT FROM {project} AND ({deleted} OR NOT deleted)
             AND ({}) ORDER BY created_at,email LIMIT {limit} OFFSET {offset}",
            filter.predicate
        );
        let mut rows = db
            .query(sql, filter.args)
            .await
            .map_err(|e| ConnectError::internal(format!("failed to list {label}: {e}")))?;
        let next_page_token = if rows.len() > page.limit as usize {
            rows.pop();
            page.next_token()
        } else {
            String::new()
        };
        Ok((rows, next_page_token))
    }
}

// Audit follows the IAM parent. A wildcard resolves to workspace scope.
pub(super) fn audit_parent(workspace: &str, parents: &[String]) -> String {
    match parents {
        [resource] if resource.starts_with("projects/") && resource != "projects/-" => {
            resource.clone()
        }
        _ => format!("workspaces/{workspace}"),
    }
}
