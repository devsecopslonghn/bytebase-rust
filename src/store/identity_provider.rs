//! Identity-provider metadata. The stored JSON is the selected config, without the oneof wrapper.
use super::{
    metadata_json,
    request::{Error, Parameters, RequestDb},
};
use crate::store::metadata_connection::Pool;
use prost_reflect::{DynamicMessage, ReflectMessage};
use tokio_postgres::Row;

const COLUMNS: &str = "resource_id,workspace,name,domain,type,config::text";
const CONFIG: &str = "bytebase.store.IdentityProviderConfig";

/// Config contains credentials. Project explicit fields into each public response.
pub struct Provider {
    pub resource_id: String,
    pub workspace: String,
    pub title: String,
    pub domain: String,
    pub kind: String,
    pub config: Option<DynamicMessage>,
}

#[derive(Default)]
pub struct Patch {
    pub title: Option<String>,
    pub domain: Option<String>,
    pub config: Option<DynamicMessage>,
}

fn read(row: Row) -> Provider {
    let kind: String = row.get(4);
    let variant = match kind.as_str() {
        "OAUTH2" => Some((
            "oauth2_config",
            "bytebase.store.OAuth2IdentityProviderConfig",
        )),
        "OIDC" => Some(("oidc_config", "bytebase.store.OIDCIdentityProviderConfig")),
        "LDAP" => Some(("ldap_config", "bytebase.store.LDAPIdentityProviderConfig")),
        _ => None,
    };
    let config = variant.and_then(|(field, message)| {
        let selected = metadata_json::decode(message, row.get(5)).ok()?;
        let mut config = metadata_json::decode(CONFIG, "{}").expect("identity provider descriptor");
        config.set_field_by_name(field, prost_reflect::Value::Message(selected));
        Some(config)
    });
    Provider {
        resource_id: row.get(0),
        workspace: row.get::<_, Option<String>>(1).unwrap_or_default(),
        title: row.get(2),
        domain: row.get(3),
        kind: if variant.is_some() {
            kind
        } else {
            "IDENTITY_PROVIDER_TYPE_UNSPECIFIED".into()
        },
        config,
    }
}

fn encode(config: Option<&DynamicMessage>) -> Result<String, Error> {
    let fail = || {
        Error::Other("failed to marshal identity provider config: unexpected provider type".into())
    };
    let wrapper = config
        .filter(|m| m.descriptor().full_name() == CONFIG)
        .ok_or_else(fail)?;
    let (_, selected) = wrapper.fields().next().ok_or_else(fail)?;
    serde_json::to_string(selected.as_message().ok_or_else(fail)?)
        .map_err(|e| Error::Other(format!("failed to marshal identity provider config: {e}")))
}

#[derive(Clone)]
pub struct IdentityProviders {
    db: RequestDb,
}
impl IdentityProviders {
    pub fn new(pool: impl Into<Pool>) -> Self {
        Self {
            db: RequestDb::new(pool, None),
        }
    }

    /// Login can look up a globally unique ID before it knows the provider's workspace.
    pub async fn by_id(&self, id: &str) -> Result<Option<Provider>, Error> {
        let rows = self
            .db
            .query(
                format!("SELECT {COLUMNS} FROM idp WHERE resource_id=$1"),
                vec![Box::new(id.to_owned())],
            )
            .await
            .map_err(|e| Error::Other(format!("failed to get identity provider: {e}")))?;
        Ok(rows.into_iter().next().map(read))
    }

    /// None selects global rows only. Some("") remains an explicit workspace filter.
    pub async fn list(
        &self,
        workspace: Option<&str>,
        id: Option<&str>,
    ) -> Result<Vec<Provider>, Error> {
        let mut params: Parameters = Vec::new();
        let mut query = format!("SELECT {COLUMNS} FROM idp WHERE ");
        if let Some(ws) = workspace {
            query.push_str("workspace=$1");
            params.push(Box::new(ws.to_owned()));
        } else {
            query.push_str("workspace IS NULL");
        }
        if let Some(id) = id {
            params.push(Box::new(id.to_owned()));
            query.push_str(&format!(" AND resource_id=${}", params.len()));
        }
        query.push_str(" ORDER BY resource_id ASC");
        Ok(self
            .db
            .query(query, params)
            .await?
            .into_iter()
            .map(read)
            .collect())
    }

    pub async fn login_providers(
        &self,
        workspace: &str,
        saas: bool,
    ) -> Result<Vec<Provider>, Error> {
        let scope = (!workspace.is_empty()).then_some(workspace);
        let providers = self
            .list(scope, None)
            .await
            .map_err(|e| Error::Other(format!("failed to list identity providers: {e}")))?;
        if providers.is_empty() && scope.is_some() && saas {
            return self.list(None, None).await.map_err(|e| {
                Error::Other(format!("failed to list global identity providers: {e}"))
            });
        }
        Ok(providers)
    }

    pub async fn create(&self, provider: Provider) -> Result<Provider, Error> {
        let config = encode(provider.config.as_ref())?;
        let workspace = (!provider.workspace.is_empty()).then(|| provider.workspace.clone());
        self.db
            .query(
                "INSERT INTO idp(resource_id,workspace,name,domain,type,config)
                       VALUES($1,$2,$3,$4,$5,$6::text::jsonb)"
                    .into(),
                vec![
                    Box::new(provider.resource_id.clone()),
                    Box::new(workspace),
                    Box::new(provider.title.clone()),
                    Box::new(provider.domain.clone()),
                    Box::new(provider.kind.clone()),
                    Box::new(config),
                ],
            )
            .await?;
        Ok(provider)
    }

    pub async fn update(&self, id: &str, patch: Patch) -> Result<Provider, Error> {
        self.patch(None, id, patch).await
    }
    pub(crate) async fn update_in_workspace(
        &self,
        workspace: &str,
        id: &str,
        patch: Patch,
    ) -> Result<Provider, Error> {
        self.patch(Some(workspace), id, patch).await
    }
    async fn patch(
        &self,
        workspace: Option<&str>,
        id: &str,
        patch: Patch,
    ) -> Result<Provider, Error> {
        let mut params: Parameters = Vec::new();
        let mut fields = Vec::new();
        for (field, value) in [("name", patch.title), ("domain", patch.domain)] {
            if let Some(value) = value {
                params.push(Box::new(value));
                fields.push(format!("{field}=${}", params.len()));
            }
        }
        if let Some(config) = patch.config {
            params.push(Box::new(encode(Some(&config))?));
            fields.push(format!("config=${}::text::jsonb", params.len()));
        }
        if fields.is_empty() {
            return Err(Error::Other("no fields to update".into()));
        }
        params.push(Box::new(id.to_owned()));
        let mut query = format!(
            "UPDATE idp SET {} WHERE resource_id=${}",
            fields.join(","),
            params.len()
        );
        if let Some(ws) = workspace {
            params.push(Box::new(ws.to_owned()));
            query.push_str(&format!(" AND workspace=${}", params.len()));
        }
        query.push_str(&format!(" RETURNING {COLUMNS}"));
        self.db
            .query(query, params)
            .await?
            .into_iter()
            .next()
            .map(read)
            .ok_or_else(|| Error::Other(format!("identity provider ID not found: {id}")))
    }

    pub(crate) async fn delete_in_workspace(&self, ws: &str, id: &str) -> Result<(), Error> {
        self.db
            .query(
                "DELETE FROM idp WHERE workspace=$1 AND resource_id=$2".into(),
                vec![Box::new(ws.to_owned()), Box::new(id.to_owned())],
            )
            .await?;
        Ok(())
    }
    pub async fn delete(&self, id: &str) -> Result<(), Error> {
        self.db
            .query(
                "DELETE FROM idp WHERE resource_id=$1".into(),
                vec![Box::new(id.to_owned())],
            )
            .await?;
        Ok(())
    }
}
