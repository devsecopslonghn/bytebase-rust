use super::{Failure, valid_id};
use crate::auth::wire::bytebase::v1::{NeonBranch, NeonDatabase};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, RETRY_AFTER};
use serde::Deserialize;
use std::time::{Duration, SystemTime};

#[derive(Clone)]
pub(super) struct Client(reqwest::Client);

#[derive(Deserialize, Clone)]
pub(super) struct Named {
    pub id: String,
    #[serde(default)]
    pub name: String,
}
impl Named {
    pub fn validate(&self) -> Result<(), Failure> {
        if valid_id(&self.id) && !self.name.is_empty() {
            Ok(())
        } else {
            Err(Failure::Response)
        }
    }
}
#[derive(Deserialize)]
struct Organizations {
    organizations: Vec<Named>,
}
#[derive(Deserialize)]
struct Project {
    project: Named,
}
#[derive(Deserialize, Default)]
pub(super) struct Pagination {
    #[serde(default)]
    pub cursor: String,
    #[serde(default)]
    pub next: String,
}
#[derive(Deserialize)]
pub(super) struct Projects {
    pub projects: Vec<Named>,
    pub unavailable_project_ids: Option<Vec<String>>,
    #[serde(default)]
    pub pagination: Pagination,
}
#[derive(Deserialize)]
pub(super) struct Branches {
    pub branches: Vec<Named>,
    #[serde(default)]
    pub pagination: Pagination,
}
#[derive(Deserialize)]
struct Databases {
    databases: Vec<Database>,
}
#[derive(Deserialize)]
struct Database {
    name: String,
    owner_name: String,
}
#[derive(Deserialize)]
struct Roles {
    roles: Vec<Role>,
}
#[derive(Deserialize)]
struct Role {
    name: String,
}
#[derive(Deserialize)]
struct Endpoints {
    endpoints: Vec<Endpoint>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Endpoint {
    branch_id: String,
    host: String,
    disabled: bool,
    #[serde(rename = "type")]
    kind: String,
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let text = headers.get(RETRY_AFTER)?.to_str().ok()?;
    if let Ok(seconds) = text.parse::<u64>() {
        return (seconds <= i64::MAX as u64 / 1_000_000_000).then(|| Duration::from_secs(seconds));
    }
    httpdate::parse_http_date(text)
        .ok()?
        .duration_since(SystemTime::now())
        .ok()
}
fn transport(error: reqwest::Error) -> Failure {
    if error.is_timeout() {
        Failure::Timeout
    } else {
        Failure::Unavailable
    }
}
fn direct(host: &str) -> bool {
    host.ends_with(".neon.tech")
        && !host.contains(['/', '@', ':', '?', '#', '\\', ' ', '\t', '\r', '\n'])
        && !host
            .split('.')
            .next()
            .unwrap_or_default()
            .contains("-pooler")
}
impl Client {
    pub fn new(key: &str) -> Result<Self, Failure> {
        let mut auth =
            HeaderValue::from_str(&format!("Bearer {key}")).map_err(|_| Failure::Unavailable)?;
        auth.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, auth);
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let mut builder = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30));
        // This workspace builds reqwest without its system-proxy feature.
        if let Some(proxy) = ["HTTPS_PROXY", "https_proxy"]
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|s| !s.is_empty()))
        {
            let proxy = reqwest::Proxy::https(proxy)
                .map_err(transport)?
                .no_proxy(reqwest::NoProxy::from_env());
            builder = builder.proxy(proxy);
        }
        builder.build().map(Self).map_err(transport)
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        params: &[(&str, &str)],
    ) -> Result<T, Failure> {
        let mut url = reqwest::Url::parse(&format!("https://console.neon.tech/api/v2{path}"))
            .map_err(|_| Failure::Response)?;
        if !params.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(params.iter().filter(|(_, v)| !v.is_empty()).copied());
        }
        let mut resp = self.0.get(url).send().await.map_err(transport)?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(Failure::Api(
                resp.status().as_u16(),
                retry_after(resp.headers()).unwrap_or_default(),
            ));
        }
        let mut data = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(transport)? {
            if data.len() + chunk.len() > 4 * 1024 * 1024 {
                return Err(Failure::Response);
            }
            data.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&data).map_err(|_| Failure::Response)
    }

    pub async fn organizations(&self) -> Result<Vec<String>, Failure> {
        let response: Organizations = self.get("/users/me/organizations", &[]).await?;
        if response.organizations.is_empty() {
            return Ok(vec![String::new()]);
        }
        response
            .organizations
            .into_iter()
            .map(|org| {
                if valid_id(&org.id) {
                    Ok(org.id)
                } else {
                    Err(Failure::Response)
                }
            })
            .collect()
    }
    pub async fn project(&self, id: &str) -> Result<Named, Failure> {
        let item: Project = self.get(&format!("/projects/{id}"), &[]).await?;
        item.project.validate()?;
        if item.project.id != id {
            return Err(Failure::Response);
        }
        Ok(item.project)
    }
    pub async fn projects(&self, org: &str, cursor: &str) -> Result<Projects, Failure> {
        self.get(
            "/projects",
            &[("cursor", cursor), ("limit", "100"), ("org_id", org)],
        )
        .await
    }
    pub async fn branches(&self, id: &str, cursor: &str) -> Result<Branches, Failure> {
        self.get(
            &format!("/projects/{id}/branches"),
            &[
                ("cursor", cursor),
                ("limit", "100"),
                ("sort_by", "created_at"),
                ("sort_order", "asc"),
            ],
        )
        .await
    }
    pub async fn resolve(
        &self,
        project: &str,
        branch_id: &str,
        role: &str,
        database: &str,
        password: Option<&str>,
    ) -> Result<(String, String), Failure> {
        let mut branch = NeonBranch {
            project_id: project.into(),
            branch_id: branch_id.into(),
            ..Default::default()
        };
        let host = self
            .inspect_target(&mut branch, Some((database, role)))
            .await?;
        if let Some(value) = password {
            return Ok((host, value.to_owned()));
        }
        #[derive(Deserialize)]
        struct Secret {
            #[serde(default)]
            password: String,
        }
        if matches!(role, "." | "..") {
            return Err(Failure::Response);
        }
        let mut url =
            reqwest::Url::parse("https://console.neon.tech").map_err(|_| Failure::Response)?;
        url.path_segments_mut()
            .map_err(|_| Failure::Response)?
            .extend([
                "projects",
                project,
                "branches",
                branch_id,
                "roles",
                role,
                "reveal_password",
            ]);
        let secret: Secret = self.get(url.path(), &[]).await?;
        if secret.password.is_empty() {
            return Err(Failure::Password);
        }
        Ok((host, secret.password))
    }
    async fn inspect(&self, branch: &mut NeonBranch) -> Result<(), Failure> {
        self.inspect_target(branch, None).await.map(|_| ())
    }
    async fn inspect_target(
        &self,
        branch: &mut NeonBranch,
        selection: Option<(&str, &str)>,
    ) -> Result<String, Failure> {
        let path = format!(
            "/projects/{}/branches/{}",
            branch.project_id, branch.branch_id
        );
        let dbs: Databases = self.get(&format!("{path}/databases"), &[]).await?;
        for db in dbs.databases {
            if db.name.is_empty() || db.owner_name.is_empty() {
                return Err(Failure::Response);
            }
            branch.databases.push(NeonDatabase {
                name: db.name,
                owner: db.owner_name,
                ..Default::default()
            });
        }
        if let Some((database, _)) = selection
            && !branch.databases.iter().any(|db| db.name == database)
        {
            return Err(Failure::Database);
        }
        let roles: Roles = self.get(&format!("{path}/roles"), &[]).await?;
        for role in roles.roles {
            if role.name.is_empty() {
                return Err(Failure::Response);
            }
            branch.roles.push(role.name);
        }
        if let Some((_, username)) = selection
            && !branch.roles.iter().any(|role| role == username)
        {
            return Err(Failure::Role);
        }
        let endpoints: Endpoints = self.get(&format!("{path}/endpoints"), &[]).await?;
        let Some(ep) = endpoints
            .endpoints
            .iter()
            .find(|ep| ep.kind == "read_write" && !ep.disabled && ep.branch_id == branch.branch_id)
        else {
            return Err(Failure::Endpoint);
        };
        if !direct(&ep.host) {
            return Err(Failure::Endpoint);
        }
        Ok(ep.host.clone())
    }
    pub async fn inspect_page(
        &self,
        project: &Named,
        branches: &[Named],
    ) -> Result<Vec<NeonBranch>, Failure> {
        let mut queue = tokio::task::JoinSet::new();
        let mut output = vec![NeonBranch::default(); branches.len()];
        let mut iter = branches.iter().enumerate();
        loop {
            while queue.len() < 4 {
                let Some((idx, branch)) = iter.next() else {
                    break;
                };
                branch.validate()?;
                let mut item = NeonBranch {
                    project_id: project.id.clone(),
                    project_title: project.name.clone(),
                    branch_id: branch.id.clone(),
                    branch_title: branch.name.clone(),
                    ..Default::default()
                };
                let client = self.clone();
                queue.spawn(async move {
                    if let Err(failure) = client.inspect(&mut item).await {
                        if failure.shared() {
                            return Err(failure);
                        }
                        item.discovery_error = failure.status().into();
                    }
                    Ok((idx, item))
                });
            }
            let Some(result) = queue.join_next().await else {
                break;
            };
            let (idx, item) = result.map_err(|_| Failure::Unavailable)??;
            output[idx] = item;
        }
        Ok(output)
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn only_direct_neon_hosts_are_eligible() {
        assert!(super::direct("ep-1.neon.tech"));
        for host in [
            "ep-1-pooler.neon.tech",
            "example.net",
            "a/b.neon.tech",
            "a:b.neon.tech",
            "u@x.neon.tech",
        ] {
            assert!(!super::direct(host));
        }
    }
}
