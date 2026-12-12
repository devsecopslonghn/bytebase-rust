use bytebase_rust::{
    auth::{
        login_policy::{LoginFactors, LoginPolicy},
        login_session::FinalizeLogin,
        login_workspace::{LoginWorkspaceResolver, ProvisionSettings},
        mfa_credentials::LoginMethod,
        password_credentials::PasswordCredentials,
        principal::{Principal, PrincipalKind},
        session_policy::{LicenseMode, LicenseVerifier, SessionPolicy},
    },
    store::metadata_json,
};
use deadpool_postgres::{Manager, Pool, Runtime};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead},
    time::UNIX_EPOCH,
};
use tokio_postgres::NoTls;

async fn run(v: Value, pool: &Pool) -> Value {
    let email = v["email"].as_str().unwrap_or("a@example.com");
    let user = if v["op"] == "password_workspace" {
        match PasswordCredentials::new(pool.clone())
            .verify(email, v["password"].as_str().unwrap_or("").as_bytes())
            .await
        {
            Ok(user) => user,
            Err(error) => return json!({"code":error.code.as_str(),"error":error.message}),
        }
    } else {
        let kind = match v["kind"].as_str().unwrap_or("END_USER") {
            "END_USER" => PrincipalKind::EndUser,
            "SERVICE_ACCOUNT" => PrincipalKind::ServiceAccount,
            "WORKLOAD_IDENTITY" => PrincipalKind::WorkloadIdentity,
            other => panic!("invalid fixture kind {other}"),
        };
        let profile = metadata_json::decode(
            "bytebase.store.UserProfile",
            &json!({"lastLoginWorkspace":v["last_workspace"].as_str().unwrap_or(""),"lastLoginTime":v["last"],"lastChangePasswordTime":v["changed"],"source":v["source"]}).to_string(),
        )
        .unwrap();
        Principal {
            id: v["id"].as_i64().unwrap_or_default() as i32,
            email: email.into(),
            name: v["name"].as_str().unwrap_or_default().into(),
            kind,
            phone: v["phone"].as_str().unwrap_or_default().into(),
            password_hash: String::new(),
            deleted: v["deleted"] == true,
            profile,
            mfa: metadata_json::decode(
                "bytebase.store.MFAConfig",
                &json!({"otpSecret":v["otp"].as_str().unwrap_or_default()}).to_string(),
            )
            .unwrap(),
            created_at: UNIX_EPOCH
                + std::time::Duration::from_secs(v["created"].as_u64().unwrap_or_default()),
        }
    };
    if v["op"] == "finalize" {
        let policy = SessionPolicy::new(
            pool.clone(),
            LicenseVerifier::source(LicenseMode::Development),
        );
        let get = |key: &str| v[key].as_str().unwrap_or_default();
        let login = FinalizeLogin {
            user: &user,
            workspace: get("workspace"),
            context_workspace: get("context"),
            web: v["web"] == true,
            origin: get("origin"),
            token: get("token").into(),
            require_reset_password: v["reset"] == true,
        };
        return match policy.finalize_login(login).await {
            Ok(result) => json!(result),
            Err(e) => json!({"code":e.code.as_str(),"error":e.message}),
        };
    }
    if v["op"] == "policy" {
        let key =
            std::fs::read_to_string(std::env::var("TEST_LICENSE_PUBLIC_KEY").unwrap()).unwrap();
        let verifier = LicenseVerifier::from_public_key_pem(&key).unwrap();
        let policy = LoginPolicy::new(
            SessionPolicy::new(pool.clone(), verifier),
            v["saas"] == true,
        );
        let workspace = v["workspace"].as_str().unwrap();
        let factors = LoginFactors {
            has_password: v["password"] == true,
            has_email_code: v["emailCode"] == true,
            has_idp: v["idp"] == true,
            mfa_completion: v["second"] == true,
        };
        let config = v["config"].as_str().unwrap_or_default();
        return match policy.validate(&user, workspace, &factors, config).await {
            Err(e) => json!({"code":e.code.as_str(),"error":e.message}),
            Ok(restriction) => match policy
                .challenge(&user, workspace, &factors, b"synthetic-test-key")
                .await
            {
                Ok(None) if v["issue"] == true => {
                    let access = match policy
                        .generate_login_token(&user, workspace, b"synthetic-test-key")
                        .await
                    {
                        Ok(token) => token,
                        Err(e) => return json!({"code":e.code.as_str(),"error":e.message}),
                    };
                    let method = match v["method"].as_str() {
                        Some("idp") => LoginMethod::Idp,
                        Some("email_code") => LoginMethod::EmailCode,
                        _ => LoginMethod::Password,
                    };
                    let reset = policy
                        .needs_password_reset(
                            &user,
                            workspace,
                            method,
                            restriction.as_ref(),
                            config,
                        )
                        .await;
                    json!({"restriction":restriction,"token":null,"access":access,"reset":reset})
                }
                Ok(token) => json!({"restriction":restriction,"token":token}),
                Err(e) => json!({"code":e.code.as_str(),"error":e.message}),
            },
        };
    }
    if v["op"] == "login" {
        let settings = ProvisionSettings {
            gemini_api_key: v["key"].as_str().unwrap_or_default().into(),
            email_config: v["config"].as_str().unwrap_or_default().into(),
        };
        return match LoginWorkspaceResolver::new(pool.clone(), v["saas"] == true)
            .for_login(
                &user,
                v["preferred"].as_str().unwrap_or_default(),
                v["web"] == true,
                &settings,
            )
            .await
        {
            Ok(workspace) => json!({"workspace":workspace}),
            Err(e) => json!({"code":e.code.as_str(),"error":e.message}),
        };
    }
    match LoginWorkspaceResolver::new(pool.clone(), v["saas"].as_bool().unwrap_or(false))
        .resolve(&user, v["preferred"].as_str().unwrap_or(""))
        .await
    {
        Ok(workspace) => json!({"workspace":workspace}),
        Err(error) => json!({"error":error}),
    }
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = std::env::var("TEST_METADATA_URL")?.parse()?;
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()?;
    for line in io::stdin().lock().lines() {
        let result = run(serde_json::from_str(&line?)?, &pool).await;
        println!("{result}");
    }
    pool.close();
    Ok(())
}
