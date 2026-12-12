//! Development interoperability adapter; never exposed by the server.
use bytebase_rust::auth::tokens::*;
use serde_json::{Value, json};
use std::io::{self, BufRead};
fn run(v: &Value) -> Value {
    let text = |key: &str| v[key].as_str().unwrap_or("");
    let secret = text("secret").as_bytes();
    match text("op") {
        "hash" => json!({"hash":hash_token(text("token"))}),
        "opaque" => match generate_opaque_token() {
            Ok(token) => json!({"token":token}),
            Err(_) => json!({"error":true}),
        },
        "mint" => {
            let actor = Actor {
                iss: text("actor_issuer").into(),
                sub: text("actor_subject").into(),
            };
            let kind = match text("kind") {
                "api" => TokenKind::Api,
                "mfa" => TokenKind::Mfa {
                    login_method: text("login_method"),
                },
                "workload" => TokenKind::Workload { actor: &actor },
                "oauth2" => TokenKind::OAuth2 {
                    client_id: text("client_id"),
                    audience: text("audience"),
                    scope: text("scope"),
                },
                _ => TokenKind::Web,
            };
            match mint(
                text("subject"),
                text("workspace"),
                secret,
                v["now"].as_i64().unwrap(),
                v["duration"].as_i64().unwrap(),
                kind,
            ) {
                Ok(token) => json!({"token":token}),
                Err(_) => json!({"error":true}),
            }
        }
        "extract" => match extract_for_refresh(text("token"), secret) {
            Ok(c) => {
                json!({"subject":c.subject,"workspace":c.workspace_id,"audience":c.audience,"token_use":c.token_use})
            }
            Err(_) => json!({"error":true}),
        },
        "access" => match verify_for_general_api(text("token"), secret, v["now"].as_f64().unwrap())
        {
            Ok(c) => {
                json!({"subject":c.subject,"workspace":c.workspace_id,"audience":c.audience,"token_use":c.token_use})
            }
            Err(_) => json!({"error":true}),
        },
        "mfa" => match verify_mfa(text("token"), secret, v["now"].as_f64().unwrap()) {
            Ok((email, method)) => json!({"subject":email,"login_method":method}),
            Err(_) => json!({"error":true}),
        },
        _ => json!({"error":true}),
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", run(&v));
    }
}
