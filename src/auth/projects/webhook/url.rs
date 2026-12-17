//! Match the provider allowlist in backend/plugin/webhook/validator.go.
//! Parser errors must never include URL credentials.
use connectrpc::ConnectError;

pub(super) fn validate(kind: &str, raw: &str) -> Result<(), ConnectError> {
    check(kind, raw).map_err(|message| {
        ConnectError::invalid_argument(format!("invalid webhook URL: {message}"))
    })
}

fn check(kind: &str, raw: &str) -> Result<(), String> {
    let invalid = "invalid URL format";
    if raw.chars().any(|c| c.is_ascii_control() || c == '\\') {
        return Err(invalid.into());
    }
    let scheme = raw.split_once(':').map_or("", |p| p.0).to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        if !scheme.is_empty()
            && !scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
        {
            return Err(invalid.into());
        }
        return Err(format!(
            "invalid URL scheme: {scheme} (only http and https are allowed)"
        ));
    }
    let domains: &[&str] = match kind {
        "SLACK" => &["hooks.slack.com", "hooks.slack-gov.com"],
        "DISCORD" => &["discord.com", "discordapp.com"],
        "TEAMS" => &[
            ".powerplatform.com",
            ".logic.azure.com",
            ".office.com",
            ".office365.com",
        ],
        "DINGTALK" => &["oapi.dingtalk.com", "api.dingtalk.com"],
        "FEISHU" => &["open.feishu.cn"],
        "LARK" => &["open.larksuite.com"],
        "WECOM" => &["qyapi.weixin.qq.com"],
        "GOOGLE_CHAT" => &["chat.googleapis.com"],
        _ => return Err(format!("unknown webhook type: {kind}")),
    };
    let authority = raw[scheme.len() + 1..]
        .strip_prefix("//")
        .and_then(|s| s.split(['/', '?', '#']).next())
        .ok_or(invalid)?;
    if authority.is_empty()
        || !authority.is_ascii()
        || authority
            .rsplit('@')
            .next()
            .unwrap_or_default()
            .contains('%')
    {
        return Err(invalid.into());
    }
    // reqwest preserves invalid escape sequences that net/url rejects.
    let path = raw.split('?').next().unwrap_or_default().as_bytes();
    for (i, b) in path.iter().enumerate() {
        if *b == b'%'
            && !path
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(invalid.into());
        }
    }
    let url = reqwest::Url::parse(raw).map_err(|_| invalid)?;
    let host = url.host_str().ok_or(invalid)?;
    if !domains.iter().any(|d| {
        d.strip_prefix('.')
            .map_or(host == *d, |suffix| host == suffix || host.ends_with(d))
    }) {
        return Err(format!(
            "webhook URL domain {host:?} is not allowed for webhook type {kind} (allowed domains: [{}])",
            domains.join(" ")
        ));
    }
    if kind == "GOOGLE_CHAT" {
        if scheme != "https" {
            return Err("invalid Google Chat URL scheme: http (only https is allowed)".into());
        }
        let path = url.path();
        if !matches!(path.split('/').collect::<Vec<_>>().as_slice(),["","v1","spaces",space,"messages"] if !space.is_empty())
        {
            return Err(format!("invalid Google Chat webhook path: {path}"));
        }
        for key in ["key", "token"] {
            if url
                .query_pairs()
                .find(|(k, _)| k == key)
                .is_none_or(|(_, v)| v.is_empty())
            {
                return Err(format!("missing Google Chat webhook {key}"));
            }
        }
    }
    Ok(())
}
