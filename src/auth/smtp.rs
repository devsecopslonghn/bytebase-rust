//! SMTP transport for plain text verification messages.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Setting {
    pub from: String,
    pub from_name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub smtp: Option<Config>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Config {
    host: String,
    port: i32,
    username: String,
    password: String,
    encryption: String,
    authentication: String,
}
trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}
type Stream = Box<dyn Transport>;
type Connection = BufReader<Stream>;

async fn tls(stream: Stream, host: &str) -> Result<Stream, String> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let config = if let Some(config) = CONFIG.get() {
        config.clone()
    } else {
        let config = tokio::task::spawn_blocking(|| {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            #[allow(
                deprecated,
                reason = "match the pinned ring provider used by reqwest and ldap3"
            )]
            let provider = rustls::crypto::ring::default_provider();
            Ok::<_, rustls::Error>(Arc::new(
                ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ))
        })
        .await
        .map_err(|_| "failed to load TLS roots")?
        .map_err(|_| "invalid TLS configuration")?;
        CONFIG.get_or_init(|| config).clone()
    };
    let name = ServerName::try_from(host.to_owned()).map_err(|_| "invalid TLS server name")?;
    Ok(Box::new(
        TlsConnector::from(config)
            .connect(name, stream)
            .await
            .map_err(|_| "SMTP TLS handshake failed")?,
    ))
}

async fn command(conn: &mut Connection, line: &str, expected: u16) -> Result<String, String> {
    if !line.is_empty() {
        conn.write_all(format!("{line}\r\n").as_bytes())
            .await
            .map_err(|_| "SMTP write failed")?;
        conn.flush().await.map_err(|_| "SMTP flush failed")?;
    }
    let mut reply = String::new();
    for _ in 0..64 {
        let mut part = String::new();
        (&mut *conn)
            .take(4096)
            .read_line(&mut part)
            .await
            .map_err(|_| "SMTP read failed")?;
        let code = part
            .get(..3)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or("invalid SMTP reply")?;
        if !part.ends_with('\n') || !matches!(part.as_bytes().get(3), Some(b' ' | b'-')) {
            return Err("invalid SMTP reply".into());
        }
        if code != expected && !(line.starts_with("RCPT TO:") && code == 251) {
            return Err(format!("SMTP status {code}"));
        }
        reply.push_str(part[4..].trim_end());
        if part.as_bytes()[3] == b' ' {
            return Ok(reply);
        }
        reply.push('\n');
    }
    Err("too many SMTP reply lines".into())
}

fn display_name(name: &str) -> String {
    if name.is_ascii() {
        return name.into();
    }
    let mut out = String::from("=?utf-8?q?");
    let mut len = 0;
    for ch in name.chars() {
        let mut encoded = String::new();
        for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
            match byte {
                b' ' => encoded.push('_'),
                33..=126 if !b"=?_".contains(&byte) => encoded.push(byte as char),
                _ => encoded.push_str(&format!("={byte:02X}")),
            }
        }
        if len + encoded.len() > 63 {
            out.push_str("?= =?utf-8?q?");
            len = 0;
        }
        len += encoded.len();
        out.push_str(&encoded);
    }
    out + "?="
}

impl Config {
    async fn authenticate(&self, conn: &mut Connection, secure: bool) -> Result<(), String> {
        if self.authentication == "AUTHENTICATION_NONE"
            || (self.username.is_empty() && self.password.is_empty())
        {
            return Ok(());
        }
        let user = &self.username;
        let password = &self.password;
        match self.authentication.as_str() {
            "CRAM_MD5" => {
                let challenge = command(conn, "AUTH CRAM-MD5", 334).await?;
                let mut mac = Hmac::<md5::Md5>::new_from_slice(password.as_bytes())
                    .map_err(|_| "invalid SMTP key")?;
                mac.update(
                    &B64.decode(challenge)
                        .map_err(|_| "invalid SMTP challenge")?,
                );
                let digest = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
                command(conn, &B64.encode(format!("{user} {digest}")), 235).await?;
            }
            mechanism => {
                if !secure && !matches!(self.host.as_str(), "localhost" | "127.0.0.1" | "::1") {
                    return Err("unencrypted SMTP authentication refused".into());
                }
                if mechanism == "LOGIN" {
                    let prompt = command(conn, "AUTH LOGIN", 334).await?;
                    if !B64
                        .decode(prompt)
                        .unwrap_or_default()
                        .eq_ignore_ascii_case(b"username:")
                    {
                        return Err("invalid SMTP username prompt".into());
                    }
                    let prompt = command(conn, &B64.encode(user), 334).await?;
                    if !B64
                        .decode(prompt)
                        .unwrap_or_default()
                        .eq_ignore_ascii_case(b"password:")
                    {
                        return Err("invalid SMTP password prompt".into());
                    }
                    command(conn, &B64.encode(password), 235).await?;
                } else {
                    let response = B64.encode(format!("\0{user}\0{password}"));
                    command(conn, &format!("AUTH PLAIN {response}"), 235).await?;
                }
            }
        }
        Ok(())
    }

    pub async fn send(
        &self,
        setting: &Setting,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), String> {
        static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
        timeout(Duration::from_secs(30), async {
            let _permit = LIMIT.acquire().await.map_err(|_| "SMTP unavailable")?;
            self.deliver(setting, to, subject, body).await
        })
        .await
        .map_err(|_| "SMTP timeout")?
    }

    async fn deliver(
        &self,
        setting: &Setting,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), String> {
        let from = &setting.from;
        if [from.as_str(), &setting.from_name, to, subject]
            .iter()
            .any(|v| v.contains(['\r', '\n', '\0']))
        {
            return Err("invalid mail header".into());
        }
        let port = u16::try_from(self.port).map_err(|_| "invalid SMTP port")?;
        let stream = timeout(
            Duration::from_secs(10),
            TcpStream::connect((self.host.as_str(), port)),
        )
        .await
        .map_err(|_| "SMTP connect timeout")?
        .map_err(|_| "failed to connect to SMTP server")?;
        let implicit = self.encryption == "SSL_TLS";
        let stream: Stream = Box::new(stream);
        let mut conn = BufReader::new(if implicit {
            tls(stream, &self.host).await?
        } else {
            stream
        });
        command(&mut conn, "", 220).await?;
        let mut hello = match command(&mut conn, "EHLO localhost", 250).await {
            Ok(extensions) => extensions,
            Err(e) if e.starts_with("SMTP status ") => {
                command(&mut conn, "HELO localhost", 250).await?;
                String::new()
            }
            Err(e) => return Err(e),
        };
        if self.encryption == "STARTTLS" {
            command(&mut conn, "STARTTLS", 220).await?;
            conn = BufReader::new(tls(conn.into_inner(), &self.host).await?);
            hello = command(&mut conn, "EHLO localhost", 250).await?;
        }
        self.authenticate(&mut conn, implicit || self.encryption == "STARTTLS")
            .await
            .map_err(|e| format!("SMTP authentication failed: {e}"))?;
        let mut mail = format!("MAIL FROM:<{from}>");
        for (extension, suffix) in [("8BITMIME", " BODY=8BITMIME"), ("SMTPUTF8", " SMTPUTF8")] {
            if hello
                .lines()
                .skip(1)
                .any(|s| s.split_whitespace().next() == Some(extension))
            {
                mail.push_str(suffix);
            }
        }
        command(&mut conn, &mail, 250).await?;
        command(&mut conn, &format!("RCPT TO:<{to}>"), 250).await?;
        command(&mut conn, "DATA", 354).await?;
        let sender = if setting.from_name.is_empty() {
            from.clone()
        } else {
            format!("{} <{from}>", display_name(&setting.from_name))
        };
        let body = body
            .lines()
            .map(|line| {
                if line.starts_with('.') {
                    format!(".{line}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        let message = format!(
            "From: {sender}\r\nTo: {to}\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n."
        );
        command(&mut conn, &message, 250).await?;
        command(&mut conn, "QUIT", 221).await?;
        Ok(())
    }
}
