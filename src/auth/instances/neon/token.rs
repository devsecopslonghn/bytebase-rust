//! Go NewGCMWithRandomNonce places the 12-byte nonce before the ciphertext.
use super::Failure;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{aead, hmac};
use serde::{Deserialize, Serialize};

const DOMAIN: &str = "bytebase/neon-discovery/v1";
#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Cursor {
    pub v: u8,
    pub f: String,
    pub o: usize,
    pub p: String,
    pub i: usize,
    pub b: String,
    pub j: usize,
}
pub(super) struct Scope<'a> {
    pub secret: &'a str,
    pub workspace: &'a str,
    pub parent: &'a str,
    pub project: &'a str,
}
impl Scope<'_> {
    fn key(&self) -> Result<aead::LessSafeKey, Failure> {
        if self.secret.is_empty() {
            return Err(Failure::Token);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.secret.as_bytes());
        let tag = hmac::sign(&key, DOMAIN.as_bytes());
        Ok(aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, tag.as_ref()).map_err(|_| Failure::Token)?,
        ))
    }
    fn aad(&self) -> aead::Aad<Vec<u8>> {
        let json =
            serde_json::json!([DOMAIN, self.workspace, self.parent, self.project]).to_string();
        aead::Aad::from(
            json.replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029")
                .into_bytes(),
        )
    }
    pub fn decode(&self, token: &str) -> Result<Cursor, Failure> {
        if token.is_empty() {
            return Ok(Cursor {
                v: 1,
                f: self.project.to_owned(),
                ..Default::default()
            });
        }
        if token.len() > 65536 {
            return Err(Failure::Token);
        }
        let mut data = URL_SAFE_NO_PAD.decode(token).map_err(|_| Failure::Token)?;
        let (nonce, body) = data.split_at_mut_checked(12).ok_or(Failure::Token)?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| Failure::Token)?;
        let plain = self
            .key()?
            .open_in_place(nonce, self.aad(), body)
            .map_err(|_| Failure::Token)?;
        if plain.len() > 16384 {
            return Err(Failure::Token);
        }
        let raw = URL_SAFE_NO_PAD.decode(plain).map_err(|_| Failure::Token)?;
        let c: Cursor = serde_json::from_slice(&raw).map_err(|_| Failure::Token)?;
        if c.v != 1
            || c.f != self.project
            || c.i > 100
            || c.j > 100
            || (!self.project.is_empty() && (c.o != 0 || !c.p.is_empty() || c.i != 0))
        {
            return Err(Failure::Token);
        }
        Ok(c)
    }
    pub fn encode(&self, c: &Cursor) -> Result<String, Failure> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| Failure::Encode)?;
        let mut body = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(c).map_err(|_| Failure::Encode)?)
            .into_bytes();
        self.key()
            .map_err(|_| Failure::Encode)?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                self.aad(),
                &mut body,
            )
            .map_err(|_| Failure::Encode)?;
        let mut data = nonce.to_vec();
        data.extend(body);
        Ok(URL_SAFE_NO_PAD.encode(data))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tokens_bind_deployment_workspace_destination_and_filter() {
        let scope = Scope {
            secret: "fixture",
            workspace: "ws",
            parent: "projects/x",
            project: "db",
        };
        let mut c = scope.decode("").unwrap();
        c.j = 2;
        let t = scope.encode(&c).unwrap();
        assert_ne!(t, scope.encode(&c).unwrap());
        assert_eq!(scope.decode(&t).unwrap().j, 2);
        for other in [
            Scope {
                secret: "other",
                ..scope
            },
            Scope {
                workspace: "other",
                ..scope
            },
            Scope {
                parent: "",
                ..scope
            },
            Scope {
                project: "",
                ..scope
            },
        ] {
            assert!(other.decode(&t).is_err());
        }
        c.j = 101;
        assert!(scope.decode(&scope.encode(&c).unwrap()).is_err());
    }
}
