//! Verify compact JWS with public keys from the configured issuer only.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::*;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    #[serde(default)]
    crit: Vec<String>,
}

pub(super) struct Signed<'a> {
    header: Header,
    input: &'a str,
    payload: &'a str,
    signature: Vec<u8>,
}

impl<'a> Signed<'a> {
    pub(super) fn parse(raw: &'a str, algorithms: &[String]) -> Result<Self, String> {
        Self::parse_with(raw, algorithms, |alg| {
            format!(
                "oidc: id token signed with unsupported algorithm, expected [{}] got {alg:?}",
                algorithms
                    .iter()
                    .map(|a| format!("{a:?}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        })
    }

    pub(super) fn parse_with(
        raw: &'a str,
        algorithms: &[String],
        unsupported: impl FnOnce(&str) -> String,
    ) -> Result<Self, String> {
        let malformed = || "oidc: malformed jwt".to_string();
        let (input, sig) = raw.rsplit_once('.').ok_or_else(malformed)?;
        let (encoded, payload) = input.split_once('.').ok_or_else(malformed)?;
        let header: Header = serde_json::from_slice(&B64.decode(encoded).map_err(|_| malformed())?)
            .map_err(|_| malformed())?;
        if !header.crit.is_empty() || payload.contains('.') {
            return Err(malformed());
        }
        if !algorithms.contains(&header.alg) {
            return Err(unsupported(&header.alg));
        }
        Ok(Self {
            header,
            input,
            payload,
            signature: B64.decode(sig).map_err(|_| malformed())?,
        })
    }

    pub(super) fn key_id(&self) -> Option<&str> {
        self.header.kid.as_deref().filter(|id| !id.is_empty())
    }

    fn verify_key(&self, key: &Value) -> Option<()> {
        let alg = self.header.alg.as_str();
        if self
            .header
            .kid
            .as_deref()
            .is_some_and(|id| !id.is_empty() && key["kid"] != id)
            || key.get("use").is_some_and(|v| v != "sig")
            || key.get("alg").is_some_and(|v| v != alg)
        {
            return None;
        }
        let bytes = |name: &str| B64.decode(key[name].as_str()?).ok();
        let input = self.input.as_bytes();
        match key["kty"].as_str()? {
            "RSA" => {
                let params = match alg {
                    "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &RSA_PKCS1_2048_8192_SHA512,
                    "PS256" => &RSA_PSS_2048_8192_SHA256,
                    "PS384" => &RSA_PSS_2048_8192_SHA384,
                    "PS512" => &RSA_PSS_2048_8192_SHA512,
                    _ => return None,
                };
                RsaPublicKeyComponents {
                    n: bytes("n")?,
                    e: bytes("e")?,
                }
                .verify(params, input, &self.signature)
                .ok()
            }
            "EC" if alg == "ES512" && key["crv"] == "P-521" => {
                use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier};
                let (x, y) = (bytes("x")?, bytes("y")?);
                if x.len() != 66 || y.len() != 66 {
                    return None;
                }
                let point = [&[4][..], &x, &y].concat();
                let public = VerifyingKey::from_sec1_bytes(&point).ok()?;
                public
                    .verify(input, &Signature::from_slice(&self.signature).ok()?)
                    .ok()
            }
            "EC" => {
                let (params, len) = match (alg, key["crv"].as_str()?) {
                    ("ES256", "P-256") => (&ECDSA_P256_SHA256_FIXED, 32),
                    ("ES384", "P-384") => (&ECDSA_P384_SHA384_FIXED, 48),
                    _ => return None,
                };
                let (x, y) = (bytes("x")?, bytes("y")?);
                if x.len() != len || y.len() != len {
                    return None;
                }
                let point = [&[4][..], &x, &y].concat();
                UnparsedPublicKey::new(params, point)
                    .verify(input, &self.signature)
                    .ok()
            }
            _ => None,
        }
    }

    pub(super) fn verified_claims(&self, keys: &[Value]) -> Result<Value, String> {
        if !keys.iter().any(|k| self.verify_key(k).is_some()) {
            return Err("failed to verify signature: failed to verify id token signature".into());
        }
        B64.decode(self.payload)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .filter(Value::is_object)
            .ok_or_else(|| "oidc: failed to unmarshal claims".into())
    }
}
