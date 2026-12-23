//! OpenBao transit: the ML-DSA-87 policy signing key lives in OpenBao, not on a host.
//!
//! The owner's ruling (19 Dec, e17187) is that the policy signing key belongs in our OpenBao
//! instance. OpenBao 2.7's transit engine supports ML-DSA (FIPS 204) as key types
//! `mldsa-44/65/87`, with generate/import/export and pure sign/verify. This module is the client:
//!
//! * [`OpenBaoTransit::connect`] reads the key's public half once (`transit/export/public-key`),
//!   refuses anything but `mldsa-87`, and keeps the key id [`caretaker_evidence::key_id_for`]
//!   computes from it. The record's `signing_key_id` is that id, exactly as the seed signer's is.
//! * [`OpenBaoTransit::sign`] posts the canonical bytes
//!   ([`SignedEvidence::message_for_signing`], the same bytes the seed signer signs) to
//!   `transit/sign/<key>` with `prehashed: false` - the pure ML-DSA form - and hex-encodes the
//!   returned signature. The [`crate::TrustedKeys`] verifier is untouched: it sees the same
//!   envelope either way.
//! * [`create_transit_key`] is `caretakerctl policy keygen --transit`: it creates a non-exportable
//!   `mldsa-87` key and returns the public half for the anchor. It never handles a seed.
//!
//! **What is never here.** The token is read from `OPENBAO_TOKEN_FILE` (owner-only, checked before
//! it is read) or `OPENBAO_TOKEN`, is held in a private field, and appears in no error, no `Debug`
//! and no log. The private key never leaves OpenBao: the key is created `exportable=false`, so
//! even a holder of the token cannot export it through this API. There is no fallback to a seed
//! file: a call that cannot reach OpenBao returns a typed [`SignError`], and the engine records a
//! `signing-failed` refusal instead of a signed receipt.

use std::fmt;

use base64::Engine as _;
use caretaker_evidence::{key_id_for, EvidenceEvent, SignedEvidence};
use serde_json::{json, Value};
use tracing::instrument;

use crate::signing::{RecordSigner, SignError};

/// ML-DSA-87's public key length (FIPS 204): the 2,592 bytes the anchor PEM carries.
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;

/// The address environment variable OpenBao's own client uses.
pub const ADDR_ENV: &str = "OPENBAO_ADDR";
/// A file holding the token, mode 0400 (or 0600); checked before it is read.
pub const TOKEN_FILE_ENV: &str = "OPENBAO_TOKEN_FILE";
/// The token itself, for a process whose environment is already owner-only.
pub const TOKEN_ENV: &str = "OPENBAO_TOKEN";

const KEY_TYPE: &str = "mldsa-87";
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Why an OpenBao call could not run. A refusal by OpenBao is not this: see the module doc.
#[derive(Debug, thiserror::Error)]
pub enum OpenBaoError {
    #[error("not a transit signing key spec: {0:?} (expected `transit:<address>/v1/transit/keys/<key-name>` or `transit:<key-name>` with {ADDR_ENV})")]
    InvalidSpec(String),

    #[error("no OpenBao address: put it in the spec (`transit:<address>/...`) or set {ADDR_ENV}")]
    NoAddress,

    #[error("no OpenBao token: set {TOKEN_FILE_ENV} (an owner-only file) or {TOKEN_ENV}")]
    NoToken,

    #[error("OpenBao token file {path}: {message}")]
    TokenFile { path: String, message: String },

    #[error("OpenBao {address} answered HTTP {status}: {detail}")]
    Http {
        address: String,
        status: u16,
        detail: String,
    },

    #[error("OpenBao {address} could not be reached: {message}")]
    Transport { address: String, message: String },

    #[error("OpenBao {address} answered something this client does not understand: {message}")]
    Malformed { address: String, message: String },

    /// The key exists but is another algorithm: refused by name, never used as ML-DSA.
    #[error("transit key {key_name:?} is {actual}, not {KEY_TYPE}: refusing it by name")]
    KeyType { key_name: String, actual: String },

    #[error("transit key {key_name:?}: public key is {actual} bytes, expected {expected} for {KEY_TYPE}")]
    PublicKeyLength {
        key_name: String,
        expected: usize,
        actual: usize,
    },
}

/// Where a transit key lives and what it is called, without a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitEndpoint {
    /// The server's API root, without the trailing `/v1` (e.g. `https://bao.example:8200`).
    pub address: String,
    pub key_name: String,
}

impl TransitEndpoint {
    /// Parse `transit:<address>/v1/transit/keys/<name>`, `transit:<address>/transit/keys/<name>`,
    /// `transit:<address>/<name>`, or `transit:<name>` with the address from `openbao_addr`.
    pub fn parse(spec: &str, openbao_addr: Option<&str>) -> Result<Self, OpenBaoError> {
        let rest = spec
            .strip_prefix("transit:")
            .ok_or_else(|| OpenBaoError::InvalidSpec(spec.to_owned()))?
            .trim()
            .trim_end_matches('/');
        let (address, key_name): (String, &str) =
            if let Some((base, key)) = rest.split_once("/v1/transit/keys/") {
                (base.to_owned(), key)
            } else if let Some((base, key)) = rest.split_once("/transit/keys/") {
                (base.to_owned(), key)
            } else if let Some((scheme, after)) = rest.split_once("://") {
                // `transit:<address>/<key>`: split after the authority, so the `//` of the scheme
                // is not a path separator and a bare address has no key at all.
                let (authority, key) = after
                    .split_once('/')
                    .ok_or_else(|| OpenBaoError::InvalidSpec(spec.to_owned()))?;
                (format!("{scheme}://{authority}"), key)
            } else {
                (openbao_addr.unwrap_or("").to_owned(), rest)
            };
        let key_name = key_name.trim();
        if key_name.is_empty() || key_name.contains('/') || key_name.chars().any(char::is_whitespace) {
            return Err(OpenBaoError::InvalidSpec(spec.to_owned()));
        }
        let address = address.trim().trim_end_matches('/');
        let address = address.strip_suffix("/v1").unwrap_or(address);
        if address.is_empty() {
            return Err(OpenBaoError::NoAddress);
        }
        Ok(Self {
            address: address.to_owned(),
            key_name: key_name.to_owned(),
        })
    }

    /// The API root every request is built on.
    fn api(&self) -> String {
        format!("{}/v1", self.address)
    }
}

/// Read a token file after checking nobody but its owner can read it (the rule ssh applies to
/// private keys). The contents are returned; they are never formatted into an error.
pub fn read_token_file(path: &std::path::Path) -> Result<String, OpenBaoError> {
    let shown = path.display().to_string();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| OpenBaoError::TokenFile {
                path: shown.clone(),
                message: e.to_string(),
            })?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(OpenBaoError::TokenFile {
                path: shown,
                message: format!(
                    "mode {mode:04o} lets group or other users read it; a token others can read is not a secret (chmod 400)"
                ),
            });
        }
    }
    let text = std::fs::read_to_string(path).map_err(|e| OpenBaoError::TokenFile {
        path: shown,
        message: e.to_string(),
    })?;
    let token = text.trim().to_owned();
    if token.is_empty() {
        return Err(OpenBaoError::NoToken);
    }
    Ok(token)
}

/// The token from `OPENBAO_TOKEN_FILE` (preferred: a file can be 0400) or `OPENBAO_TOKEN`.
pub fn token_from_env() -> Result<String, OpenBaoError> {
    if let Some(path) = std::env::var_os(TOKEN_FILE_ENV) {
        return read_token_file(std::path::Path::new(&path));
    }
    match std::env::var(TOKEN_ENV) {
        Ok(token) if !token.trim().is_empty() => Ok(token.trim().to_owned()),
        _ => Err(OpenBaoError::NoToken),
    }
}

/// The address from the spec, else `OPENBAO_ADDR`, else no address.
pub fn address_from_env() -> Option<String> {
    std::env::var(ADDR_ENV).ok().filter(|a| !a.trim().is_empty())
}

/// One HTTP client per backend; the token stays in this struct.
struct Client {
    http: reqwest::blocking::Client,
    endpoint: TransitEndpoint,
    token: String,
}

impl Client {
    fn new(endpoint: TransitEndpoint, token: String) -> Result<Self, OpenBaoError> {
        if token.trim().is_empty() {
            return Err(OpenBaoError::NoToken);
        }
        let http = reqwest::blocking::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| OpenBaoError::Transport {
                address: endpoint.address.clone(),
                message: e.to_string(),
            })?;
        Ok(Self {
            http,
            endpoint,
            token,
        })
    }

    fn get(&self, path: &str) -> Result<Value, OpenBaoError> {
        let url = format!("{}/{}", self.endpoint.api(), path);
        let response = self
            .http
            .get(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .map_err(|e| OpenBaoError::Transport {
                address: self.endpoint.address.clone(),
                // reqwest's error names the URL, never a header.
                message: e.to_string(),
            })?;
        self.value(response)
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value, OpenBaoError> {
        let url = format!("{}/{}", self.endpoint.api(), path);
        let response = self
            .http
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .json(body)
            .send()
            .map_err(|e| OpenBaoError::Transport {
                address: self.endpoint.address.clone(),
                message: e.to_string(),
            })?;
        self.value(response)
    }

    fn value(&self, response: reqwest::blocking::Response) -> Result<Value, OpenBaoError> {
        let status = response.status().as_u16();
        let text = response.text().unwrap_or_default();
        if !(200..300).contains(&status) {
            let detail: String = text.chars().take(300).collect();
            return Err(OpenBaoError::Http {
                address: self.endpoint.address.clone(),
                status,
                detail,
            });
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| OpenBaoError::Malformed {
            address: self.endpoint.address.clone(),
            message: e.to_string(),
        })
    }

    /// The public half of a transit key, the key type checked, and the version it belongs to.
    fn public_key(&self) -> Result<(u32, Vec<u8>), OpenBaoError> {
        let value = self.get(&format!("transit/export/public-key/{}", self.endpoint.key_name))?;
        let data = value.get("data").ok_or_else(|| OpenBaoError::Malformed {
            address: self.endpoint.address.clone(),
            message: "the export answer has no data".to_owned(),
        })?;
        let key_type = data.get("type").and_then(Value::as_str).unwrap_or("");
        if key_type != KEY_TYPE {
            return Err(OpenBaoError::KeyType {
                key_name: self.endpoint.key_name.clone(),
                actual: if key_type.is_empty() {
                    "of an unknown type".to_owned()
                } else {
                    key_type.to_owned()
                },
            });
        }
        let keys = data
            .get("keys")
            .and_then(Value::as_object)
            .ok_or_else(|| OpenBaoError::Malformed {
                address: self.endpoint.address.clone(),
                message: "the export answer has no keys".to_owned(),
            })?;
        // No rotation yet (it is out of scope): the highest version is the one a fresh sign uses.
        let (version, encoded) = keys
            .iter()
            .filter_map(|(v, k)| Some((v.parse::<u32>().ok()?, k.as_str()?)))
            .max_by_key(|(v, _)| *v)
            .ok_or_else(|| OpenBaoError::Malformed {
                address: self.endpoint.address.clone(),
                message: "the export answer holds no key version".to_owned(),
            })?;
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| OpenBaoError::Malformed {
                address: self.endpoint.address.clone(),
                message: format!("the exported public key is not base64: {e}"),
            })?;
        if public_key.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
            return Err(OpenBaoError::PublicKeyLength {
                key_name: self.endpoint.key_name.clone(),
                expected: ML_DSA_87_PUBLIC_KEY_BYTES,
                actual: public_key.len(),
            });
        }
        Ok((version, public_key))
    }
}

/// The OpenBao transit signing backend. Holds a token, never a private key.
pub struct OpenBaoTransit {
    client: Client,
    key_version: u32,
    signing_key_id: String,
    public_key: Vec<u8>,
}

impl fmt::Debug for OpenBaoTransit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoTransit")
            .field("address", &self.client.endpoint.address)
            .field("key_name", &self.client.endpoint.key_name)
            .field("key_version", &self.key_version)
            .field("signing_key_id", &self.signing_key_id)
            .finish_non_exhaustive()
    }
}

impl OpenBaoTransit {
    /// Connect with an explicit endpoint and token: read the public key and pin the key id.
    pub fn connect(endpoint: TransitEndpoint, token: String) -> Result<Self, OpenBaoError> {
        let client = Client::new(endpoint, token)?;
        let (key_version, public_key) = client.public_key()?;
        let signing_key_id = key_id_for(&public_key);
        Ok(Self {
            client,
            key_version,
            signing_key_id,
            public_key,
        })
    }

    /// Connect from a spec and the environment ([`ADDR_ENV`], [`TOKEN_FILE_ENV`] / [`TOKEN_ENV`]).
    pub fn connect_from_env(spec: &str) -> Result<Self, OpenBaoError> {
        let endpoint = TransitEndpoint::parse(spec, address_from_env().as_deref())?;
        Self::connect(endpoint, token_from_env()?)
    }

    /// Sign arbitrary bytes through the same transit key and the same policy path the policy
    /// records use (item 654): the update manifest is a document, not an evidence event, so it
    /// goes through the raw form of the same call. Returns the signature as hex, the form the
    /// evidence envelope carries; the key version is pinned exactly as [`RecordSigner::sign`]
    /// pins it, and there is no fallback to any local key.
    #[instrument(skip_all, err, fields(key = %self.client.endpoint.key_name))]
    pub fn sign_bytes(&self, message: &[u8]) -> Result<String, OpenBaoError> {
        let body = json!({
            "input": base64::engine::general_purpose::STANDARD.encode(message),
            "prehashed": false,
        });
        let path = format!("transit/sign/{}", self.client.endpoint.key_name);
        let value = self.client.post(&path, &body)?;
        Self::signature_hex(
            &value,
            self.key_version,
            &self.client.endpoint.key_name,
            &self.client.endpoint.address,
        )
    }

    /// The signature OpenBao returned, as the hex string the evidence envelope carries.
    fn signature_hex(
        value: &Value,
        key_version: u32,
        key_name: &str,
        address: &str,
    ) -> Result<String, OpenBaoError> {
        let data = value.get("data").ok_or_else(|| OpenBaoError::Malformed {
            address: address.to_owned(),
            message: "the sign answer has no data".to_owned(),
        })?;
        let returned_version = data.get("key_version").and_then(Value::as_u64).unwrap_or(0);
        if returned_version != u64::from(key_version) {
            return Err(OpenBaoError::Malformed {
                address: address.to_owned(),
                message: format!(
                    "transit key {key_name:?} signed with version {returned_version}, not the pinned {key_version}: refusing the signature"
                ),
            });
        }
        let signature =
            data.get("signature")
                .and_then(Value::as_str)
                .ok_or_else(|| OpenBaoError::Malformed {
                    address: address.to_owned(),
                    message: "the sign answer has no signature".to_owned(),
                })?;
        // `vault:v1:<base64>` (OpenBao keeps Vault's wire prefix); the bytes are the signature.
        let encoded = signature.rsplit(':').next().unwrap_or(signature);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| OpenBaoError::Malformed {
                address: address.to_owned(),
                message: format!("the signature is not base64: {e}"),
            })?;
        Ok(hex::encode(bytes))
    }
}

impl RecordSigner for OpenBaoTransit {
    /// Sign the canonical bytes through transit. A failure is returned as [`SignError`], never as an
    /// envelope with an empty signature, and there is no fallback to a local seed.
    #[instrument(skip_all, err, fields(key = %self.client.endpoint.key_name))]
    fn sign(&self, event: &EvidenceEvent) -> Result<SignedEvidence, SignError> {
        let mut signed = SignedEvidence::from(event.clone());
        signed.signing_key_id = self.signing_key_id.clone();
        let message = signed.message_for_signing()?;
        let body = json!({
            "input": base64::engine::general_purpose::STANDARD.encode(&message),
            "prehashed": false,
        });
        let path = format!("transit/sign/{}", self.client.endpoint.key_name);
        let value = self.client.post(&path, &body)?;
        signed.signature = Self::signature_hex(
            &value,
            self.key_version,
            &self.client.endpoint.key_name,
            &self.client.endpoint.address,
        )?;
        Ok(signed)
    }

    fn signing_key_id(&self) -> &str {
        &self.signing_key_id
    }

    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }
}

/// The OpenBao policy a policy signer's token needs, as `docs/policy.md` shows it: update on
/// `transit/sign/<key>`, create/read/update on the key (create once, read for the type, update for
/// `config`), update on `transit/keys/<key>/config`, read on the public-key export. No other path.
pub fn signer_policy_hcl(key_name: &str) -> String {
    format!(
        "path \"transit/sign/{key_name}\" {{ capabilities = [\"update\"] }}\n\
         path \"transit/keys/{key_name}\" {{ capabilities = [\"create\", \"read\", \"update\"] }}\n\
         path \"transit/keys/{key_name}/config\" {{ capabilities = [\"update\"] }}\n\
         path \"transit/export/public-key/{key_name}\" {{ capabilities = [\"read\"] }}\n"
    )
}

/// What `caretakerctl policy keygen --transit` leaves behind: the key id and the public half.
#[derive(Debug, Clone)]
pub struct TransitKey {
    pub key_name: String,
    pub address: String,
    pub signing_key_id: String,
    pub public_key: Vec<u8>,
}

impl TransitKey {
    /// The anchor's PEM (`ML-DSA-87 PUBLIC KEY`, the raw 2,592 bytes base64).
    pub fn public_key_pem(&self) -> Vec<u8> {
        caretaker_evidence::verify::public_key_to_pem(&self.public_key)
    }
}

/// Create (or find) the transit key and return its public half. The key is `mldsa-87`,
/// non-exportable, with no plaintext backup and no deletion: the private half cannot leave OpenBao.
#[instrument(skip(token), fields(key = %endpoint.key_name))]
pub fn create_transit_key(endpoint: &TransitEndpoint, token: String) -> Result<TransitKey, OpenBaoError> {
    let client = Client::new(endpoint.clone(), token)?;
    let path = format!("transit/keys/{}", endpoint.key_name);
    client.post(
        &path,
        &json!({
            "type": KEY_TYPE,
            "exportable": false,
            "allow_plaintext_backup": false,
        }),
    )?;
    // `deletion_allowed` is a key config field, not a create field (create ignores it); set it
    // explicitly so a key made by an earlier tool cannot be deleted by accident.
    client.post(&format!("{path}/config"), &json!({ "deletion_allowed": false }))?;
    let (_, public_key) = client.public_key()?;
    Ok(TransitKey {
        key_name: endpoint.key_name.clone(),
        address: endpoint.address.clone(),
        signing_key_id: key_id_for(&public_key),
        public_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spec_names_the_address_and_the_key_in_every_documented_form() {
        let e = TransitEndpoint::parse(
            "transit:https://bao.example:8200/v1/transit/keys/harness-policy",
            None,
        )
        .unwrap();
        assert_eq!(
            e,
            TransitEndpoint {
                address: "https://bao.example:8200".to_owned(),
                key_name: "harness-policy".to_owned()
            }
        );
        assert_eq!(e.api(), "https://bao.example:8200/v1");
        for spec in [
            "transit:https://bao.example:8200/transit/keys/harness-policy",
            "transit:https://bao.example:8200/harness-policy",
            "transit:https://bao.example:8200/v1/transit/keys/harness-policy/",
        ] {
            assert_eq!(TransitEndpoint::parse(spec, None).unwrap(), e, "{spec}");
        }
        assert_eq!(
            TransitEndpoint::parse("transit:harness-policy", Some("https://bao.example:8200/v1")).unwrap(),
            TransitEndpoint {
                address: "https://bao.example:8200".to_owned(),
                key_name: "harness-policy".to_owned()
            }
        );
    }

    #[test]
    fn a_spec_without_an_address_or_a_key_is_refused_by_name() {
        let e = TransitEndpoint::parse("transit:harness-policy", None).unwrap_err();
        assert!(matches!(e, OpenBaoError::NoAddress), "{e}");
        let e = TransitEndpoint::parse("seed-file", None).unwrap_err();
        assert!(matches!(e, OpenBaoError::InvalidSpec(_)), "{e}");
        let e = TransitEndpoint::parse("transit:https://bao.example:8200/", None).unwrap_err();
        assert!(matches!(e, OpenBaoError::InvalidSpec(_)), "{e}");
        let e = TransitEndpoint::parse("transit:http://h:8200/v1/transit/keys/a/b", None).unwrap_err();
        assert!(
            matches!(e, OpenBaoError::InvalidSpec(_)),
            "a key name is one path segment: {e}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_others_can_read_is_refused_before_its_contents_are_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "s3cr3t-token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = read_token_file(&path).unwrap_err();
        let text = e.to_string();
        assert!(text.contains("0644"), "{text}");
        assert!(
            !text.contains("s3cr3t"),
            "the error must not carry the token: {text}"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_token_file(&path).unwrap(), "s3cr3t-token");
    }
}
