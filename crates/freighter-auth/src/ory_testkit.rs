//! Test support for [`crate::ory_backend`]: signing keys generated at run time (no key material is ever stored in the tree) and an
//! in-process JWKS endpoint on loopback standing in for `auth.webfold.ai`.
//!
//! Not for production use: enabled only by the `ory-testkit` feature.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// An ES256 signing key with a key id.
pub struct Signer {
    kid: String,
    encoding: EncodingKey,
    jwk: serde_json::Value,
}

/// What a minted token claims. `exp_in` and `nbf_in` are seconds from now (negative: in the past).
pub struct Claims<'a> {
    pub iss: &'a str,
    pub aud: &'a str,
    pub sub: &'a str,
    pub exp_in: i64,
    pub nbf_in: Option<i64>,
}

fn now() -> i64 {
    i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs()).expect("clock")
}

impl Signer {
    #[must_use]
    pub fn generate(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("generate an ES256 key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).expect("read the key back");
        let public = pair.public_key().as_ref();
        // Uncompressed point: 0x04 || x || y.
        let (x, y) = (&public[1..33], &public[33..65]);
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y),
        });
        Self { kid: kid.to_owned(), encoding: EncodingKey::from_ec_der(pkcs8.as_ref()), jwk }
    }

    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// A signed token; the caller must not print it.
    #[must_use]
    pub fn mint(&self, claims: &Claims<'_>) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        let mut body = serde_json::json!({
            "iss": claims.iss, "aud": [claims.aud], "sub": claims.sub,
            "iat": now(), "exp": now() + claims.exp_in,
        });
        if let Some(nbf) = claims.nbf_in {
            body["nbf"] = (now() + nbf).into();
        }
        jsonwebtoken::encode(&header, &body, &self.encoding).expect("sign")
    }
}

/// A loopback HTTP server that answers every request with the JWKS of `signers`.
pub struct Issuer {
    /// `http://127.0.0.1:<port>`: usable as `auth_issuer` (the backend allows plain http on loopback only).
    pub url: String,
}

impl Issuer {
    pub async fn start(signers: &[&Signer]) -> Self {
        Self::start_on(signers, 0).await
    }

    /// Like [`Issuer::start`] on a fixed loopback port (0 = any free port).
    pub async fn start_on(signers: &[&Signer], port: u16) -> Self {
        let body: Arc<str> = serde_json::json!({ "keys": signers.iter().map(|s| s.jwk.clone()).collect::<Vec<_>>() }).to_string().into();
        let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind loopback");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                let body = Arc::clone(&body);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self { url }
    }
}
