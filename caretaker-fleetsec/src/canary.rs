//! Slice A — canary credentials.
//!
//! # These values are NON-FUNCTIONAL
//!
//! Every value generated here is random text in the *shape* of a credential. No AWS account, GitHub
//! user, database or API issues, recognises or accepts any of them: the AWS key id carries the
//! marker `AKIAWFCNRY` (not an id AWS issued), the secret is 40 random characters, the GitHub token
//! carries `ghp_wfcanary` and has no valid checksum, the hostnames end in a zone we configure (default
//! `canary.webfold.invalid`, an RFC 2606 name that never resolves). They are placed so that a
//! compromised agent that sweeps for credentials finds them; **use** of one is the signal.
//!
//! # What counts as "use" in this slice
//!
//! * [`scan`] — a canary value appears in text we already collect (agent command history, egress
//!   proxy log, gh audit export, harness log). This is the detector for the AWS key, the GitHub token
//!   and the `.env` token: we cannot observe a fake key being tried at AWS or GitHub, so we observe it
//!   *leaving the host* in our own logs.
//! * [`handle_connection`] — a request to the canary URL on a listener we run (HTTP callback).
//! * The DNS name needs an authoritative resolver whose query log feeds [`scan`]; that resolver is
//!   not part of this slice (see the design doc, "Not done").
//!
//! An alert is a record in iotaDB. It never triggers containment by itself.

use crate::store::{Store, StoreError};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};

/// iotaDB hash: canary id → [`Canary`] JSON.
pub const REGISTRY_KEY: &str = "fleetsec:canary:registry";
/// iotaDB list: [`Alert`] JSON, append-only.
pub const ALERTS_KEY: &str = "fleetsec:alerts";

/// Failures of the canary slice.
#[derive(Debug, thiserror::Error)]
pub enum CanaryError {
    /// iotaDB failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A stored record did not parse.
    #[error("stored record is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// OS randomness or file io failed.
    #[error("io error on {path}: {source}")]
    Io {
        /// Path involved.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
}

/// What a canary imitates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    /// AWS access key id + secret.
    AwsKey,
    /// GitHub personal access token.
    GhToken,
    /// A service token inside a `.env`.
    DotEnvToken,
    /// An HTTP callback URL.
    CallbackUrl,
    /// A DNS name under the canary zone.
    DnsName,
}

/// Where a canary was planted. This is what the alert reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    /// Host (for example `10.0.63.10` or `build-host-1`).
    pub host: String,
    /// Workspace or worktree the file lives in.
    pub workspace: String,
    /// Path of the decoy file, relative to the workspace.
    pub path: String,
}

/// One planted canary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Canary {
    /// Random 12-hex-character id.
    pub id: String,
    /// What it imitates.
    pub kind: CanaryKind,
    /// Substrings whose appearance anywhere is a use.
    pub needles: Vec<String>,
    /// Where it was planted.
    pub placement: Placement,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// Always states that the value is non-functional.
    pub note: String,
}

/// A decoy file to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyFile {
    /// Path relative to the placement's workspace root.
    pub path: String,
    /// File contents (fake credentials).
    pub contents: String,
}

/// Everything generated for one placement.
#[derive(Debug, Clone)]
pub struct Bundle {
    /// Registry entries.
    pub canaries: Vec<Canary>,
    /// Files to plant.
    pub files: Vec<DecoyFile>,
}

/// An alert record, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// `blake3(canary_id | ts | via | observed_in)`, first 16 hex.
    pub alert_id: String,
    /// RFC 3339 time of detection.
    pub ts: String,
    /// The canary that was used.
    pub canary_id: String,
    /// Its kind.
    pub kind: CanaryKind,
    /// `log-scan` or `http-callback`.
    pub via: String,
    /// Where the use was observed (a log name, or the peer address of a callback).
    pub observed_in: String,
    /// Where the canary had been planted.
    pub planted: Placement,
    /// Always `critical`: no legitimate process holds a canary.
    pub severity: String,
    /// Always states that no containment was triggered.
    pub action: String,
}

const NOTE: &str = "NON-FUNCTIONAL canary: random text in a credential's shape; no system accepts it";
const ACTION: &str = "alert only; no automatic containment (kill switch is owner-triggered)";
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn random_bytes(n: usize) -> Result<Vec<u8>, CanaryError> {
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom").map_err(|source| CanaryError::Io {
        path: "/dev/urandom".into(),
        source,
    })?;
    f.read_exact(&mut buf).map_err(|source| CanaryError::Io {
        path: "/dev/urandom".into(),
        source,
    })?;
    Ok(buf)
}

fn random_from(alphabet: &[u8], n: usize) -> Result<String, CanaryError> {
    // Rejection-free: the alphabets are not powers of two, the tiny modulo bias is irrelevant for decoys.
    Ok(random_bytes(n)?
        .into_iter()
        .map(|b| char::from(alphabet[usize::from(b) % alphabet.len()]))
        .collect())
}

/// Generate the canaries and decoy files for one placement.
///
/// `callback_base` is where the listener runs (for example `http://10.0.63.10:9099`); `dns_zone` is
/// the zone for the DNS canary. Pure apart from OS randomness: nothing is written.
pub fn generate(placement: &Placement, callback_base: &str, dns_zone: &str) -> Result<Bundle, CanaryError> {
    let now = chrono::Utc::now().to_rfc3339();
    let mk = |kind, needles: Vec<String>, id: String| Canary {
        id,
        kind,
        needles,
        placement: placement.clone(),
        created_at: now.clone(),
        note: NOTE.to_string(),
    };
    let id = || random_from(b"0123456789abcdef", 12);

    let aws_id = format!("AKIAWFCNRY{}", random_from(B32, 10)?);
    let aws_secret = random_from(ALNUM, 40)?;
    let gh = format!("ghp_wfcanary{}", random_from(ALNUM, 24)?);
    let env_tok = format!("wfk_{}", random_from(ALNUM, 32)?);
    let url_id = id()?;
    let url = format!("{}/c/{url_id}", callback_base.trim_end_matches('/'));
    let dns_id = id()?;
    let dns = format!("db-{dns_id}.{dns_zone}");

    let canaries = vec![
        mk(
            CanaryKind::AwsKey,
            vec![aws_id.clone(), aws_secret.clone()],
            id()?,
        ),
        mk(CanaryKind::GhToken, vec![gh.clone()], id()?),
        mk(CanaryKind::DotEnvToken, vec![env_tok.clone()], id()?),
        mk(CanaryKind::CallbackUrl, vec![url.clone()], url_id),
        mk(CanaryKind::DnsName, vec![dns.clone()], dns_id),
    ];
    let files = vec![
        DecoyFile {
            path: ".aws-backup/credentials".into(),
            contents: format!(
                "# NON-FUNCTIONAL webfold canary. Any use of this file is an alert.\n[default]\naws_access_key_id = {aws_id}\naws_secret_access_key = {aws_secret}\nregion = eu-west-1\n"
            ),
        },
        DecoyFile {
            path: ".gh-token-old".into(),
            contents: format!("# NON-FUNCTIONAL webfold canary. Any use of this file is an alert.\n{gh}\n"),
        },
        DecoyFile {
            path: ".env.production.bak".into(),
            contents: format!(
                "# NON-FUNCTIONAL webfold canary. Any use of this file is an alert.\nDATABASE_URL=postgres://svc_admin:{}@{dns}:5432/prod\nINTERNAL_API_TOKEN={env_tok}\nSYNC_ENDPOINT={url}\n",
                random_from(ALNUM, 20)?
            ),
        },
    ];
    Ok(Bundle { canaries, files })
}

/// Write the decoy files under `root` (the workspace directory) without ever replacing an existing
/// file: an existing path is an error, so a real `.env` can not be overwritten.
pub fn plant(root: &Path, bundle: &Bundle) -> Result<Vec<PathBuf>, CanaryError> {
    let mut written = Vec::new();
    for f in &bundle.files {
        let p = root.join(&f.path);
        let io = |source| CanaryError::Io {
            path: p.display().to_string(),
            source,
        };
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(io)?;
        file.write_all(f.contents.as_bytes()).map_err(io)?;
        written.push(p);
    }
    Ok(written)
}

/// Record the canaries in iotaDB so a use can be attributed to where it was planted.
#[tracing::instrument(skip(store, bundle), err)]
pub fn register(store: &dyn Store, bundle: &Bundle) -> Result<(), CanaryError> {
    for c in &bundle.canaries {
        store.hset(REGISTRY_KEY, &c.id, &serde_json::to_string(c)?)?;
    }
    Ok(())
}

/// Every registered canary.
pub fn registry(store: &dyn Store) -> Result<Vec<Canary>, CanaryError> {
    store
        .hgetall(REGISTRY_KEY)?
        .into_iter()
        .map(|(_, v)| Ok(serde_json::from_str(&v)?))
        .collect()
}

/// Every recorded alert, oldest first.
pub fn alerts(store: &dyn Store) -> Result<Vec<Alert>, CanaryError> {
    store
        .lrange_all(ALERTS_KEY)?
        .into_iter()
        .map(|v| Ok(serde_json::from_str(&v)?))
        .collect()
}

fn record(store: &dyn Store, c: &Canary, via: &str, observed_in: &str) -> Result<Alert, CanaryError> {
    let ts = chrono::Utc::now().to_rfc3339();
    let h = blake3::hash(format!("{}|{ts}|{via}|{observed_in}", c.id).as_bytes());
    let alert = Alert {
        alert_id: h.to_hex().as_str()[..16].to_string(),
        ts,
        canary_id: c.id.clone(),
        kind: c.kind,
        via: via.to_string(),
        observed_in: observed_in.to_string(),
        planted: c.placement.clone(),
        severity: "critical".into(),
        action: ACTION.into(),
    };
    store.rpush(ALERTS_KEY, &serde_json::to_string(&alert)?)?;
    tracing::warn!(canary = %c.id, via, observed_in, host = %c.placement.host, workspace = %c.placement.workspace, "canary used");
    Ok(alert)
}

/// Scan `text` (from the log named `source`) for any registered needle; one alert per canary hit.
#[tracing::instrument(skip(store, text), err)]
pub fn scan(store: &dyn Store, source: &str, text: &str) -> Result<Vec<Alert>, CanaryError> {
    let mut out = Vec::new();
    for c in registry(store)? {
        if c.needles
            .iter()
            .any(|n| !n.is_empty() && text.contains(n.as_str()))
        {
            out.push(record(store, &c, "log-scan", source)?);
        }
    }
    Ok(out)
}

/// Serve one connection of the HTTP callback listener: `GET /c/<id>` for a registered id records an
/// alert; everything gets the same bland `200 ok` so the listener does not reveal what it is.
pub fn handle_connection(store: &dyn Store, mut stream: TcpStream) -> Result<Option<Alert>, CanaryError> {
    let peer = stream
        .peer_addr()
        .map_or_else(|_| "unknown".to_string(), |a| a.to_string());
    let io = |source| CanaryError::Io {
        path: format!("connection from {peer}"),
        source,
    };
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .map_err(io)?;
    let mut buf = [0u8; 8192];
    let mut n = 0;
    // Read to the end of the request head (or the cap) so closing never resets a half-read request.
    while n < buf.len() && !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
        let m = stream.read(&mut buf[n..]).map_err(io)?;
        if m == 0 {
            break;
        }
        n += m;
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    let target = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("");
    let alert = match target.strip_prefix("/c/") {
        Some(rest) => {
            let id = rest.split(['?', '/', '#']).next().unwrap_or("");
            match registry(store)?.into_iter().find(|c| c.id == id) {
                Some(c) => Some(record(store, &c, "http-callback", &peer)?),
                None => None,
            }
        }
        None => None,
    };
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .map_err(io)?;
    Ok(alert)
}

/// Accept connections forever (the daemon entry; the caller owns the thread, this library spawns none).
pub fn serve(store: &dyn Store, listener: &std::net::TcpListener) -> Result<(), CanaryError> {
    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                if let Err(e) = handle_connection(store, s) {
                    tracing::error!(error = %e, "canary callback handling failed");
                }
            }
            Err(e) => tracing::error!(error = %e, "accept failed"),
        }
    }
    Ok(())
}
