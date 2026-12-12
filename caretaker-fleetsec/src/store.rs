//! The durable store: iotaDB's RESP2 row face (`:6379`). Every write is journaled and fsynced by the
//! server before it replies (iotadb-server README, "Durability"), so a successful call here is durable.
//!
//! A std-only client, one connection per command: these are low-rate security records, and a
//! connection that cannot be made is an error the caller must treat as fail-closed.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Maximum bulk string or array size accepted from the server (guards a hostile or broken peer).
const MAX_BULK: usize = 16 * 1024 * 1024;
const MAX_ARRAY: usize = 1_000_000;

/// A store failure. Callers of security gates must treat every variant as "unknown" (fail-safe).
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The server could not be reached or the socket failed.
    #[error("iotaDB io error at {addr}: {source}")]
    Io {
        /// Address dialed.
        addr: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The server answered with a RESP error.
    #[error("iotaDB replied with an error: {0}")]
    Server(String),
    /// The reply did not parse as the RESP2 shape the command promises.
    #[error("malformed RESP reply: {0}")]
    Protocol(String),
    /// The server answered `-NOAUTH`: it requires authentication and this client has no key.
    #[error("iotaDB requires authentication (`{0}`) but no key is configured: set IOTADB_KEY_FILE to a file holding an iotaDB key with scope iotadb:access")]
    AuthRequired(String),
    /// The server refused the key this client sent.
    #[error("iotaDB refused this client's key (`{0}`): check the file named by IOTADB_KEY_FILE (tenant, scope iotadb:access, not revoked)")]
    AuthRejected(String),
    /// The client is misconfigured (for example `IOTADB_KEY_FILE` names an unreadable or empty file).
    #[error("{0}")]
    Config(String),
}

/// The environment variable naming the file that holds the iotaDB key.
pub const ENV_KEY_FILE: &str = "IOTADB_KEY_FILE";

/// Read an iotaDB key from `path`: the file's trimmed content, which must not be empty. The key is never echoed.
pub fn read_key_file(path: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("{ENV_KEY_FILE}: cannot read {path}: {e}"))?;
    let key = raw.trim();
    if key.is_empty() {
        return Err(format!("{ENV_KEY_FILE}: {path} is empty"));
    }
    Ok(key.to_string())
}

/// The five operations the fleet-security records need.
pub trait Store {
    /// Append to a list.
    fn rpush(&self, key: &str, value: &str) -> Result<(), StoreError>;
    /// Read a whole list.
    fn lrange_all(&self, key: &str) -> Result<Vec<String>, StoreError>;
    /// Set one hash field.
    fn hset(&self, key: &str, field: &str, value: &str) -> Result<(), StoreError>;
    /// Read a whole hash as (field, value) pairs.
    fn hgetall(&self, key: &str) -> Result<Vec<(String, String)>, StoreError>;
    /// Set a string key.
    fn set(&self, key: &str, value: &str) -> Result<(), StoreError>;
    /// Read a string key.
    fn get(&self, key: &str) -> Result<Option<String>, StoreError>;
}

/// A parsed RESP2 reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `+OK`
    Simple(String),
    /// `:n`
    Int(i64),
    /// `$len` bulk, or `None` for the nil bulk.
    Bulk(Option<Vec<u8>>),
    /// `*n`
    Array(Vec<Reply>),
}

/// iotaDB over the RESP2 row face.
#[derive(Clone)]
pub struct RespStore {
    addr: String,
    timeout: Duration,
    /// Sent as `AUTH <key>` first on every connection. Never printed (see the `Debug` impl).
    key: Option<String>,
    /// A misconfiguration found while reading the key (set by [`Self::with_key_from_env`]); every command then
    /// fails with it instead of running unauthenticated.
    config_error: Option<String>,
}

impl std::fmt::Debug for RespStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RespStore")
            .field("addr", &self.addr)
            .field("timeout", &self.timeout)
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("config_error", &self.config_error)
            .finish()
    }
}

impl RespStore {
    /// A store at `addr` (`host:port`), 3 s connect/read/write timeout, no key.
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            timeout: Duration::from_secs(3),
            key: None,
            config_error: None,
        }
    }

    /// Authenticate every connection with `key` (`AUTH <key>` first).
    #[must_use]
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Read the key from the file named by `IOTADB_KEY_FILE`, if that variable is set. Set but unreadable or empty is
    /// recorded and fails EVERY command (and [`Self::config_error`] reports it), never an unauthenticated run. Unset
    /// leaves no key: right for a server without authentication, and a loud `AuthRequired` for one with it.
    #[must_use]
    pub fn with_key_from_env(self) -> Self {
        match std::env::var(ENV_KEY_FILE) {
            Ok(path) if !path.trim().is_empty() => self.with_key_file(path.trim()),
            _ => self,
        }
    }

    /// Read the key from `path`; an unreadable or empty file is recorded as the config error (see
    /// [`Self::with_key_from_env`]).
    #[must_use]
    pub fn with_key_file(mut self, path: &str) -> Self {
        match read_key_file(path) {
            Ok(k) => self.key = Some(k),
            Err(e) => self.config_error = Some(e),
        }
        self
    }

    /// The key-file misconfiguration recorded by [`Self::with_key_from_env`], if any.
    #[must_use]
    pub fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    fn io(&self, source: std::io::Error) -> StoreError {
        StoreError::Io {
            addr: self.addr.clone(),
            source,
        }
    }

    fn command(&self, args: &[&str]) -> Result<Reply, StoreError> {
        if let Some(e) = &self.config_error {
            return Err(StoreError::Config(e.clone()));
        }
        let sock = self
            .addr
            .to_socket_addrs()
            .map_err(|e| self.io(e))?
            .next()
            .ok_or_else(|| self.io(std::io::Error::other("address resolved to nothing")))?;
        let mut stream = TcpStream::connect_timeout(&sock, self.timeout).map_err(|e| self.io(e))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| self.io(e))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| self.io(e))?;
        let mut out = Vec::new();
        // With a key, `AUTH <key>` goes first, in the same write (one round trip): an authenticating server hears
        // nothing else from a new connection.
        if let Some(key) = &self.key {
            out.extend_from_slice(&encode(&["AUTH", key]));
        }
        out.extend_from_slice(&encode(args));
        stream.write_all(&out).map_err(|e| self.io(e))?;
        let mut rd = BufReader::new(stream);
        if self.key.is_some() {
            match read_reply(&mut rd) {
                Ok(_) => {}
                Err(ReadError::Server(m)) => return Err(StoreError::AuthRejected(m)),
                Err(ReadError::Io(e)) => return Err(self.io(e)),
                Err(ReadError::Proto(m)) => return Err(StoreError::Protocol(m)),
            }
        }
        read_reply(&mut rd).map_err(|e| match e {
            ReadError::Io(e) => self.io(e),
            ReadError::Proto(m) => StoreError::Protocol(m),
            ReadError::Server(m) if m.starts_with("NOAUTH") => StoreError::AuthRequired(m),
            ReadError::Server(m) => StoreError::Server(m),
        })
    }
}

fn encode(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

enum ReadError {
    Io(std::io::Error),
    Proto(String),
    Server(String),
}

impl From<std::io::Error> for ReadError {
    fn from(e: std::io::Error) -> Self {
        ReadError::Io(e)
    }
}

fn read_line<R: BufRead>(r: &mut R) -> Result<String, ReadError> {
    let mut line = String::new();
    let n = r.read_line(&mut line)?;
    if n == 0 {
        return Err(ReadError::Proto("connection closed mid-reply".into()));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn read_reply<R: BufRead>(r: &mut R) -> Result<Reply, ReadError> {
    let line = read_line(r)?;
    let (tag, rest) = line.split_at(line.chars().next().map_or(0, char::len_utf8));
    match tag {
        "+" => Ok(Reply::Simple(rest.to_string())),
        "-" => Err(ReadError::Server(rest.to_string())),
        ":" => rest
            .parse()
            .map(Reply::Int)
            .map_err(|_| ReadError::Proto(format!("bad integer {rest:?}"))),
        "$" => {
            let n: i64 = rest
                .parse()
                .map_err(|_| ReadError::Proto(format!("bad bulk length {rest:?}")))?;
            if n < 0 {
                return Ok(Reply::Bulk(None));
            }
            let n = usize::try_from(n).map_err(|_| ReadError::Proto("bulk length".into()))?;
            if n > MAX_BULK {
                return Err(ReadError::Proto(format!(
                    "bulk of {n} bytes exceeds the {MAX_BULK} cap"
                )));
            }
            let mut buf = vec![0u8; n + 2];
            r.read_exact(&mut buf)?;
            buf.truncate(n);
            Ok(Reply::Bulk(Some(buf)))
        }
        "*" => {
            let n: i64 = rest
                .parse()
                .map_err(|_| ReadError::Proto(format!("bad array length {rest:?}")))?;
            if n < 0 {
                return Ok(Reply::Array(Vec::new()));
            }
            let n = usize::try_from(n).map_err(|_| ReadError::Proto("array length".into()))?;
            if n > MAX_ARRAY {
                return Err(ReadError::Proto(format!(
                    "array of {n} exceeds the {MAX_ARRAY} cap"
                )));
            }
            let mut v = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                v.push(read_reply(r)?);
            }
            Ok(Reply::Array(v))
        }
        other => Err(ReadError::Proto(format!("unknown reply tag {other:?}"))),
    }
}

fn bulk_string(r: Reply) -> Result<String, StoreError> {
    match r {
        Reply::Bulk(Some(b)) => {
            String::from_utf8(b).map_err(|_| StoreError::Protocol("non-utf8 bulk".into()))
        }
        other => Err(StoreError::Protocol(format!("expected bulk, got {other:?}"))),
    }
}

impl Store for RespStore {
    fn rpush(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.command(&["RPUSH", key, value]).map(|_| ())
    }

    fn lrange_all(&self, key: &str) -> Result<Vec<String>, StoreError> {
        match self.command(&["LRANGE", key, "0", "-1"])? {
            Reply::Array(v) => v.into_iter().map(bulk_string).collect(),
            other => Err(StoreError::Protocol(format!(
                "LRANGE: expected array, got {other:?}"
            ))),
        }
    }

    fn hset(&self, key: &str, field: &str, value: &str) -> Result<(), StoreError> {
        self.command(&["HSET", key, field, value]).map(|_| ())
    }

    fn hgetall(&self, key: &str) -> Result<Vec<(String, String)>, StoreError> {
        match self.command(&["HGETALL", key])? {
            Reply::Array(v) => {
                let flat: Vec<String> = v.into_iter().map(bulk_string).collect::<Result<_, _>>()?;
                Ok(flat
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[k, v]| (k.clone(), v.clone()))
                    .collect())
            }
            other => Err(StoreError::Protocol(format!(
                "HGETALL: expected array, got {other:?}"
            ))),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.command(&["SET", key, value]).map(|_| ())
    }

    fn get(&self, key: &str) -> Result<Option<String>, StoreError> {
        match self.command(&["GET", key])? {
            Reply::Bulk(None) => Ok(None),
            other => bulk_string(other).map(Some),
        }
    }
}
