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
#[derive(Debug, Clone)]
pub struct RespStore {
    addr: String,
    timeout: Duration,
}

impl RespStore {
    /// A store at `addr` (`host:port`), 3 s connect/read/write timeout.
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            timeout: Duration::from_secs(3),
        }
    }

    fn io(&self, source: std::io::Error) -> StoreError {
        StoreError::Io {
            addr: self.addr.clone(),
            source,
        }
    }

    fn command(&self, args: &[&str]) -> Result<Reply, StoreError> {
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
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for a in args {
            out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            out.extend_from_slice(a.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        stream.write_all(&out).map_err(|e| self.io(e))?;
        let mut rd = BufReader::new(stream);
        read_reply(&mut rd).map_err(|e| match e {
            ReadError::Io(e) => self.io(e),
            ReadError::Proto(m) => StoreError::Protocol(m),
            ReadError::Server(m) => StoreError::Server(m),
        })
    }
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
                    .chunks_exact(2)
                    .map(|c| (c[0].clone(), c[1].clone()))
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
