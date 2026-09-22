//! A minimal, hand-rolled RESP2 client — no `redis` crate, no third-party Redis client at all.
//! sangdb's own test suite (`sangdb`'s `src/resp.rs`) doesn't use a client library either, not
//! even its own — it hand-encodes requests and reads raw bytes off a plain `tokio::net::TcpStream`
//! (`ClientStream` there is just a type alias for it). This module does the same thing, one layer
//! more structured (typed replies instead of raw byte comparisons), because a real client needs
//! to branch on reply shape, not just assert against fixed expected bytes the way tests can.
//!
//! Only decodes one level of array nesting (an array of scalars, never an array of arrays) —
//! everything this crate actually sends (`RPUSH`/`BRPOP`/`SET ... NX EX`/`DEL`/`EXPIRE`) only ever
//! gets back a simple string, error, integer, bulk string, or a flat array of those. A fully
//! general recursive RESP parser isn't needed and wasn't written.

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespReply {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<RespScalar>>),
}

/// An array element — one level down from [`RespReply`], never itself an array (see the module
/// doc for why that's sufficient here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespScalar {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
}

#[derive(Debug, thiserror::Error)]
pub enum RespError {
    #[error("connection error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection closed by peer")]
    ConnectionClosed,
    #[error("malformed RESP reply: {0}")]
    Protocol(String),
    #[error("server returned an error: {0}")]
    Server(String),
}

pub struct RespConnection {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl RespConnection {
    pub async fn connect(addr: &str) -> Result<Self, RespError> {
        let stream = TcpStream::connect(addr).await?;
        let (read_half, writer) = stream.into_split();
        Ok(Self { reader: BufReader::new(read_half), writer })
    }

    /// Encode `args` as a RESP array-of-bulk-strings request, send it, and read back exactly one
    /// reply. `timeout` bounds the read only (blocking server-side commands like `BRPOP` are
    /// expected to take up to their own requested timeout plus network latency).
    ///
    /// A `-ERR ...` reply is converted to `Err(RespError::Server(_))` here, not returned as
    /// `Ok(RespReply::Error(_))` for the caller to separately remember to check — a command
    /// method that can return `Ok` for a server-reported failure is exactly the shape of bug this
    /// avoids: every call site's `match` on success shapes only needs to handle actual successes.
    pub async fn command(&mut self, args: &[&[u8]], timeout: std::time::Duration) -> Result<RespReply, RespError> {
        self.write_command(args).await?;
        let reply = tokio::time::timeout(timeout, self.read_reply())
            .await
            .map_err(|_| RespError::Protocol("read timed out".to_string()))??;
        match reply {
            RespReply::Error(msg) => Err(RespError::Server(msg)),
            other => Ok(other),
        }
    }

    async fn write_command(&mut self, args: &[&[u8]]) -> Result<(), RespError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for arg in args {
            buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            buf.extend_from_slice(arg);
            buf.extend_from_slice(b"\r\n");
        }
        self.writer.write_all(&buf).await?;
        Ok(())
    }

    async fn read_line(&mut self) -> Result<String, RespError> {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).await?;
        if n == 0 {
            return Err(RespError::ConnectionClosed);
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }

    async fn read_bulk(&mut self, len: i64) -> Result<Option<Vec<u8>>, RespError> {
        if len < 0 {
            return Ok(None);
        }
        let len = usize::try_from(len).map_err(|_| RespError::Protocol(format!("bulk length out of range: {len}")))?;
        let mut buf = vec![0u8; len];
        self.reader.read_exact(&mut buf).await?;
        let mut crlf = [0u8; 2];
        self.reader.read_exact(&mut crlf).await?;
        Ok(Some(buf))
    }

    async fn read_scalar(&mut self) -> Result<RespScalar, RespError> {
        let line = self.read_line().await?;
        let (tag, rest) = split_tag(&line)?;
        match tag {
            '+' => Ok(RespScalar::Simple(rest.to_string())),
            '-' => Ok(RespScalar::Error(rest.to_string())),
            ':' => Ok(RespScalar::Integer(parse_int(rest)?)),
            '$' => Ok(RespScalar::Bulk(self.read_bulk(parse_int(rest)?).await?)),
            other => Err(RespError::Protocol(format!("expected a scalar reply, got tag {other:?}"))),
        }
    }

    async fn read_reply(&mut self) -> Result<RespReply, RespError> {
        let line = self.read_line().await?;
        let (tag, rest) = split_tag(&line)?;
        match tag {
            '+' => Ok(RespReply::Simple(rest.to_string())),
            '-' => Ok(RespReply::Error(rest.to_string())),
            ':' => Ok(RespReply::Integer(parse_int(rest)?)),
            '$' => Ok(RespReply::Bulk(self.read_bulk(parse_int(rest)?).await?)),
            '*' => {
                let len = parse_int(rest)?;
                if len < 0 {
                    return Ok(RespReply::Array(None));
                }
                let len = usize::try_from(len).map_err(|_| RespError::Protocol(format!("array length out of range: {len}")))?;
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.read_scalar().await?);
                }
                Ok(RespReply::Array(Some(items)))
            }
            other => Err(RespError::Protocol(format!("unknown reply tag {other:?}"))),
        }
    }
}

fn split_tag(line: &str) -> Result<(char, &str), RespError> {
    let mut chars = line.chars();
    let tag = chars.next().ok_or_else(|| RespError::Protocol("empty reply line".to_string()))?;
    Ok((tag, chars.as_str()))
}

fn parse_int(s: &str) -> Result<i64, RespError> {
    s.parse().map_err(|_| RespError::Protocol(format!("expected an integer, got {s:?}")))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// A tiny fake RESP server that plays back one fixed reply to whatever it's sent, for testing
    /// the client's decoder in isolation from a real sangdb instance.
    async fn spawn_fixed_reply_server(reply: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await; // drain the request, ignore its contents
            let _ = stream.write_all(reply).await;
        });
        addr.to_string()
    }

    #[tokio::test]
    async fn decodes_a_simple_string_reply() {
        let addr = spawn_fixed_reply_server(b"+OK\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"PING"], std::time::Duration::from_secs(1)).await.expect("command");
        assert_eq!(reply, RespReply::Simple("OK".to_string()));
    }

    #[tokio::test]
    async fn a_server_error_reply_becomes_an_err_not_an_ok_of_an_error_variant() {
        let addr = spawn_fixed_reply_server(b"-ERR bad thing\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let err = conn.command(&[b"BOGUS"], std::time::Duration::from_secs(1)).await.expect_err("must be Err");
        assert!(matches!(err, RespError::Server(msg) if msg == "ERR bad thing"));
    }

    #[tokio::test]
    async fn decodes_an_integer_reply() {
        let addr = spawn_fixed_reply_server(b":42\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"LLEN", b"k"], std::time::Duration::from_secs(1)).await.expect("command");
        assert_eq!(reply, RespReply::Integer(42));
    }

    #[tokio::test]
    async fn decodes_a_bulk_string_and_a_nil_bulk() {
        let addr = spawn_fixed_reply_server(b"$5\r\nhello\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"GET", b"k"], std::time::Duration::from_secs(1)).await.expect("command");
        assert_eq!(reply, RespReply::Bulk(Some(b"hello".to_vec())));

        let addr = spawn_fixed_reply_server(b"$-1\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"GET", b"missing"], std::time::Duration::from_secs(1)).await.expect("command");
        assert_eq!(reply, RespReply::Bulk(None));
    }

    #[tokio::test]
    async fn decodes_an_array_of_bulk_strings_and_a_nil_array() {
        let addr = spawn_fixed_reply_server(b"*2\r\n$1\r\nk\r\n$1\r\nv\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"BRPOP", b"k", b"1"], std::time::Duration::from_secs(1)).await.expect("command");
        assert_eq!(
            reply,
            RespReply::Array(Some(vec![RespScalar::Bulk(Some(b"k".to_vec())), RespScalar::Bulk(Some(b"v".to_vec()))]))
        );

        let addr = spawn_fixed_reply_server(b"*-1\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"BRPOP", b"k", b"1"], std::time::Duration::from_secs(1)).await.expect("command");
        assert_eq!(reply, RespReply::Array(None));
    }

    #[tokio::test]
    async fn a_read_that_never_comes_times_out_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            // Accept the connection but never reply -- the client's own timeout must fire.
            std::future::pending::<()>().await;
        });
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let err = conn
            .command(&[b"BRPOP", b"k", b"0"], std::time::Duration::from_millis(100))
            .await
            .expect_err("must time out, not hang forever");
        assert!(matches!(err, RespError::Protocol(_)));
    }
}
