//! A minimal, hand-rolled RESP2 client — no `redis` crate, no third-party Redis client at all.
//! iotadb's own test suite (`iotadb`'s `src/resp.rs`) doesn't use a client library either, not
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
    /// The host did not accept a connection within the bound: refuse with the address and the wait, never hang.
    #[error("iotadb at {addr} unreachable: no connection within {after:?}")]
    ConnectTimeout {
        addr: String,
        after: std::time::Duration,
    },
    /// The connect attempt itself failed (refused, no route, DNS): the address and the OS reason.
    #[error("iotadb at {addr} unreachable: {reason}")]
    Unreachable { addr: String, reason: String },
    /// The host accepted the connection but did not answer within the bound. A timeout, not a protocol fault.
    #[error("iotadb did not answer within {after:?} (timed out waiting for the reply)")]
    Timeout { after: std::time::Duration },
    #[error("connection closed by peer")]
    ConnectionClosed,
    #[error("malformed RESP reply: {0}")]
    Protocol(String),
    #[error("server returned an error: {0}")]
    Server(String),
    /// The server answered `-NOAUTH`: it requires authentication and this client has no key.
    #[error("the iotadb server requires authentication (`{0}`) but no key is configured: set IOTADB_KEY_FILE to a file holding an iotadb key with scope iotadb:access")]
    AuthRequired(String),
    /// The server refused the key this client sent (`-WRONGPASS`, or any error to `AUTH`).
    #[error("the iotadb server refused this client's key (`{0}`): check the file named by IOTADB_KEY_FILE (tenant, scope iotadb:access, not revoked)")]
    AuthRejected(String),
}

pub struct RespConnection {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl RespConnection {
    pub async fn connect(addr: &str) -> Result<Self, RespError> {
        let stream = TcpStream::connect(addr).await?;
        let (read_half, writer) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(read_half),
            writer,
        })
    }

    /// Connect, but give up after `timeout` with [`RespError::ConnectTimeout`] (or [`RespError::Unreachable`] when the
    /// attempt fails sooner). A plain `TcpStream::connect` to an unroutable host waits for the OS SYN timeout (minutes);
    /// the admission path must refuse with a named reason instead.
    pub async fn connect_bounded(
        addr: &str,
        timeout: std::time::Duration,
    ) -> Result<Self, RespError> {
        match tokio::time::timeout(timeout, Self::connect(addr)).await {
            Err(_) => Err(RespError::ConnectTimeout {
                addr: addr.to_owned(),
                after: timeout,
            }),
            Ok(Err(RespError::Io(e))) => Err(RespError::Unreachable {
                addr: addr.to_owned(),
                reason: e.to_string(),
            }),
            Ok(other) => other,
        }
    }

    /// Connect and, when a key is configured, send `AUTH <key>` first (the only thing an authenticating iotadb server
    /// hears from a new RESP connection). A refused key is `RespError::AuthRejected`, never a silent unauthenticated
    /// connection. With no key nothing is sent; a server that demands one then answers `-NOAUTH` to the first
    /// command, which [`Self::command`] reports as `RespError::AuthRequired`.
    pub async fn connect_with_key(
        addr: &str,
        key: Option<&str>,
        timeout: std::time::Duration,
    ) -> Result<Self, RespError> {
        let mut conn = Self::connect_bounded(addr, timeout).await?;
        if let Some(key) = key {
            match conn.command(&[b"AUTH", key.as_bytes()], timeout).await {
                Ok(_) => {}
                Err(RespError::Server(msg) | RespError::AuthRequired(msg)) => {
                    return Err(RespError::AuthRejected(msg))
                }
                Err(other) => return Err(other),
            }
        }
        Ok(conn)
    }

    /// Encode `args` as a RESP array-of-bulk-strings request, send it, and read back exactly one
    /// reply. `timeout` bounds the read only (blocking server-side commands like `BRPOP` are
    /// expected to take up to their own requested timeout plus network latency).
    ///
    /// A `-ERR ...` reply is converted to `Err(RespError::Server(_))` here, not returned as
    /// `Ok(RespReply::Error(_))` for the caller to separately remember to check — a command
    /// method that can return `Ok` for a server-reported failure is exactly the shape of bug this
    /// avoids: every call site's `match` on success shapes only needs to handle actual successes.
    pub async fn command(
        &mut self,
        args: &[&[u8]],
        timeout: std::time::Duration,
    ) -> Result<RespReply, RespError> {
        self.write_command(args).await?;
        let reply = tokio::time::timeout(timeout, self.read_reply())
            .await
            .map_err(|_| RespError::Timeout { after: timeout })??;
        match reply {
            RespReply::Error(msg) if msg.starts_with("NOAUTH") => Err(RespError::AuthRequired(msg)),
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
        let len = usize::try_from(len)
            .map_err(|_| RespError::Protocol(format!("bulk length out of range: {len}")))?;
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
            other => Err(RespError::Protocol(format!(
                "expected a scalar reply, got tag {other:?}"
            ))),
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
                let len = usize::try_from(len).map_err(|_| {
                    RespError::Protocol(format!("array length out of range: {len}"))
                })?;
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
    let tag = chars
        .next()
        .ok_or_else(|| RespError::Protocol("empty reply line".to_string()))?;
    Ok((tag, chars.as_str()))
}

fn parse_int(s: &str) -> Result<i64, RespError> {
    s.parse()
        .map_err(|_| RespError::Protocol(format!("expected an integer, got {s:?}")))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// A tiny fake RESP server that plays back one fixed reply to whatever it's sent, for testing
    /// the client's decoder in isolation from a real iotadb instance.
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
        let reply = conn
            .command(&[b"PING"], std::time::Duration::from_secs(1))
            .await
            .expect("command");
        assert_eq!(reply, RespReply::Simple("OK".to_string()));
    }

    #[tokio::test]
    async fn a_server_error_reply_becomes_an_err_not_an_ok_of_an_error_variant() {
        let addr = spawn_fixed_reply_server(b"-ERR bad thing\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let err = conn
            .command(&[b"BOGUS"], std::time::Duration::from_secs(1))
            .await
            .expect_err("must be Err");
        assert!(matches!(err, RespError::Server(msg) if msg == "ERR bad thing"));
    }

    #[tokio::test]
    async fn decodes_an_integer_reply() {
        let addr = spawn_fixed_reply_server(b":42\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn
            .command(&[b"LLEN", b"k"], std::time::Duration::from_secs(1))
            .await
            .expect("command");
        assert_eq!(reply, RespReply::Integer(42));
    }

    #[tokio::test]
    async fn decodes_a_bulk_string_and_a_nil_bulk() {
        let addr = spawn_fixed_reply_server(b"$5\r\nhello\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn
            .command(&[b"GET", b"k"], std::time::Duration::from_secs(1))
            .await
            .expect("command");
        assert_eq!(reply, RespReply::Bulk(Some(b"hello".to_vec())));

        let addr = spawn_fixed_reply_server(b"$-1\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn
            .command(&[b"GET", b"missing"], std::time::Duration::from_secs(1))
            .await
            .expect("command");
        assert_eq!(reply, RespReply::Bulk(None));
    }

    #[tokio::test]
    async fn decodes_an_array_of_bulk_strings_and_a_nil_array() {
        let addr = spawn_fixed_reply_server(b"*2\r\n$1\r\nk\r\n$1\r\nv\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn
            .command(&[b"BRPOP", b"k", b"1"], std::time::Duration::from_secs(1))
            .await
            .expect("command");
        assert_eq!(
            reply,
            RespReply::Array(Some(vec![
                RespScalar::Bulk(Some(b"k".to_vec())),
                RespScalar::Bulk(Some(b"v".to_vec()))
            ]))
        );

        let addr = spawn_fixed_reply_server(b"*-1\r\n").await;
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn
            .command(&[b"BRPOP", b"k", b"1"], std::time::Duration::from_secs(1))
            .await
            .expect("command");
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
            .command(
                &[b"BRPOP", b"k", b"0"],
                std::time::Duration::from_millis(100),
            )
            .await
            .expect_err("must time out, not hang forever");
        assert!(matches!(err, RespError::Timeout { .. }), "{err:?}");
    }

    /// A fake server that plays `replies` back, one per request, and records the raw requests it receives.
    async fn spawn_script(
        replies: Vec<&'static [u8]>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            for reply in replies {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                seen2.lock().unwrap().push(buf[..n].to_vec());
                let _ = stream.write_all(reply).await;
            }
        });
        (addr, seen)
    }

    const T: std::time::Duration = std::time::Duration::from_secs(1);

    #[tokio::test]
    async fn a_configured_key_is_sent_as_auth_before_anything_else() {
        let (addr, seen) = spawn_script(vec![b"+OK\r\n", b"+PONG\r\n"]).await;
        let mut conn = RespConnection::connect_with_key(&addr, Some("tc_k"), T)
            .await
            .expect("auth ok");
        conn.command(&[b"PING"], T).await.expect("ping");
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[0], b"*2\r\n$4\r\nAUTH\r\n$4\r\ntc_k\r\n",
            "AUTH is the first thing on the wire"
        );
        assert_eq!(seen[1], b"*1\r\n$4\r\nPING\r\n");
    }

    #[tokio::test]
    async fn no_key_sends_no_auth() {
        let (addr, seen) = spawn_script(vec![b"+PONG\r\n"]).await;
        let mut conn = RespConnection::connect_with_key(&addr, None, T)
            .await
            .expect("connect");
        conn.command(&[b"PING"], T).await.expect("ping");
        assert_eq!(seen.lock().unwrap()[0], b"*1\r\n$4\r\nPING\r\n");
    }

    #[tokio::test]
    async fn noauth_is_auth_required_naming_the_key_file_and_wrongpass_is_auth_rejected() {
        let (addr, _) = spawn_script(vec![b"-NOAUTH Authentication required.\r\n"]).await;
        let mut conn = RespConnection::connect_with_key(&addr, None, T)
            .await
            .expect("connect");
        let err = conn.command(&[b"PING"], T).await.expect_err("must be Err");
        assert!(matches!(err, RespError::AuthRequired(_)), "{err:?}");
        assert!(err.to_string().contains("IOTADB_KEY_FILE"), "{err}");

        let (addr, _) = spawn_script(vec![
            b"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
        ])
        .await;
        let err = RespConnection::connect_with_key(&addr, Some("tc_bad"), T)
            .await
            .err()
            .expect("must be Err");
        assert!(matches!(err, RespError::AuthRejected(_)), "{err:?}");
        assert!(
            !err.to_string().contains("tc_bad"),
            "the key is never echoed: {err}"
        );
    }

    /// REFUSE-ON-UNREACHABLE (item 198): nothing listening is a named refusal carrying the address, not a hang.
    #[tokio::test]
    async fn connecting_to_a_closed_port_is_a_named_unreachable_refusal() {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        drop(l); // the port is now closed
        let err = RespConnection::connect_with_key(&addr, None, T)
            .await
            .err()
            .expect("must be Err");
        assert!(
            matches!(&err, RespError::Unreachable { addr: a, .. } if *a == addr),
            "{err:?}"
        );
        assert!(
            err.to_string().contains(&addr) && err.to_string().contains("unreachable"),
            "{err}"
        );
    }

    /// A listener that is up but never accepts and whose accept queue is full: further SYNs are dropped, so a connect
    /// neither succeeds nor is refused. Unlike a routed address (TEST-NET-1), which some hosts reject at once, this
    /// blackholes on every Linux host, so the timeout branch is the only outcome. Returns the address and what keeps it full.
    async fn spawn_blackhole() -> (String, Vec<TcpStream>, TcpListener) {
        let sock = tokio::net::TcpSocket::new_v4().expect("socket");
        sock.bind("127.0.0.1:0".parse().expect("addr"))
            .expect("bind");
        let listener = sock.listen(1).expect("listen");
        let addr = listener.local_addr().expect("addr").to_string();
        let mut held = Vec::new();
        for _ in 0..32 {
            match tokio::time::timeout(
                std::time::Duration::from_millis(150),
                TcpStream::connect(&addr),
            )
            .await
            {
                Ok(Ok(s)) => held.push(s),
                _ => return (addr, held, listener),
            }
        }
        panic!("the accept queue never filled");
    }

    /// A server that accepts, waits `delay`, then answers `+PONG` to the first request: slow but alive.
    async fn spawn_slow(delay: std::time::Duration) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(delay).await;
            let _ = s.write_all(b"+PONG\r\n").await;
            std::future::pending::<()>().await;
        });
        addr
    }

    /// PINNED to ConnectTimeout (item 198 reviewer gap 1): a blackholed host is refused as a timeout, at the bound,
    /// carrying the address and the bound, never as Unreachable and never as the OS-length SYN wait.
    #[tokio::test]
    async fn a_blackholed_connect_is_a_connect_timeout_at_exactly_the_bound() {
        let (addr, _held, _listener) = spawn_blackhole().await;
        let bound = std::time::Duration::from_millis(300);
        let start = std::time::Instant::now();
        let err = RespConnection::connect_bounded(&addr, bound)
            .await
            .err()
            .expect("must be Err");
        let took = start.elapsed();
        assert!(
            matches!(&err, RespError::ConnectTimeout { addr: a, after } if *a == addr && *after == bound),
            "{err:?}"
        );
        assert!(
            took >= bound && took < bound + std::time::Duration::from_secs(2),
            "took {took:?} for a {bound:?} bound"
        );
        assert!(
            err.to_string().contains(&addr) && err.to_string().contains("no connection within"),
            "{err}"
        );
    }

    /// Slow but answering, inside the bound (gap 2): the reply arrives after 200 ms, the bound is 1 s: success.
    #[tokio::test]
    async fn a_slow_answer_inside_the_bound_succeeds() {
        let addr = spawn_slow(std::time::Duration::from_millis(200)).await;
        let mut conn = RespConnection::connect_bounded(&addr, T)
            .await
            .expect("connect");
        let start = std::time::Instant::now();
        assert_eq!(
            conn.command(&[b"PING"], T)
                .await
                .expect("a slow answer inside the bound is an answer"),
            RespReply::Simple("PONG".into())
        );
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(200),
            "the answer really was slow"
        );
    }

    /// Slow past the bound (gaps 2 and 3): the reply would arrive after 1 s, the bound is 100 ms. It is refused AND named
    /// a timeout (`RespError::Timeout`), not a protocol fault: nothing malformed was received.
    #[tokio::test]
    async fn a_slow_answer_past_the_bound_is_refused_and_named_a_timeout() {
        let addr = spawn_slow(T).await;
        let mut conn = RespConnection::connect_bounded(&addr, T)
            .await
            .expect("connect");
        let bound = std::time::Duration::from_millis(100);
        let start = std::time::Instant::now();
        let err = conn
            .command(&[b"PING"], bound)
            .await
            .expect_err("must refuse");
        assert!(
            start.elapsed() < std::time::Duration::from_millis(900),
            "gave up at the bound, not at the answer: {:?}",
            start.elapsed()
        );
        assert!(
            matches!(&err, RespError::Timeout { after } if *after == bound),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("timed out") && msg.contains("100ms"), "{msg}");
        assert!(
            !msg.contains("malformed") && !msg.to_lowercase().contains("protocol"),
            "a timeout must not read as a protocol bug: {msg}"
        );
    }

    /// HAPPY PATH: a listening server connects within the bound.
    #[tokio::test]
    async fn connect_bounded_succeeds_against_a_live_listener() {
        let (addr, _) = spawn_script(vec![b"+PONG\r\n"]).await;
        let mut conn = RespConnection::connect_bounded(&addr, T)
            .await
            .expect("connect");
        assert_eq!(
            conn.command(&[b"PING"], T).await.expect("ping"),
            RespReply::Simple("PONG".into())
        );
    }
}
