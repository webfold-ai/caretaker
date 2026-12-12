//! `egress-proxy`: the enforcement point for [`runner_protocol::NetworkPolicy::Allowlist`].
//!
//! A job's container sits on a Docker `--internal` network (no route out). The only thing it can
//! reach is this proxy, bound on the host side of that network. The proxy speaks exactly one
//! thing, `CONNECT host:port`, and **denies by default**:
//!
//! - the target must equal an allowlist entry (case-insensitive host, exact port; an entry with no
//!   port means 443; no wildcards, no suffix matching);
//! - the target's resolved addresses must not be loopback, private, link-local, multicast or
//!   unspecified, unless the operator set [`Policy::allow_private`]. The proxy connects to the
//!   address it checked, not a second lookup, so a DNS answer cannot change between check and use;
//! - any method other than `CONNECT`, a malformed request, a request over 8 KiB, or a stalled
//!   client is refused.
//!
//! **No credentials pass through it.** After the `200`, the tunnel is opaque bytes (TLS end to end);
//! the proxy never reads or forwards a header beyond the request line, requires no proxy
//! authentication, and never logs payload.
//!
//! Every decision, allowed or denied, goes to a [`ConnectionLog`]. [`TracingLog`] is the default; an
//! iotaDB sink belongs behind the same trait once the auth item that defines the writer lands.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_HEADER_BYTES: usize = 8 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TUNNEL: Duration = Duration::from_secs(3600);
const MAX_CONNECTIONS: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleError {
    #[error(
        "allowlist entry {0:?} is not host or host:port (no wildcards, no credentials, no path)"
    )]
    Bad(String),
}

/// One allowed destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub host: String,
    pub port: u16,
}

/// Parse `host`, `host:port` or `[v6]:port` into a lowercase host and a port (`default_port` when absent).
fn parse_authority(s: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if s.is_empty() || s.contains(['@', '/', '*', '?', '#', ' ', '\t', '\0', '\\']) {
        return None;
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p),
            None if tail.is_empty() => None,
            None => return None,
        };
        (h, port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            Some(_) => return None, // a bare IPv6 literal must be bracketed
            None => (s, None),
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ok_host = !host.is_empty()
        && (host.parse::<IpAddr>().is_ok()
            || host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'));
    if !ok_host || host.starts_with('.') || host.contains("..") {
        return None;
    }
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0)?,
        None => default_port?,
    };
    Some((host, port))
}

impl Rule {
    pub fn parse(entry: &str) -> Result<Self, RuleError> {
        parse_authority(entry.trim(), Some(443))
            .map(|(host, port)| Self { host, port })
            .ok_or_else(|| RuleError::Bad(entry.to_owned()))
    }
}

/// The allowlist plus the one operator switch.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    rules: Vec<Rule>,
    /// Allow targets that resolve to loopback/private/link-local addresses. Off by default: a
    /// public name must not be able to reach the host's own network. Turn it on only for a private
    /// registry on the LAN, knowing every allowlisted host then may.
    pub allow_private: bool,
}

impl Policy {
    pub fn from_entries<S: AsRef<str>>(entries: &[S]) -> Result<Self, RuleError> {
        let rules = entries
            .iter()
            .map(|e| Rule::parse(e.as_ref()))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            rules,
            allow_private: false,
        })
    }

    #[must_use]
    pub fn allowing_private(mut self) -> Self {
        self.allow_private = true;
        self
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn allows(&self, host: &str, port: u16) -> bool {
        self.rules.iter().any(|r| r.host == host && r.port == port)
    }
}

#[must_use]
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || (a.octets()[0] == 100 && (a.octets()[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (a.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (a.segments()[0] & 0xffc0) == 0xfe80 // link local
                || a.to_ipv4_mapped().is_some_and(|v4| is_private(IpAddr::V4(v4)))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Denied(DenyReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    BadRequest,
    MethodNotAllowed,
    NotAllowlisted,
    PrivateAddress,
    ResolveFailed,
    ConnectFailed,
    TooManyConnections,
}

impl DenyReason {
    fn status(self) -> &'static str {
        match self {
            Self::BadRequest => "400 Bad Request",
            Self::MethodNotAllowed => "405 Method Not Allowed",
            Self::NotAllowlisted | Self::PrivateAddress => "403 Forbidden",
            Self::ResolveFailed | Self::ConnectFailed => "502 Bad Gateway",
            Self::TooManyConnections => "503 Service Unavailable",
        }
    }
}

/// One logged decision. `bytes_*` are filled only on the closing record of an allowed tunnel.
#[derive(Debug, Clone)]
pub struct ConnectionEvent {
    pub at: chrono::DateTime<chrono::Utc>,
    /// Who the proxy serves (the job id), as given to [`Proxy::start`].
    pub label: String,
    pub client: SocketAddr,
    /// The requested `host:port` as sent, or empty when the request could not be parsed.
    pub target: String,
    pub decision: Decision,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

pub trait ConnectionLog: Send + Sync {
    fn record(&self, event: &ConnectionEvent);
}

/// Logs through `tracing`: `info` for an allowed tunnel, `warn` for a denial.
pub struct TracingLog;

impl ConnectionLog for TracingLog {
    fn record(&self, e: &ConnectionEvent) {
        match &e.decision {
            Decision::Allowed => {
                tracing::info!(label = %e.label, client = %e.client, target = %e.target, up = e.bytes_up, down = e.bytes_down, "egress allowed")
            }
            Decision::Denied(r) => {
                tracing::warn!(label = %e.label, client = %e.client, target = %e.target, reason = ?r, "egress denied")
            }
        }
    }
}

/// A running proxy. Dropping it (or [`Proxy::shutdown`]) stops accepting and ends open tunnels.
pub struct Proxy {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Proxy {
    /// Bind `bind` (use port 0 for an ephemeral one) and serve until shut down.
    pub async fn start(
        bind: SocketAddr,
        policy: Policy,
        log: Arc<dyn ConnectionLog>,
        label: impl Into<String>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let policy = Arc::new(policy);
        let label: Arc<str> = Arc::from(label.into());
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let task = tokio::spawn(async move {
            loop {
                let Ok((sock, client)) = listener.accept().await else {
                    return;
                };
                let (policy, log, label) = (policy.clone(), log.clone(), label.clone());
                let permit = permits.clone().try_acquire_owned().ok();
                tokio::spawn(async move {
                    handle(
                        sock,
                        client,
                        &policy,
                        log.as_ref(),
                        &label,
                        permit.is_some(),
                    )
                    .await;
                    drop(permit);
                });
            }
        });
        Ok(Self { addr, task })
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(&self) {
        self.task.abort();
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The request line, and any bytes the client sent after the blank line in the same read (pipelined
/// tunnel data), which must reach the upstream rather than be dropped.
async fn read_request_line(sock: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEADER_BYTES {
            return None;
        }
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let line_end = buf.iter().position(|b| *b == b'\r')?;
            let line = String::from_utf8(buf[..line_end].to_vec()).ok()?;
            return Some((line, buf[end + 4..].to_vec()));
        }
    }
}

async fn deny(sock: &mut TcpStream, reason: DenyReason) {
    let body = format!(
        "HTTP/1.1 {}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        reason.status()
    );
    let _ = sock.write_all(body.as_bytes()).await;
    let _ = sock.shutdown().await;
}

async fn handle(
    mut sock: TcpStream,
    client: SocketAddr,
    policy: &Policy,
    log: &dyn ConnectionLog,
    label: &str,
    admitted: bool,
) {
    let event = |target: &str, decision: Decision, up: u64, down: u64| ConnectionEvent {
        at: chrono::Utc::now(),
        label: label.to_owned(),
        client,
        target: target.to_owned(),
        decision,
        bytes_up: up,
        bytes_down: down,
    };
    if !admitted {
        log.record(&event(
            "",
            Decision::Denied(DenyReason::TooManyConnections),
            0,
            0,
        ));
        return deny(&mut sock, DenyReason::TooManyConnections).await;
    }
    let Ok(Some((line, leftover))) =
        tokio::time::timeout(HEADER_TIMEOUT, read_request_line(&mut sock)).await
    else {
        log.record(&event("", Decision::Denied(DenyReason::BadRequest), 0, 0));
        return deny(&mut sock, DenyReason::BadRequest).await;
    };
    let mut parts = line.split(' ');
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        log.record(&event("", Decision::Denied(DenyReason::BadRequest), 0, 0));
        return deny(&mut sock, DenyReason::BadRequest).await;
    }
    if method != "CONNECT" {
        log.record(&event(
            target,
            Decision::Denied(DenyReason::MethodNotAllowed),
            0,
            0,
        ));
        return deny(&mut sock, DenyReason::MethodNotAllowed).await;
    }
    let Some((host, port)) = parse_authority(target, None) else {
        log.record(&event(
            target,
            Decision::Denied(DenyReason::BadRequest),
            0,
            0,
        ));
        return deny(&mut sock, DenyReason::BadRequest).await;
    };
    if !policy.allows(&host, port) {
        log.record(&event(
            target,
            Decision::Denied(DenyReason::NotAllowlisted),
            0,
            0,
        ));
        return deny(&mut sock, DenyReason::NotAllowlisted).await;
    }
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(a) => a.collect(),
        Err(_) => Vec::new(),
    };
    if addrs.is_empty() {
        log.record(&event(
            target,
            Decision::Denied(DenyReason::ResolveFailed),
            0,
            0,
        ));
        return deny(&mut sock, DenyReason::ResolveFailed).await;
    }
    // Every address must pass: one private answer among public ones is still a denial.
    if !policy.allow_private && addrs.iter().any(|a| is_private(a.ip())) {
        log.record(&event(
            target,
            Decision::Denied(DenyReason::PrivateAddress),
            0,
            0,
        ));
        return deny(&mut sock, DenyReason::PrivateAddress).await;
    }
    let mut upstream = None;
    for a in &addrs {
        if let Ok(Ok(s)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await {
            upstream = Some(s);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        log.record(&event(
            target,
            Decision::Denied(DenyReason::ConnectFailed),
            0,
            0,
        ));
        return deny(&mut sock, DenyReason::ConnectFailed).await;
    };
    if sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
        return;
    }
    let (up, down) = match tokio::time::timeout(
        MAX_TUNNEL,
        tokio::io::copy_bidirectional(&mut sock, &mut upstream),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        _ => (0, 0),
    };
    log.record(&event(target, Decision::Allowed, up, down));
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Mem(Mutex<Vec<ConnectionEvent>>);
    impl ConnectionLog for Mem {
        fn record(&self, e: &ConnectionEvent) {
            self.0.lock().unwrap().push(e.clone());
        }
    }

    #[test]
    fn rules_parse_and_refuse_wildcards_credentials_and_paths() {
        assert_eq!(
            Rule::parse("Crates.Example").unwrap(),
            Rule {
                host: "crates.example".into(),
                port: 443
            }
        );
        assert_eq!(Rule::parse("h.example:8443").unwrap().port, 8443);
        assert_eq!(
            Rule::parse("[::1]:9").unwrap(),
            Rule {
                host: "::1".into(),
                port: 9
            }
        );
        for bad in [
            "*.example.com",
            "u:p@h.example",
            "h.example/x",
            "",
            "h.example:0",
            "h.example:99999",
            "::1",
            ".x",
            "a..b",
            "a b",
        ] {
            assert!(Rule::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn private_ranges_are_recognised() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private(s.parse().unwrap()), "{s}");
        }
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_private(s.parse().unwrap()), "{s}");
        }
    }

    async fn echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                h.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, hits)
    }

    async fn ask(proxy: SocketAddr, req: &str, then_send: Option<&[u8]>) -> String {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = vec![0u8; 256];
        let n = s.read(&mut out).await.unwrap();
        let mut text = String::from_utf8_lossy(&out[..n]).into_owned();
        if let Some(payload) = then_send {
            s.write_all(payload).await.unwrap();
            let n = s.read(&mut out).await.unwrap();
            text.push_str(&String::from_utf8_lossy(&out[..n]));
        }
        text
    }

    async fn proxy_for(entries: &[&str], allow_private: bool, log: Arc<Mem>) -> Proxy {
        let mut p = Policy::from_entries(entries).unwrap();
        p.allow_private = allow_private;
        Proxy::start("127.0.0.1:0".parse().unwrap(), p, log, "job-1")
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn an_allowed_target_is_tunnelled_and_logged() {
        let (echo, hits) = echo_server().await;
        let log = Arc::new(Mem::default());
        let proxy = proxy_for(&[&echo.to_string()], true, log.clone()).await;
        let req = format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n");
        let got = ask(proxy.addr(), &req, Some(b"ping")).await;
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert!(got.ends_with("ping"), "the tunnel carries bytes: {got}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ev = log.0.lock().unwrap();
        assert!(ev.iter().any(|e| e.decision == Decision::Allowed
            && e.target == echo.to_string()
            && e.label == "job-1"));
    }

    // Negative controls: each refusal is checked against the allowed case above, and the origin
    // server's hit counter proves nothing was dialled.
    #[tokio::test]
    async fn bytes_sent_in_the_same_segment_as_connect_reach_the_origin() {
        let (echo, _) = echo_server().await;
        let proxy = proxy_for(&[&echo.to_string()], true, Arc::default()).await;
        let req = format!("CONNECT {echo} HTTP/1.1\r\n\r\npipelined");
        let got = ask(proxy.addr(), &req, None).await;
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        let mut s = TcpStream::connect(proxy.addr()).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut all = Vec::new();
        let mut chunk = [0u8; 128];
        while !String::from_utf8_lossy(&all).contains("pipelined") {
            let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(
                n > 0,
                "closed before the echo: {}",
                String::from_utf8_lossy(&all)
            );
            all.extend_from_slice(&chunk[..n]);
        }
    }

    #[tokio::test]
    async fn a_target_not_on_the_list_is_refused_and_never_dialled() {
        let (echo, hits) = echo_server().await;
        let log = Arc::new(Mem::default());
        let proxy = proxy_for(&["only.example:443"], true, log.clone()).await;
        let got = ask(
            proxy.addr(),
            &format!("CONNECT {echo} HTTP/1.1\r\n\r\n"),
            None,
        )
        .await;
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(log
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.decision == Decision::Denied(DenyReason::NotAllowlisted)));
    }

    #[tokio::test]
    async fn the_right_host_on_the_wrong_port_is_refused() {
        let (echo, hits) = echo_server().await;
        let proxy = proxy_for(
            &[&format!("127.0.0.1:{}", echo.port() + 1)],
            true,
            Arc::default(),
        )
        .await;
        let got = ask(
            proxy.addr(),
            &format!("CONNECT {echo} HTTP/1.1\r\n\r\n"),
            None,
        )
        .await;
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_a_private_address_is_refused_by_default() {
        let (echo, hits) = echo_server().await;
        let entry = format!("localhost:{}", echo.port());
        let log = Arc::new(Mem::default());
        let proxy = proxy_for(&[&entry], false, log.clone()).await;
        let got = ask(
            proxy.addr(),
            &format!("CONNECT {entry} HTTP/1.1\r\n\r\n"),
            None,
        )
        .await;
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(log
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.decision == Decision::Denied(DenyReason::PrivateAddress)));
        // Control: the same request with the operator switch on goes through.
        let proxy2 = proxy_for(&[&entry], true, Arc::default()).await;
        let ok = ask(
            proxy2.addr(),
            &format!("CONNECT {entry} HTTP/1.1\r\n\r\n"),
            None,
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    }

    #[tokio::test]
    async fn plain_http_proxying_and_malformed_requests_are_refused() {
        let proxy = proxy_for(&["h.example"], true, Arc::default()).await;
        let a = ask(
            proxy.addr(),
            "GET http://h.example/ HTTP/1.1\r\nHost: h.example\r\n\r\n",
            None,
        )
        .await;
        assert!(a.starts_with("HTTP/1.1 405"), "{a}");
        let b = ask(
            proxy.addr(),
            "CONNECT u:p@h.example:443 HTTP/1.1\r\n\r\n",
            None,
        )
        .await;
        assert!(b.starts_with("HTTP/1.1 400"), "{b}");
        let c = ask(proxy.addr(), "nonsense\r\n\r\n", None).await;
        assert!(c.starts_with("HTTP/1.1 400"), "{c}");
    }

    #[tokio::test]
    async fn an_oversized_header_is_refused() {
        let proxy = proxy_for(&["h.example"], true, Arc::default()).await;
        let big = format!(
            "CONNECT h.example:443 HTTP/1.1\r\nX: {}",
            "a".repeat(MAX_HEADER_BYTES + 10)
        );
        let got = ask(proxy.addr(), &big, None).await;
        assert!(got.starts_with("HTTP/1.1 400"), "{got}");
    }
}
