//! Serve the chaos control plane over any async byte stream.
//!
//! This is the transport-independent half of the imported `faultbox-overwatch`. The other half bound the
//! stream to `transport::native::NativeEndpoint` (Ed25519 + X25519 + ChaCha20-Poly1305 handshake),
//! `transport::bastion` enrolment and `transport::gossip` events. That binding is NOT ported here: the
//! `transport` revision that has no `hashtrinity` (841ef57) depends on `apeiron` 85b404b, which declares
//! `rust-version = "1.89"`, above this workspace's 1.88 toolchain, and a second `apeiron` commit would break
//! the one-commit-per-git-source rule. Once the toolchain moves, a `NativeEndpoint` accept loop only has to
//! hand each accepted connection's halves to [`serve_stream`].
//!
//! The imported `serve_*_session` also replaced every request body with an empty one, so no `POST` could
//! have worked over the mesh; here the body is passed through.

use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::api::{router, ApiState};

/// Serve HTTP/1.1 on `io` against the control-plane router until the peer closes it.
pub async fn serve_stream<Io>(state: ApiState, io: Io) -> anyhow::Result<()>
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = TowerToHyperService::new(router(state));
    http1::Builder::new()
        .serve_connection(TokioIo::new(io), service)
        .await
        .map_err(|e| anyhow::anyhow!("http1: {e}"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::proxy::ProxyRegistry;

    fn state() -> ApiState {
        ApiState::new(
            Arc::new(ProxyRegistry::default()),
            Arc::new(|fut| {
                tokio::spawn(fut);
            }),
        )
    }

    async fn exchange(state: ApiState, request: &str) -> String {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn(serve_stream(state, server));
        let (mut r, mut w) = tokio::io::split(client);
        w.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        r.read_to_string(&mut out).await.unwrap();
        serve.await.unwrap().unwrap();
        out
    }

    #[tokio::test]
    async fn get_version_over_a_plain_duplex_stream() {
        let out = exchange(
            state(),
            "GET /version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.contains("caretaker-chaos"));
    }

    #[tokio::test]
    async fn post_bodies_reach_the_router() {
        let body = r#"{"name":"m","listen":"127.0.0.1:0","upstream":"127.0.0.1:9"}"#;
        let req = format!(
            "POST /proxies HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let out = exchange(state(), &req).await;
        assert!(
            out.starts_with("HTTP/1.1 201"),
            "body was dropped before the router: {out}"
        );
    }
}
