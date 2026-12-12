//! The production [`EdgePort`]: `edge-lb`'s control API over HTTP.

use std::time::Duration;

use async_trait::async_trait;
use saga_pipeline::edge::{EdgeRequest, Method, CONTROL_SECRET_HEADER};

use crate::ports::{EdgePort, EdgeResponse};

pub struct HttpEdge {
    base: String,
    secret: String,
    client: reqwest::Client,
}

impl HttpEdge {
    /// `base` is the control API root, e.g. `http://10.0.0.2:8080`.
    pub fn new(base: &str, secret: &str) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            // A redirect must never carry the control secret to another host.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            secret: secret.to_string(),
            client,
        })
    }
}

#[async_trait]
impl EdgePort for HttpEdge {
    async fn send(&self, req: &EdgeRequest) -> Result<EdgeResponse, String> {
        let url = format!("{}{}", self.base, req.path);
        let builder = match req.method {
            Method::Get => self.client.get(&url),
            Method::Post => self.client.post(&url),
            Method::Delete => self.client.delete(&url),
        }
        .header(CONTROL_SECRET_HEADER, &self.secret);
        let builder = match &req.body {
            Some(b) => builder.json(b),
            None => builder,
        };
        let resp = builder
            .send()
            .await
            .map_err(|e| format!("edge unreachable: {e}"))?;
        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| format!("edge response: {e}"))?;
        Ok(EdgeResponse { status, body })
    }
}

/// An edge that is not configured: every call fails, loudly.
pub struct NoEdge;

#[async_trait]
impl EdgePort for NoEdge {
    async fn send(&self, req: &EdgeRequest) -> Result<EdgeResponse, String> {
        Err(format!(
            "no edge is configured; cannot {:?} {}",
            req.method, req.path
        ))
    }
}
