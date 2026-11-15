//! REST control plane — JSON serialised through hashtrinity, not serde.
//!
//! The wire format is `hashtrinity::codec::syntax::{parse_surface, render_surface}`
//! against `Surface::Json`. The shape matches toxiproxy's `8474` API
//! closely (drop-in compatibility with existing recipes like
//! `webfold-bench/docs/BREAKING-IT.md`).

use crate::error::FaultboxError;
use crate::proxy::{Proxy, ProxyRegistry, ProxySpec, ToxicSpec};
use crate::Result;
use crate::toxic::{Toxic, ToxicAttrs, ToxicKind};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use hashtrinity::codec::syntax::{
    parse_surface, render_surface, Atom, Surface, SyntaxTerm,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone)]
pub struct ApiState {
    pub registry: Arc<ProxyRegistry>,
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/version", get(version))
        .route("/proxies", get(list_proxies).post(create_proxy))
        .route("/proxies/:name", get(get_proxy).delete(delete_proxy))
        .route("/proxies/:name/toxics", get(list_toxics).post(add_toxic))
        .route("/proxies/:name/toxics/:toxic", axum::routing::delete(remove_toxic))
        .with_state(state)
}

/// Build a router with bearer-token auth wired in. The
/// `RequireApiKey` lives in `faultbox-auth` (gated by the `auth`
/// feature on faultbox-core). On failure: 401 if the token is
/// missing/invalid, 403 if the scope is wrong.
///
/// Implementation: a thin axum middleware that pulls the bearer
/// header, verifies via `RequireApiKey`, and short-circuits with the
/// right status code on failure.
#[cfg(feature = "auth")]
pub fn authed_router(state: ApiState, require: faultbox_auth::RequireApiKey) -> Router {
    use axum::body::Body;
    use axum::http::{header, StatusCode, Response as HttpResponse};
    use axum::middleware::{from_fn, Next};
    use axum::extract::Request;
    use axum::response::{IntoResponse, Response};

    async fn auth_middleware(
        require: faultbox_auth::RequireApiKey,
        req: Request,
        next: Next,
    ) -> Response {
        let header = req.headers().get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        match header.and_then(|t| require.verify(t)) {
            Some(key) if key.has_scope(&require.scope) => next.run(req).await,
            Some(_) => (StatusCode::FORBIDDEN, "scope mismatch").into_response(),
            None => (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response(),
        }
    }

    let require_for_layer = require.clone();
    router(state).layer(from_fn(move |req: Request<Body>, next: Next| {
        let require = require_for_layer.clone();
        async move { auth_middleware(require, req, next).await }
    }))
}

async fn version() -> impl IntoResponse {
    "v0.1 faultbox on Ptyktos/transport"
}

async fn list_proxies(State(s): State<ApiState>) -> impl IntoResponse {
    let proxies = s.registry.list().await;
    let specs: Vec<SyntaxTerm> = proxies.iter().map(|p| spec_to_term(&p.spec)).collect();
    let body = render_surface(
        &SyntaxTerm::Bu(vec![("proxies".into(), SyntaxTerm::Fourth(specs))]),
        Surface::Json,
    );
    ([("content-type", "application/json")], body)
}

async fn get_proxy(State(s): State<ApiState>, Path(name): Path<String>) -> impl IntoResponse {
    match s.registry.get(&name).await {
        Some(p) => {
            let body = render_surface(&spec_to_term(&p.spec), Surface::Json);
            (StatusCode::OK, [("content-type", "application/json")], body).into_response()
        }
        None => not_found("proxy not found"),
    }
}

fn spec_to_term(spec: &ProxySpec) -> SyntaxTerm {
    SyntaxTerm::Bu(vec![
        ("name".into(), SyntaxTerm::B(Atom::Str(spec.name.clone()))),
        ("listen".into(), SyntaxTerm::B(Atom::Str(spec.listen.clone()))),
        ("upstream".into(), SyntaxTerm::B(Atom::Str(spec.upstream.clone()))),
    ])
}

async fn create_proxy(
    State(s): State<ApiState>,
    body: String,
) -> axum::response::Response {
    match create_proxy_inner(s, body).await {
        Ok(resp) => resp,
        Err(e) => error_response(StatusCode::BAD_REQUEST, format!("{e}")),
    }
}

async fn create_proxy_inner(s: ApiState, body: String) -> std::result::Result<axum::response::Response, FaultboxError> {
    let term = parse_surface(Surface::Json, &body).map_err(|e| FaultboxError::Parse(format!("{e:?}")))?;
    let spec = parse_proxy_spec(&term)?;
    let listen: SocketAddr = spec.listen.parse().map_err(|e| {
        FaultboxError::Bind { addr: spec.listen.clone(), source: Box::new(e) }
    })?;
    let proxy = Arc::new(Proxy::new(spec.clone()));
    s.registry.insert(Arc::clone(&proxy)).await?;
    let serve_name = proxy.spec.name.clone();
    tokio::spawn(async move {
        if let Err(e) = proxy.serve().await {
            tracing::error!("proxy {serve_name} serve failed: {e}");
        }
    });
    let _ = listen;
    let body = render_surface(&spec_to_term(&spec), Surface::Json);
    Ok((StatusCode::CREATED, [("content-type", "application/json")], body).into_response())
}

fn parse_proxy_spec(t: &SyntaxTerm) -> Result<ProxySpec> {
    let fields = match t {
        SyntaxTerm::Bu(m) => m,
        _ => return Err(FaultboxError::InvalidSpec("expected object".into())),
    };
    let get = |k: &str| -> Result<&SyntaxTerm> {
        fields.iter()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v)
            .ok_or_else(|| FaultboxError::InvalidSpec(format!("missing field: {k}")))
    };
    let get_str = |k: &str| -> Result<String> {
        match get(k)? {
            SyntaxTerm::B(Atom::Str(s)) => Ok(s.clone()),
            _ => Err(FaultboxError::InvalidSpec(format!("{k} must be string"))),
        }
    };
    Ok(ProxySpec {
        name: get_str("name")?,
        listen: get_str("listen")?,
        upstream: get_str("upstream")?,
    })
}

async fn delete_proxy(State(s): State<ApiState>, Path(name): Path<String>) -> impl IntoResponse {
    match s.registry.remove(&name).await {
        Some(_) => StatusCode::NO_CONTENT.into_response(),
        None => not_found("proxy not found"),
    }
}

async fn list_toxics(State(s): State<ApiState>, Path(name): Path<String>) -> impl IntoResponse {
    match s.registry.get(&name).await {
        Some(p) => {
            let toxics = p.list_toxics().await;
            let items: Vec<SyntaxTerm> = toxics.iter().map(toxic_to_term).collect();
            let body = render_surface(
                &SyntaxTerm::Bu(vec![("toxics".into(), SyntaxTerm::Fourth(items))]),
                Surface::Json,
            );
            (StatusCode::OK, [("content-type", "application/json")], body).into_response()
        }
        None => not_found("proxy not found"),
    }
}

fn toxic_to_term(t: &Toxic) -> SyntaxTerm {
    let mut fields: Vec<(String, SyntaxTerm)> = Vec::new();
    fields.push(("name".to_string(), SyntaxTerm::B(Atom::Str(t.name.clone()))));
    fields.push(("kind".to_string(), SyntaxTerm::B(Atom::Str(t.kind.wire_str().into()))));
    fields.push(("stream".to_string(), SyntaxTerm::B(Atom::Num(t.stream.to_string()))));
    let attrs_term = t.attributes.to_term();
    if let SyntaxTerm::Bu(m) = &attrs_term {
        if !m.is_empty() {
            fields.push(("attributes".to_string(), attrs_term));
        }
    }
    SyntaxTerm::Bu(fields)
}

async fn add_toxic(
    State(s): State<ApiState>,
    Path(name): Path<String>,
    body: String,
) -> axum::response::Response {
    match add_toxic_inner(s, name, body).await { Ok(r) => r, Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")), }
}

async fn add_toxic_inner(
    s: ApiState,
    name: String,
    body: String,
) -> std::result::Result<axum::response::Response, FaultboxError> {
    let proxy = match s.registry.get(&name).await {
        Some(p) => p,
        None => return Ok(not_found("proxy not found")),
    };
    let term = parse_surface(Surface::Json, &body).map_err(|e| FaultboxError::Parse(format!("{e:?}")))?;
    let spec = parse_toxic_spec(&term)?;
    let kind = ToxicKind::from_wire(&spec.type_)
        .ok_or_else(|| FaultboxError::InvalidSpec(format!("unknown toxic: {}", spec.type_)))?;
    let attrs = attrs_from_spec(&spec.attributes, kind)?;
    let toxic = Toxic {
        name: format!("{}-{}", spec.type_, uuid::Uuid::new_v4()),
        kind,
        attributes: attrs,
        stream: spec.toxicity,
    };
    proxy.add_toxic(toxic).await?;
    let body = render_surface(
        &SyntaxTerm::Bu(vec![("status".into(), SyntaxTerm::B(Atom::Str("ok".into())))]),
        Surface::Json,
    );
    Ok((StatusCode::CREATED, [("content-type", "application/json")], body).into_response())
}

async fn remove_toxic(
    State(s): State<ApiState>,
    Path((name, toxic)): Path<(String, String)>,
) -> impl IntoResponse {
    let proxy = match s.registry.get(&name).await {
        Some(p) => p,
        None => return not_found("proxy not found"),
    };
    match proxy.remove_toxic(&toxic).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(FaultboxError::ToxicNotFound(_)) => not_found("toxic not found"),
        Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")),
    }
}

#[derive(Debug)]
struct ParsedToxicSpec {
    type_: String,
    attributes: SyntaxTerm,
    toxicity: f64,
}

fn parse_toxic_spec(t: &SyntaxTerm) -> Result<ParsedToxicSpec> {
    let fields = match t {
        SyntaxTerm::Bu(m) => m,
        _ => return Err(FaultboxError::InvalidSpec("expected object".into())),
    };
    let get = |k: &str| -> Result<&SyntaxTerm> {
        fields.iter().find(|(kk, _)| kk == k).map(|(_, v)| v).ok_or_else(|| FaultboxError::InvalidSpec(format!("missing field: {k}")))
    };
    let type_ = match get("type")? {
        SyntaxTerm::B(Atom::Str(s)) => s.clone(),
        _ => return Err(FaultboxError::InvalidSpec("type must be string".into())),
    };
    let attributes = get("attributes")?.clone();
    let toxicity = match get("toxicity") {
        Ok(SyntaxTerm::B(Atom::Num(s))) => s.parse().unwrap_or(1.0),
        _ => 1.0,
    };
    Ok(ParsedToxicSpec { type_, attributes, toxicity })
}

fn attrs_from_spec(attributes: &SyntaxTerm, kind: ToxicKind) -> Result<ToxicAttrs> {
    let m = match attributes {
        SyntaxTerm::Bu(m) => m,
        _ => return Err(FaultboxError::InvalidSpec("attributes must be object".into())),
    };
    let get_u64 = |k: &str| -> Result<u64> {
        match m.iter().find(|(kk, _)| kk == k).map(|(_, v)| v) {
            Some(SyntaxTerm::B(Atom::Num(s))) => s.parse().map_err(|_| {
                FaultboxError::InvalidAttr(format!("{k} not a u64: {s}"))
            }),
            _ => Err(FaultboxError::InvalidAttr(format!("{k} missing or not numeric"))),
        }
    };
    let get_str = |k: &str| -> Result<String> {
        match m.iter().find(|(kk, _)| kk == k).map(|(_, v)| v) {
            Some(SyntaxTerm::B(Atom::Str(s))) => Ok(s.clone()),
            _ => Err(FaultboxError::InvalidAttr(format!("{k} missing or not string"))),
        }
    };
    let mut a = ToxicAttrs::default();
    match kind {
        ToxicKind::Latency => {
            a.latency_ms = Some(get_u64("latency")?);
            if let Ok(v) = get_u64("jitter") { a.jitter_ms = Some(v); }
        }
        ToxicKind::Bandwidth => {
            a.rate_kbps = Some(get_u64("rate")?);
        }
        ToxicKind::Timeout => {
            a.timeout_ms = Some(get_u64("timeout")?);
        }
        ToxicKind::SlowClose => {
            a.latency_ms = Some(get_u64("delay")?);
        }
        ToxicKind::ResetPeer => {}
        ToxicKind::ChaosmonkeyProcessKill => {
            a.process_pattern = Some(get_str("process")?);
        }
        ToxicKind::DockerContainerKill => {
            a.container_id = Some(get_str("container")?);
        }
        ToxicKind::PveVmKill => {
            a.vmid = Some(get_u64("vmid")?);
        }
        ToxicKind::LxcContainerKill => {
            a.container_id = Some(get_str("container")?);
        }
        ToxicKind::K8sPodKill => {
            a.k8s_namespace = Some(get_str("namespace")?);
            a.k8s_pod = Some(get_str("pod")?);
        }
        ToxicKind::SpinInstanceKill => {
            a.spin_app_id = Some(get_str("app")?);
        }
        ToxicKind::WasmTrapInject => {
            a.wasm_module_hash = Some(get_str("module")?);
        }
        ToxicKind::ArcboxSandboxReset => {
            a.arcbox_profile = Some(get_str("profile")?);
        }
        ToxicKind::MicrosandboxJail => {
            a.microsandbox_profile = Some(get_str("profile")?);
        }
    }
    Ok(a)
}

fn not_found(msg: &str) -> axum::response::Response {
    let body = render_surface(
        &SyntaxTerm::Bu(vec![("error".into(), SyntaxTerm::B(Atom::Str(msg.into())))]),
        Surface::Json,
    );
    (StatusCode::NOT_FOUND, [("content-type", "application/json")], body).into_response()
}

fn error_response(status: StatusCode, msg: String) -> axum::response::Response {
    let body = render_surface(
        &SyntaxTerm::Bu(vec![("error".into(), SyntaxTerm::B(Atom::Str(msg)))]),
        Surface::Json,
    );
    (status, [("content-type", "application/json")], body).into_response()
}
