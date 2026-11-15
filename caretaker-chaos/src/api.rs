//! REST control plane with the toxiproxy `8474` JSON shape, so existing recipes drop in.
//!
//! ```text
//! GET    /version
//! GET    /proxies                      POST /proxies   {name, listen, upstream}
//! GET    /proxies/:name                DELETE /proxies/:name
//! GET    /proxies/:name/toxics         POST /proxies/:name/toxics   {type, attributes, toxicity, name?}   (name defaults to the type, as in toxiproxy)
//! DELETE /proxies/:name/toxics/:toxic
//! ```
//!
//! The router never spawns: creating a proxy hands its serve future to the [`Spawn`] the caller supplied.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::proxy::{Proxy, ProxyRegistry, ProxySpec};
use crate::toxic::{Toxic, ToxicAttrs, ToxicKind};
use crate::ChaosError;

/// Where a proxy's serve future runs. The binary supplies this (`tokio::spawn`); tests may supply their own.
pub type Spawn = Arc<dyn Fn(Pin<Box<dyn Future<Output = ()> + Send>>) + Send + Sync>;

/// Shared state of the control plane.
#[derive(Clone)]
pub struct ApiState {
    pub registry: Arc<ProxyRegistry>,
    pub spawn: Spawn,
}

impl ApiState {
    pub fn new(registry: Arc<ProxyRegistry>, spawn: Spawn) -> Self {
        ApiState { registry, spawn }
    }
}

/// The REST router.
pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/version", get(version))
        .route("/proxies", get(list_proxies).post(create_proxy))
        .route("/proxies/:name", get(get_proxy).delete(delete_proxy))
        .route("/proxies/:name/toxics", get(list_toxics).post(add_toxic))
        .route("/proxies/:name/toxics/:toxic", delete(remove_toxic))
        .with_state(state)
}

/// The REST router behind bearer-token auth: 401 for a missing or unknown token, 403 for a missing scope.
pub fn authed_router(state: ApiState, require: crate::auth::RequireApiKey) -> Router {
    use axum::extract::Request;
    use axum::http::header;
    use axum::middleware::{from_fn, Next};

    router(state).layer(from_fn(move |req: Request, next: Next| {
        let require = require.clone();
        async move {
            let token = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "));
            match token.and_then(|t| require.verify(t)) {
                Some(key) if key.has_scope(&require.scope) => next.run(req).await,
                Some(_) => (StatusCode::FORBIDDEN, "scope mismatch").into_response(),
                None => (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response(),
            }
        }
    }))
}

async fn version() -> &'static str {
    concat!("caretaker-chaos ", env!("CARGO_PKG_VERSION"))
}

fn spec_json(spec: &ProxySpec) -> Value {
    json!({"name": spec.name, "listen": spec.listen, "upstream": spec.upstream})
}

fn error(status: StatusCode, msg: impl ToString) -> Response {
    (status, Json(json!({"error": msg.to_string()}))).into_response()
}

fn status_for(e: &ChaosError) -> StatusCode {
    match e {
        ChaosError::ProxyNotFound(_) | ChaosError::ToxicNotFound(_) => StatusCode::NOT_FOUND,
        ChaosError::ProxyExists(_) | ChaosError::ToxicExists(_) => StatusCode::CONFLICT,
        ChaosError::Parse(_)
        | ChaosError::InvalidSpec(_)
        | ChaosError::InvalidAttr(_)
        | ChaosError::Bind { .. } => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn fail(e: ChaosError) -> Response {
    error(status_for(&e), e)
}

async fn list_proxies(State(s): State<ApiState>) -> Json<Value> {
    let proxies = s.registry.list().await;
    Json(json!({"proxies": proxies.iter().map(|p| spec_json(&p.spec)).collect::<Vec<_>>()}))
}

async fn get_proxy(State(s): State<ApiState>, Path(name): Path<String>) -> Response {
    match s.registry.get(&name).await {
        Some(p) => Json(spec_json(&p.spec)).into_response(),
        None => fail(ChaosError::ProxyNotFound(name)),
    }
}

fn parse_body(body: &str) -> Result<Value, ChaosError> {
    serde_json::from_str(body).map_err(|e| ChaosError::Parse(e.to_string()))
}

fn field_str(v: &Value, k: &str) -> Result<String, ChaosError> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ChaosError::InvalidSpec(format!("{k} missing or not a string")))
}

async fn create_proxy(State(s): State<ApiState>, body: String) -> Response {
    let run = async {
        let v = parse_body(&body)?;
        let spec = ProxySpec {
            name: field_str(&v, "name")?,
            listen: field_str(&v, "listen")?,
            upstream: field_str(&v, "upstream")?,
        };
        if s.registry.get(&spec.name).await.is_some() {
            return Err(ChaosError::ProxyExists(spec.name));
        }
        let proxy = Arc::new(Proxy::new(spec.clone()));
        // Bind before registering so a bad or busy address is reported to the caller, not logged.
        let listener = proxy.bind().await?;
        s.registry.insert(Arc::clone(&proxy)).await?;
        let name = spec.name.clone();
        (s.spawn)(Box::pin(async move {
            if let Err(e) = proxy.serve_on(listener).await {
                tracing::error!("proxy {name} stopped: {e}");
            }
        }));
        Ok(spec)
    };
    match run.await {
        Ok(spec) => (StatusCode::CREATED, Json(spec_json(&spec))).into_response(),
        Err(e) => fail(e),
    }
}

async fn delete_proxy(State(s): State<ApiState>, Path(name): Path<String>) -> Response {
    match s.registry.remove(&name).await {
        Some(proxy) => {
            // Free the port and drop live connections; removing the registry entry alone left it serving.
            proxy.shutdown();
            StatusCode::NO_CONTENT.into_response()
        }
        None => fail(ChaosError::ProxyNotFound(name)),
    }
}

async fn list_toxics(State(s): State<ApiState>, Path(name): Path<String>) -> Response {
    match s.registry.get(&name).await {
        Some(p) => {
            let toxics = p.list_toxics().await;
            Json(json!({"toxics": toxics.iter().map(Toxic::to_json).collect::<Vec<_>>()})).into_response()
        }
        None => fail(ChaosError::ProxyNotFound(name)),
    }
}

async fn add_toxic(State(s): State<ApiState>, Path(name): Path<String>, body: String) -> Response {
    let Some(proxy) = s.registry.get(&name).await else {
        return fail(ChaosError::ProxyNotFound(name));
    };
    let run = async {
        let v = parse_body(&body)?;
        let type_ = field_str(&v, "type")?;
        let kind = ToxicKind::from_wire(&type_)
            .ok_or_else(|| ChaosError::InvalidSpec(format!("unknown toxic type: {type_}")))?;
        let empty = json!({});
        let attributes = ToxicAttrs::from_spec(kind, v.get("attributes").unwrap_or(&empty))?;
        let stream = v.get("toxicity").and_then(Value::as_f64).unwrap_or(1.0);
        if !(0.0..=1.0).contains(&stream) {
            return Err(ChaosError::InvalidSpec("toxicity must be within 0..=1".into()));
        }
        let name = v
            .get("name")
            .and_then(Value::as_str)
            .map_or_else(|| type_.clone(), str::to_owned);
        let toxic = Toxic {
            name,
            kind,
            attributes,
            stream,
        };
        proxy.add_toxic(toxic.clone()).await?;
        Ok(toxic)
    };
    match run.await {
        Ok(t) => (StatusCode::CREATED, Json(t.to_json())).into_response(),
        Err(e) => fail(e),
    }
}

async fn remove_toxic(State(s): State<ApiState>, Path((name, toxic)): Path<(String, String)>) -> Response {
    let Some(proxy) = s.registry.get(&name).await else {
        return fail(ChaosError::ProxyNotFound(name));
    };
    match proxy.remove_toxic(&toxic).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => fail(e),
    }
}
