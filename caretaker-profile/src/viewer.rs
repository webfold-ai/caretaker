//! HTTP viewer for a [`Profiler`]'s frames: a web page, JSON, folded stacks and an SVG flamegraph.
//!
//! This is puffin's "remote viewer" without a custom wire protocol: any browser (or `curl`) can watch a
//! running service. [`serve`] returns a future; the caller decides where it runs.

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::profiler::{FrameData, Profiler};

const PAGE: &str = r##"<!doctype html><meta charset="utf-8"><title>caretaker-profile</title>
<body style="font-family:monospace"><h3>caretaker-profile</h3>
<label>frame <select id="f"></select></label> <a id="folded" href="#">folded</a> <a id="json" href="#">json</a>
<div id="g"></div>
<script>
async function frames(){const r=await (await fetch('api/frames')).json();const s=document.getElementById('f');
 const cur=s.value;s.innerHTML=r.frames.map(f=>`<option value="${f.index}">#${f.index} ${((f.end_ns-f.start_ns)/1e6).toFixed(2)} ms</option>`).join('');
 if(cur)s.value=cur;else if(r.frames.length)s.value=r.frames[r.frames.length-1].index;show();}
async function show(){const i=document.getElementById('f').value;if(i==='')return;
 document.getElementById('g').innerHTML=await (await fetch(`api/frames/${i}/flamegraph.svg`)).text();
 document.getElementById('folded').href=`api/frames/${i}/folded`;document.getElementById('json').href=`api/frames/${i}`;}
document.getElementById('f').onchange=show;frames();setInterval(frames,2000);
</script>"##;

/// The viewer routes, rooted at `/`.
pub fn router(profiler: Profiler) -> Router {
    Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/api/frames", get(list))
        .route("/api/frames/latest", get(latest))
        .route("/api/frames/:index", get(one))
        .route("/api/frames/:index/folded", get(folded))
        .route("/api/frames/:index/flamegraph.svg", get(svg))
        .with_state(profiler)
}

/// Serve [`router`] on `listener` until it errors.
pub async fn serve(profiler: Profiler, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    axum::serve(listener, router(profiler)).await
}

fn missing() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"error": "frame not found (never recorded, or already dropped from the ring)"})),
    )
        .into_response()
}

fn frame_of(p: &Profiler, index: &str) -> Option<std::sync::Arc<FrameData>> {
    index.parse().ok().and_then(|i| p.frame(i))
}

async fn list(State(p): State<Profiler>) -> Json<Value> {
    let frames: Vec<Value> = p
        .frames()
        .iter()
        .map(|f| json!({"index": f.index, "start_ns": f.start_ns, "end_ns": f.end_ns, "threads": f.threads.len(), "scopes": f.threads.iter().map(|t| t.scopes.len()).sum::<usize>()}))
        .collect();
    Json(json!({"frames": frames}))
}

async fn latest(State(p): State<Profiler>) -> Response {
    p.latest_frame()
        .map_or_else(missing, |f| Json(f.to_json()).into_response())
}

async fn one(State(p): State<Profiler>, Path(i): Path<String>) -> Response {
    frame_of(&p, &i).map_or_else(missing, |f| Json(f.to_json()).into_response())
}

async fn folded(State(p): State<Profiler>, Path(i): Path<String>) -> Response {
    frame_of(&p, &i).map_or_else(missing, |f| {
        ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], f.folded()).into_response()
    })
}

async fn svg(State(p): State<Profiler>, Path(i): Path<String>) -> Response {
    frame_of(&p, &i).map_or_else(missing, |f| {
        ([(header::CONTENT_TYPE, "image/svg+xml")], f.flamegraph_svg()).into_response()
    })
}
