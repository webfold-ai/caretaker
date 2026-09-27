//! Read-only MCP surface for Conduit and other compatible federators.
//!
//! Only review evidence is exposed. The MCP server has no forge mutation,
//! patch, approval, or merge tools.

use std::sync::Arc;

use anyhow::{Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use caretaker_domain::ChangeId;
use caretaker_review::ReviewQueue;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt};

const MAX_ITEMS: usize = 100;
const MAX_STDIO_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
struct McpState {
    queue: Arc<parking_lot::RwLock<ReviewQueue>>,
    token_digest: [u8; 32],
}

pub fn router(queue: Arc<parking_lot::RwLock<ReviewQueue>>, token: &str) -> Result<Router, &'static str> {
    if token.len() < 32 {
        return Err("CARETAKER_MCP_TOKEN must contain at least 32 bytes");
    }
    let state = McpState {
        queue,
        token_digest: Sha256::digest(token.as_bytes()).into(),
    };
    Ok(Router::new().route("/mcp", post(handle)).with_state(state))
}

async fn handle(State(state): State<McpState>, headers: HeaderMap, Json(request): Json<Value>) -> Response {
    if !authorized(&headers, &state.token_digest) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let id = request.get("id").cloned();
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return rpc_error(id, -32600, "invalid JSON-RPC request");
    };
    if id.is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    let id = id.unwrap_or(Value::Null);
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "caretaker-review", "version": env!("CARGO_PKG_VERSION")}
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tool_definitions()}),
        "tools/call" => return call_tool(&state, id, request.get("params").unwrap_or(&Value::Null)),
        _ => return rpc_error(Some(id), -32601, "method not found"),
    };
    Json(json!({"jsonrpc":"2.0", "id": id, "result": result})).into_response()
}

fn call_tool(state: &McpState, id: Value, params: &Value) -> Response {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(Some(id), -32602, "tools/call requires params.name");
    };
    let queue = state.queue.read();
    let data = match name {
        "caretaker_review_queue" => json!({
            "count": queue.len(),
            "items": queue.pending_limited(MAX_ITEMS),
            "truncated": queue.len() > MAX_ITEMS
        }),
        "caretaker_review_results" => {
            let count = queue.completed_count();
            let items = queue.completed_runs_limited(MAX_ITEMS);
            json!({"count":count,"items":items,"truncated":count > MAX_ITEMS})
        }
        "caretaker_review_change" => {
            let Some(raw_id) = params
                .get("arguments")
                .and_then(|args| args.get("change_id"))
                .and_then(Value::as_str)
            else {
                return rpc_error(Some(id), -32602, "caretaker_review_change requires change_id");
            };
            let Ok(change_id) = raw_id.parse::<ChangeId>() else {
                return rpc_error(Some(id), -32602, "invalid caretaker change id");
            };
            match queue.lookup_change(&change_id) {
                Some(status) => json!(status),
                None => json!({"found":false,"change_id":change_id}),
            }
        }
        _ => return rpc_error(Some(id), -32602, "unknown read-only caretaker tool"),
    };
    Json(json!({
        "jsonrpc":"2.0",
        "id":id,
        "result":{
            "content":[{"type":"text","text":data.to_string()}],
            "structuredContent":data,
            "isError":false
        }
    }))
    .into_response()
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name":"caretaker_review_queue",
            "title":"List queued code reviews",
            "description":"Read up to 100 queued GitHub/GitLab/Gitea change reviews and their pinned revisions.",
            "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
        }),
        json!({
            "name":"caretaker_review_results",
            "title":"List completed code reviews",
            "description":"Read up to 100 completed caretaker review runs and their line-grounded findings.",
            "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
        }),
        json!({
            "name":"caretaker_review_change",
            "title":"Get a change review",
            "description":"Read current and superseded review status for a caretaker change id.",
            "inputSchema":{"type":"object","properties":{"change_id":{"type":"string","pattern":"^chg_"}},"required":["change_id"],"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
        }),
    ]
}

fn authorized(headers: &HeaderMap, expected_digest: &[u8; 32]) -> bool {
    let Some(value) = headers.get(axum::http::header::AUTHORIZATION) else {
        return false;
    };
    let Ok(value) = value.to_str() else { return false };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    let actual = Sha256::digest(token.as_bytes());
    actual
        .iter()
        .zip(expected_digest)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn rpc_error(id: Option<Value>, code: i32, message: &str) -> Response {
    Json(json!({
        "jsonrpc":"2.0",
        "id":id.unwrap_or(Value::Null),
        "error":{"code":code,"message":message}
    }))
    .into_response()
}

/// Bridge Conduit's local stdio MCP transport to the daemon's authenticated
/// HTTP MCP endpoint. Tool requests remain read-only at the daemon boundary.
pub async fn stdio_proxy(url: &str) -> Result<()> {
    let endpoint = reqwest::Url::parse(url).context("parsing CARETAKER_MCP_URL")?;
    if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
        anyhow::bail!("CARETAKER_MCP_URL must be an HTTP or HTTPS URL");
    }
    let token = std::env::var("CARETAKER_MCP_TOKEN")
        .context("CARETAKER_MCP_TOKEN is required for the MCP stdio bridge")?;
    if token.len() < 32 {
        anyhow::bail!("CARETAKER_MCP_TOKEN must contain at least 32 bytes");
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .context("building caretaker MCP HTTP client")?;
    let mut input = tokio::io::BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    while let Some(line) = read_bounded_line(&mut input, MAX_STDIO_REQUEST_BYTES).await? {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let request: Value = match serde_json::from_slice(&line) {
            Ok(value) => value,
            Err(_) => {
                write_stdio_response(
                    &mut output,
                    &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}),
                )
                .await?;
                continue;
            }
        };
        let is_notification = request.get("id").is_none();
        let response = match client
            .post(endpoint.clone())
            .bearer_auth(&token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(line)
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => {
                if !is_notification {
                    write_stdio_response(
                        &mut output,
                        &json!({"jsonrpc":"2.0","id":request.get("id"),"error":{"code":-32000,"message":"caretaker MCP service unavailable"}}),
                    )
                    .await?;
                }
                continue;
            }
        };
        if is_notification {
            continue;
        }
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        if !response.status().is_success() {
            write_stdio_response(
                &mut output,
                &json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"caretaker MCP request was denied or failed"}}),
            )
            .await?;
            continue;
        }
        let body = read_bounded_body(response).await?;
        let payload: Value = match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":"invalid caretaker MCP response"}})
            }
        };
        write_stdio_response(&mut output, &payload).await?;
    }
    Ok(())
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(reader: &mut R, limit: usize) -> Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let (take, newline, chunk) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return if line.is_empty() { Ok(None) } else { Ok(Some(line)) };
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let take = newline.unwrap_or(available.len());
            if line.len().saturating_add(take) > limit {
                anyhow::bail!("MCP stdio request exceeded {limit} bytes");
            }
            (take, newline.is_some(), available[..take].to_vec())
        };
        line.extend_from_slice(&chunk);
        reader.consume(take + usize::from(newline));
        if newline {
            return Ok(Some(line));
        }
    }
}

async fn read_bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
            anyhow::bail!("caretaker MCP response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn write_stdio_response<W: tokio::io::AsyncWrite + Unpin>(
    output: &mut W,
    response: &Value,
) -> Result<()> {
    output
        .write_all(serde_json::to_string(response)?.as_bytes())
        .await?;
    output.write_all(b"\n").await?;
    output.flush().await?;
    Ok(())
}
