# faultbox

Ptyktos-native TCP chaos proxy. Toxiproxy-shape on the
`transport` + `hashtrinity` + `relayfold` substrate; zero serde, zero
reqwest, zero bollard, zero kube.

## What it does

Bind a TCP listener in front of an upstream, attach one or more
toxics (latency, bandwidth, reset_peer, timeout, slow_close), and
expose them over a small REST API. Same JSON shape as toxiproxy's
`8474` endpoint so existing recipes
(`webfold-bench/docs/BREAKING-IT.md`) drop in.

## Layout

```
faultbox/
├── Cargo.toml                              workspace, transport pinned via git+tag
├── crates/
│   ├── faultbox-core/                     toxic trait + TCP proxy + axum REST
│   ├── faultbox-cli/                      faultbox binary (single binary, all subcommands)
│   ├── faultbox-targets/                  relayfold::LoadBalance-driven chaos-target pool
│   ├── faultbox-auth/                     bearer-token auth via biota-kleis::Seal (copied verbatim — kleis_seal + kleis_sha256 lifted into the crate so bedrock doesn't drag in). Provision with `faultbox-seal-token`, verify on REST with `--feature auth`.
│   ├── faultbox-overwatch/                 Ptyktos peer-mesh daemon. Exposes the chaos REST API over `transport::native::NativeEndpoint` (Ed25519 + X25519 + ChaCha20-Poly1305 — the iroh-free replacement). Dialkey enrolment via `transport::bastion`, chaos events via `transport::gossip`. The "patchbay" shape — peer-to-peer control plane for chaos recipes.
│   ├── faultbox-chaosmonkey/              SIGKILL process chaos
│   ├── faultbox-docker/                   Docker daemon HTTP chaos
│   ├── faultbox-pve/                      Proxmox VE chaos
│   ├── faultbox-lxc/                      LXD chaos
│   ├── faultbox-k8s/                      kube-apiserver chaos
│   ├── faultbox-spin/                     Fermyon Spin / WASM chaos
│   ├── faultbox-wasm/                     wasmtime fuel-exhaustion chaos
│   ├── faultbox-arcbox/                   arcbox sandbox reset
│   └── faultbox-microsandboxes/           micro-sandbox jail kill
└── README.md                              this file
```

## The Ptyktos subsumption

Per `spbench/src/main.rs:1` — "zero serde, hashtrinity codec only" — and
the same one-Term-at-a-different-applicative pattern across all
faultbox crates:

```text
Toxic = { name, kind, attributes, stream }
```

`kind` selects the applicative (latency on bytes, kill on a process,
kill on a docker container, kill on a k8s pod, trap on a wasm module,
reset on an arcbox sandbox, jail on a micro-sandbox, ...). `attributes`
parameterises it. `stream` is the per-occurrence probability for the
probabilistic kinds.

| what | generic Rust it would have been | Ptyktos replacement |
|---|---|---|
| JSON serialisation | `serde_json::{Value, json!, from_str, to_string}` | `hashtrinity::codec::syntax::{parse_surface, render_surface, Atom, Surface, SyntaxTerm}` |
| HTTP client | `reqwest::Client` | `transport::http_client::Client` |
| HTTP types | `reqwest::StatusCode` etc. | `transport::http_types::{Method, StatusCode, HeaderMap, Uri}` |
| TCP transport | `tokio::net::TcpListener` (raw) | `transport::native::NativeEndpoint` (dialkey-authenticated) — faultbox-core uses raw `tokio::net` for the toxiproxy-compat unauthenticated surface; the authenticated variant lives in `transport::edge_proxy::ConnectorPool` |
| Target picker | hand-rolled round-robin | `relayfold::LoadBalance::{RoundRobin, Random, Weighted, Consistent, Healthiest}` |
| Relations | hand-rolled maps | `relayfold::Relationships` (Zanzibar-style temporal) |
| Docker | `bollard::Docker` | `transport::http_client` against the Docker daemon HTTP API |
| Kubernetes | `kube::{Client, Config, api::{Api, DeleteParams}}` | `transport::http_client` against the kube-apiserver REST API |
| Wire format | `serde_json::Value` | `SyntaxTerm::Bu(Vec<(String, SyntaxTerm)>)` (hash-friendly, content-addressed via `hashtrinity`'s surface) |

## Build + test

```sh
# transport v0.1.0 is pinned via git+tag, requires network on first build
cargo build --release

# Run the integration tests (latency / bandwidth / reset_peer / timeout /
# no-toxics baseline):
cargo test --release -p faultbox-core --test integration
```

All 6 integration tests pass:
- `latency_toxic_slows_echo` — 200 ms latency toxic, ≥ 180 ms round-trip
- `bandwidth_toxic_throttles_throughput` — 1 KB/s cap, ≥ 2 s round-trip on 16 KB
- `reset_peer_toxic_closes_connection` — 100 % reset, connection drops within 3 s
- `timeout_toxic_closes_idle_connection` — 100 ms idle timeout
- `no_toxics_means_zero_overhead` — control, < 50 ms round-trip
- `rest_api_adds_and_lists_toxics` — REST harness end-to-end

## CLI

```sh
faultbox serve --listen 0.0.0.0:8474
faultbox proxy add <name> --listen :19222 --upstream webfold:9222
faultbox toxic add <name> --type latency --attr latency=200 --attr jitter=50
faultbox toxic add <name> --type reset_peer --stream 0.1
faultbox toxic add <name> --type bandwidth --attr rate=1024   # KB/s
faultbox toxic add <name> --type timeout --attr timeout=30000  # ms
faultbox toxic remove <name> <toxic>
faultbox list

# Chaos recipes — pick a target via the pool picker, attach a toxic, run for N s
faultbox chaos webfold-cdp \
    --toxic-kind latency \
    --attr latency=300 --attr jitter=50 \
    --algo round-robin \
    --target webfold-cdp \
    --duration 60
```

## REST API

Drop-in toxiproxy-compatible JSON shape. The wire format is
`hashtrinity::codec::syntax::SyntaxTerm` rendered via
`Surface::Json`, not `serde_json::Value`.

```
GET  /version
GET  /proxies
POST /proxies                                       {name, listen, upstream}
GET  /proxies/:name
DELETE /proxies/:name
GET  /proxies/:name/toxics
POST /proxies/:name/toxics                          {type, attributes, toxicity}
DELETE /proxies/:name/toxics/:toxic
```

Toxic types (`type` field):
`latency` | `bandwidth` | `reset_peer` | `timeout` | `slow_close`
| `chaosmonkey_process_kill` | `docker_container_kill` | `pve_vm_kill`
| `lxc_container_kill` | `k8s_pod_kill` | `spin_instance_kill`
| `wasm_trap_inject` | `arcbox_sandbox_reset` | `microsandbox_jail`

Each toxic kind's `attributes` is a JSON object with kind-specific keys
(`latency`, `jitter`, `rate`, `timeout`, `delay`, `container`, `vmid`,
`namespace`, `pod`, `app`, `module`, `profile`, `process`). Toxic
trait kinds live in `faultbox-core::toxic::ToxicKind`.

## Related work

- **toxiproxy** — the original; same JSON shape, Go daemon. faultbox is
  the Ptyktos-native reimplementation, dropping the binary-per-bench
  `agent-evals` / `memorybench` discipline in favour of one bin with
  one adapter registry.
- **spbench** — subsumption convention source. Per
  `spbench/src/main.rs:1`: "full CodSpeed SaaS subsumption, zero
  serde, hashtrinity codec only". We follow.
- **biota / biota-kleis** — credential plane. `faultbox-auth` copies
  `kleis_sha256.rs` + `kleis_seal.rs` verbatim from
  `/home/ctown/projects/biota/kleis/src/` because `biota-kleis`'s
  `Cargo.toml` transitively pins `bedrock` (which doesn't compile on
  this workspace). The Seal primitive itself is self-contained —
  hash-CTR keystream + HMAC-SHA256 + constant-time tag check, all
  on `sha256` — and lives in `faultbox-auth/src/kleis_seal.rs`. When
  biota-kleis ships with `default-features = false, features = ["seal"]`,
  swap the in-tree copies for a path-dep on the real crate.
- **synthetic-sciences/openscience** — peer agent implementation;
  documented in `superdocuments/docs/SETUP.md`.

## License

MIT OR Apache-2.0

## faultbox-overwatch (end-to-end HTTP over dialkey-authenticated peer mesh)

`faultbox-overwatch` binds a `transport::native::NativeEndpoint` and
serves HTTP/1.1 over its `raw_halves()`. The dialkey handshake has
already proved the peer's Ed25519 identity; the bytes over the
connection are plaintext (streaming-AEAD adapter is a further, not-yet-
built slice in transport itself — the transport handshake is the
authentication boundary).

Six integration tests pass:

```
faultbox-overwatch   6 passed
  - two_overwatch_instances_have_distinct_peer_ids
  - bastion_mint_then_enroll_pins_peer
  - bastion_enroll_with_unknown_token_fails
  - chaos_topic_is_deterministic
  - accept_loop_handles_one_inbound_peer
  - http_get_over_dialkey_authenticated_bistream   ← e2e HTTP over the mesh
```

The e2e test exercises the full path:

1. peer A binds `faultbox-overwatch` on a random port
2. peer B connects via `NativeEndpoint::connect`
3. both sides call `conn.raw_halves()` (the uploaded concrete type, iroh-free
   escape hatch for protocols that frame themselves — HTTP/1.1)
4. `OwnedHalvesDuplex` wraps the raw halves as an AsyncRead+AsyncWrite
5. hyper `http1::serve_connection` drives the same axum router the local
   CLI uses — the no-BiStreamDuplex layer
6. peer A responds 200 with `{"proxies":[]}`; peer B sees it end-to-end

Run it:

```sh
# CLI:
faultbox overwatch --listen 0.0.0.0:7331

# Test:
cargo test --release -p faultbox-overwatch --test integration
```
