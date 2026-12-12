# Upstream take-ins

## cloudflare/freighter: the base of this tree

Freighter is a fork of [cloudflare/freighter](https://github.com/cloudflare/freighter) (manifests: `MIT OR Apache-2.0`;
authors Noah Kennedy and Kornel Lesiński of Cloudflare, kept in every crate's `authors`). Upstream carried no licence
files; `LICENSE-MIT` and `LICENSE-APACHE` were added in #9 and apply to the Freighter code under both names.

- **Fork point:** upstream commit `a9bdb817c7c529bd81bc104b92decd539ba59e80` (2026-02-05), the last common ancestor.
- **Upstream sync:** all 12 upstream commits after the fork point, up to `a305af309cca5e570262dc9b0077796d9dc5649d`
  (2026-11-20, "fix: Add a log for healthcheck timeout 500"), were merged in #3 (`e66be001`, squashed) and #4.
- **Since 2026-12-12 this tree lives in `webfold-ai/caretaker` under `freighter/`**, merged with its full history (a
  subtree merge: every commit above is an ancestor of the merge commit). The former repository `webfold-ai/freighter` is
  retired after its consumers are repointed.

What we changed relative to upstream, by merged pull request (numbers are `webfold-ai/freighter` PRs; first-parent history
from the fork point):

| Range | What changed, in plain terms |
| --- | --- |
| #1 (`42844c5`) | An optional storage provider on Lore (`freighter-storage` feature `lore`). **Removed again in the caretaker move**: it never built without an uncommitted local `[patch]`, nothing enabled it, and its exact `quinn-proto` pin could not share a lock with caretaker. |
| #3, #4 (`e66be00`, `66b2747`) | The upstream sync above, and the manifest made resolvable in a standalone checkout. |
| #5 (`0135645`) | README rewritten for this fork. |
| #6, #7, #8 (`8d320a5`, `e1b9383`, `000fc74`) | A managed Nix deployment (`nix/`): package, module, staging proof and guard; a filesystem-auth release build for staging proofs. |
| #9 (`4d38751`) | P0: summ and ocync crates taken in (table below), licence files added. No behaviour change. |
| #10 (`3bacba8`) | `freighter-server` on axum 0.8 (no behaviour change; same status codes on a 28-request matrix). |
| #11 (`4935cc4`) | The OCI `/v2` surface, behind the cargo feature `oci` and `service.oci.enabled` (both default off). |
| #12 (`ef5d80d`) | OCI conformance (runner v1.1.1) and large-layer measurements against unmodified summ: 74 passed, 0 failed, 5 skipped of 79. |
| #14 (`ee97479`) | The `BlobBackend` seam (behaviour-neutral). |
| #13 (`1b20116`) | `freighter sync`: mirror digest-pinned images into a Freighter OCI registry (feature `oci`). |
| #15 (`154fd3f`) | OCI proxy cache of an upstream registry and admission control (allow/deny lists), new crate `freighter-oci-proxy`. |
| #16, #17 (`a894427`, `9048b4d`) | Staging receipts of the OCI surface with build provenance (`docs/p5-evidence`). |
| #18 (`2ff29c1`) | `IotaDbBlobBackend`: OCI blobs in iotaDB's blob face (`service.oci.blob_backend: iotadb`), new crate `freighter-oci-iotadb-blobs`. |
| #19, #20 (`a9e3f62`, `05bee0a`) | Our own authentication backend (`ory-auth-backend`: Bearer JWTs verified against a JWKS) and its hardening. |
| #21 (`5f03d73`) | Lock rows for cross-repository mounts. |
| #22 (`dc1060e`) | The take-in relevance sweep (the "Relevance decisions" section below). |
| #23 (`5194f05`) | `SECURITY.md` names the disclosure address. |
| #24, #25 (`8d400dc`, `de7b3d6`) | Internal build and infrastructure paths removed from the tree and from recorded evidence. |
| #26 (`73b2d7d`) | The Ed25519 model-artefact witness, verified at load. |
| #27, #28, #29 and `990f765` | `deploy/`: internal-network ingress and an interim health probe as systemd units, with review fixes. |
| caretaker move | Every crate manifest now states its package fields, dependencies and clippy lints itself (the values the old `[workspace]` root gave them; no value changed); the old root `Cargo.toml` and `Cargo.lock` are gone (one caretaker `Cargo.lock`); the release binary builds with the caretaker profile `freighter-release` (same settings as the old `[profile.release]`: `debug = true`, unwinding panics); `docker/Dockerfile`, `nix/package.nix` and `nix/deploy/flake.nix` build from the caretaker root; CI moved to `.github/workflows/freighter.yml` at the caretaker root. Then, so that caretaker's own gates (`cargo check --workspace --all-targets` at `-D warnings`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check`, `cargo deny check advisories`) pass with freighter inside them: the `freighter` binary's default feature is `filesystem-index-backend` (what every shipped build selects; an explicit `postgresql-index-backend` now takes precedence over it); `freighter-storage` builds `aws-sdk-s3` without its legacy `rustls` client and `sigv4a` (they pulled rustls 0.21, rustls-webpki 0.101, h2 0.3 and crypto-bigint 0.5, whose advisories have no fix on those lines); `tokio-postgres` 0.7.18; the lifted ocync and summ crates allow `collapsible_if`, `result_large_err` and unfulfilled lint expectations in their manifests (their source is unchanged by this); two `#[allow]`s on lifted code that our own earlier changes left unused (`FileStream::is_empty`, the empty engine match without `rocksdb`/`redb`); freighter's own crates fixed for the remaining clippy findings; every freighter crate formatted with rustfmt (`freighter/rustfmt.toml`: rustfmt defaults, not caretaker's settings). Tests and the OCI conformance run are unchanged by all of it (see the pull request). |

Upstream code that this fork carries unchanged keeps its upstream copyright lines; nothing upstream was relicensed.

## summ, ocync, Trow

Hard forks taken INTO this workspace (the house pattern used for Dynamo/uzu in omnigenous): the source is copied at a recorded
upstream commit, crates are renamed with the `freighter-oci-` prefix, the original library name is kept through `[lib] name`
so source files keep their `use summ_core::...` paths, each crate has a standalone `Cargo.toml` with a
`[package.metadata.upstream]` note, and the upstream licence text is kept unchanged at the repository root (`LICENSE.summ`,
`LICENSE.ocync`, `LICENSE.trow`). Every lifted `.rs` file starts with two added comment lines (`SPDX-License-Identifier: Apache-2.0` and `Lifted from <upstream> at <sha>; see UPSTREAM.md`); original copyright notices are untouched. The licence of each crate is also stated in its manifest and in the table below.

What is wired (P1b): only the `/v2` routes of `freighter-oci-summ-server-handlers`, with `summ-registry`, `summ-meta` (RocksDB engine) and `summ-storage` behind them, mounted by `freighter-server` behind the cargo feature `oci` AND `service.oci.enabled` (both default off). Not wired: the ocync crates, the discovery API, the web UI, pull counters, purge and the sweeper, and the `StorageProvider` trait (phase P2). Equivalence with the upstream product is not claimed.

| Our crate | Upstream repo + path | Upstream commit | Changes from upstream |
| --- | --- | --- | --- |
| `freighter-oci-summ-core` (lib `summ_core`) | summcr/summ `summ-core` | `1b1604b943e951e278477294b783d72d5707eec7` | None to `src/` or `tests/`. Standalone manifest (workspace-inherited versions written out). |
| `freighter-oci-summ-meta` (lib `summ_meta`) | summcr/summ `summ-meta` | `1b1604b943e951e278477294b783d72d5707eec7` | The RocksDB engine (`rocks_engine.rs`, `RocksEngine`) is behind a new cargo feature `rocksdb`, **off by default** (`src/lib.rs`: the two `#[cfg(feature = "rocksdb")]` lines on `pub mod rocks_engine;` and `pub use rocks_engine::RocksEngine;`) (`rocksdb` is an optional dependency; upstream has it as a hard dependency). `tests/engine.rs`: the RocksDB cases are gated on the same feature. One doctest in `version.rs` names `RocksEngine` and is changed from `no_run` to `ignore`. The `redb` feature is unchanged; the self dev-dependency trick is dropped (run its tests with `--features redb`). |
| `freighter-oci-summ-registry` (lib `summ_registry`) | summcr/summ `summ-registry` | `1b1604b943e951e278477294b783d72d5707eec7` | None to `src/` or `tests/`. Standalone manifest; its tests use the pure-Rust redb engine through the dev-dependency, so they run without RocksDB. |
| `freighter-oci-summ-storage` (lib `summ_storage`) | summcr/summ `summ-storage` | `1b1604b943e951e278477294b783d72d5707eec7` | None. Used as lifted (P1b): summ's filesystem `BlobStore` is what stores blobs when the OCI surface is on (host-local disk). The seam over the iotaDB S3 face (this `BlobStore` or the `StorageProvider` trait) is decided in phase P2, after item 204. |
| `freighter-oci-summ-server-handlers` (lib `summ_server`) | summcr/summ `summ-server` | `1b1604b943e951e278477294b783d72d5707eec7` | Dropped: `main.rs` (the binary) and `splash.rs` (startup banner). Kept: `/v2` handlers, discovery API, auth modes, pull counters, `ui/` and `ui.rs`, `seam`, `memory`, `config`, and `backend.rs` (the module that names the concrete engine) with `Engine::Rocks` gated on the `rocksdb` feature. Features `redb` / `rocksdb` pass through to `summ-meta`. `tests/purge.rs` and `tests/concurrency.rs` use `TEST_ENGINE` (RocksDB when that feature is on, else redb); `tests/wiring.rs` compares both engines and is gated on both features (not run in P0). |
| `freighter-oci-ocync-distribution` (lib `ocync_distribution`) | clowdhaus/ocync `crates/ocync-distribution` | `37474712c70d1d1e8d21cc0b5359e528496ed068` | Default feature is `non-fips` (upstream: `fips`, whose `aws-lc-fips-sys` needs a Go toolchain); `fips` stays selectable. Reason, recorded: the `fips` feature builds the AWS-LC FIPS module (Go toolchain and a validated-module build), which the build hosts and the nix package do not provide, and no FIPS requirement exists today; revisit if one appears. `rust-version` and `[lints] workspace = true` dropped (the workspace root differs). No source changes. Not taken in: the crate directory's `README.md` and `CLAUDE.md`. |
| `freighter-oci-ocync-sync` (lib `ocync_sync`) | clowdhaus/ocync `crates/ocync-sync` | `37474712c70d1d1e8d21cc0b5359e528496ed068` | Depends on `ocync-distribution` with its default (non-fips) features instead of `default-features = false`; test helper `#[path]` fixed for the renamed directory. No source changes. Not taken in: the crate directory's `README.md` and `CLAUDE.md`. |

Not taken in (P0): ocync's `ocync` binary crate, `bench/`, `xtask/`, `tools/`; summ's Dockerfiles, docs and scripts; Trow (see "Relevance decisions" below; licence kept as `LICENSE.trow`).

`LICENSE.trow` is byte-identical to Trow's `LICENSE`. Its appendix placeholders use braces (`{yyyy}`), which differs from the standard Apache text; `LICENSE.summ` and `LICENSE.ocync` are byte-identical to each other and use the standard brackets (`[yyyy]`).

## Relevance decisions (2026-12-10, Orca item 202)

The inventory was re-read against this tree. A capability is taken only when a named consumer in our stack needs it this quarter; nothing is lifted "to be complete".

- **Trow** (`Trow-Registry/trow` `1647223f78c6efc371b7ff52e301f230482c92c1`): TAKEN AS IDEA, NOT AS CODE. The proxy cache of any upstream registry and the approve/deny admission lists are already written natively in `freighter-oci-proxy` (P4, #15): a pull-through cache with per-upstream prefixes, single-flight fetches and bounded fetches, and a default-deny allow-list with optional digest pins. NOT TAKEN: the Trow crate itself; the containerd/cri-o mirror configuration (client configuration, and there is no containerd/cri-o consumer - the compose stacks name repositories and pin by digest); the validating admission webhook and the helm chart (no Kubernetes consumer this quarter; registry-side admission is the enforcement point for the compose stacks and caretaker, and a webhook would duplicate it at a layer we do not run). `LICENSE.trow` stays as provenance.
- **summ** (`summcr/summ` `1b1604b943e951e278477294b783d72d5707eec7`): TAKEN: `summ-core`, `summ-meta`, `summ-registry`, `summ-storage` and `summ-server` (the `/v2` handlers). NOT MOUNTED: the discovery API, the web UI, the pull counters, the tag history and the purge/sweeper. No consumer: OCI clients and `freighter sync` use `/v2`; there is no UI to feed; operations use the metrics endpoint; the iotaDB blob face's offline collector is the GC path for blob bytes. The auth modes are superseded by our own Ory backend; the missing per-repository read isolation is a separate item (207), not a lift.
- **ocync** (`clowdhaus/ocync` `37474712c70d1d1e8d21cc0b5359e528496ed068`): TAKEN: `ocync-distribution` and `ocync-sync`, the engine of `freighter sync`.
- **MetaEngine**: RocksDB remains the recorded interim engine. The native replacement is an iotaDB-table `MetaEngine` (rule R25), tracked separately; the `MetaEngine` trait is the seam.

## RocksDB (summ-meta engine)
RocksDB is a C++ dependency (`librocksdb-sys`, static link). RocksDB itself is dual-licensed Apache-2.0 / GPL-2.0; **we choose Apache-2.0**.
The feature is off by default so the workspace builds without it. It is a take-in interim: durable state belongs in iotaDB (rule R25), so the
native replacement is a `MetaEngine` implementation on iotaDB tables (phase P2); the `MetaEngine` trait is the seam that makes the swap possible.

## P1b changes to lifted code
`freighter-oci-summ-server-handlers`: one function added to `src/app.rs`, `v2_routes(state)` (only the `/v2` routes, with no fallback, UI, discovery API or authentication layer, for embedding in the Freighter router). `router` and everything else are unchanged.
`backend.rs` is used as lifted (`Backend::open(dir, Engine::Rocks, ...)`), so blobs are summ's filesystem `BlobStore` and metadata is RocksDB. Not mounted: the discovery API, UI, pull counters, purge and the sweeper.

## Delta of the caretaker move to the lifted ocync crates
- `freighter-oci-ocync-distribution`: `aws/credentials/json.rs` `field()` chooses the greatest matching key with `max_by` instead of the last one in map order. Same rule, but no longer dependent on serde_json's `preserve_order` being off, which a caretaker workspace build turns on.

## Delta of P3 (`freighter sync`) to the lifted ocync crates
- `freighter-oci-ocync-distribution`: new file `src/wire.rs` and four call sites (`blob_exists`, `blob_pull`, `blob_mount`, `UploadSlot::push_stream`, `manifest_head`, `manifest_pull`, `manifest_push`, `referrers`): a digest or a manifest reference that goes into a request path must be `sha256:<64 lowercase hex>` or a tag, checked in the public method, so a value from a registry response (a descriptor, a tag list) is refused before any request. New `pub fn http_client()` (token-exchange HTTP client with connect and total timeouts and the crypto provider installed); the client itself still sets no timeout on blob and manifest requests, the run-level time limit of `freighter sync` bounds a run.
- `freighter-oci-ocync-sync`: the `OCYNC_TIMING_FILE` environment hook in `SyncEngine::run` (a file created at a path taken from the environment) is removed; nothing in the sync path reads an environment variable.
- Not taken in: the `ocync` binary crate stays out. `crates/freighter-oci-sync` is Freighter's own code (config, credential files, shape checks, the pin check) over the engine.
## Delta of P2 (the `BlobBackend` seam)
- `freighter-oci-summ-storage`: new file `src/backend.rs` (the trait `BlobBackend`, `FsBlobBackend = BlobStore`, and a forwarding `impl BlobBackend for BlobStore`), `async-trait` as a dependency, tests in `tests/backend_trait.rs`. `BlobStore` and every lifted file are unchanged.
- `freighter-oci-summ-server-handlers`: `Backend` holds `Arc<dyn BlobBackend>` instead of `BlobStore`; `Backend::open` builds the filesystem store as before, and the new `Backend::open_with_blobs` takes the backend from the caller.

## Delta of the P3 review fixes (#13)
- `freighter-oci-ocync-distribution`: `json.rs` gets `MAX_MANIFEST` (4 MiB) and `MAX_TAG_PAGE` (16 MiB) and `manifest_body`; a manifest pull, an index child pull and the referrers index are read with the cap (`AnswerTooLarge`), a tag-list page with its own; the unused `NO_LIMIT` is removed. `client.rs` gets `non_public_host` and a redirect policy on the blob and manifest HTTP clients (no redirect from a public registry to a loopback, private, link-local, carrier-grade-NAT or unspecified IP literal or `localhost`, at most 10 hops). `auth/token_exchange.rs` gets Layer 5, the realm bound by port for an IP or loopback registry; THREE upstream test cases that expected a realm on another port of the same address to be allowed are changed (`https://[2001:db8::1]/token` for `:5000` and `https://192.168.1.50:5001/token` for `:5000` now `Rejected("different port")`, and the loopback cases with realm port 9999 for a registry on 5000 now use port 5000).
- `freighter-oci-ocync-sync`: `engine.rs` gets `exact_len` and `size_error`: a source blob must carry exactly the descriptor's bytes (checked in the direct push path and in the staging pull path); nothing else in the engine changed.

## Delta of P4 (proxy cache and admission control)
- `freighter-oci-summ-server-handlers`: `OpsError::Denied { reason }` (seam) and its mapping in `handlers/mod.rs` to `403` with the OCI error code `DENIED`; nothing else in the handlers changed.
- `freighter-oci-sync`: two new public functions, `registry_client` and `read_credential_pair`, so the proxy builds its upstream client and reads credential files with the same checks as `freighter sync` (owner-only regular files, never a symlink).
- New crate `freighter-oci-proxy` (Freighter's own code): the allow-list, the proxy configuration, `guard(inner, cache, config)` and the `Guard` registry decorator.
- `freighter-server`: `OciConfig` gets `proxy_file` and `admission_file`; `oci::open_cache_registry` opens the separate proxy cache store (`<data_dir>/proxy-cache`, reference validation off); `check_oci_startup` refuses either key without `enabled`.
- Review of #15: `freighter-oci-summ-server-handlers` gets `OpsError::Upstream { reason }` (seam) mapped to a `502` with the reason as the message; the proxy crate uses it for every upstream failure of a cache miss (the lifted handlers are otherwise unchanged).

## Delta of the IotaDbBlobBackend change (`service.oci.blob_backend: iotadb`)
- `freighter-oci-summ-storage`: `read.rs` gets the byte-source types `BlobSource` and `ByteStream` and `Blob::from_source`; `BlobStream` is now a thin wrapper over either the lifted file stream (unchanged code) or a source stream; `store.rs` gets `SealedUpload` and `BlobStore::seal_upload` (the first half of `commit_upload`, without the rename); `lib.rs` exports them. The filesystem path is the lifted code: the storage crate's 38 tests and the router-level scenario in `crates/freighter-server/tests/oci_blob_backends.rs` (31 rows, `fs` against the iotaDB backend) are the proof it did not change.
- New crate `freighter-oci-iotadb-blobs` (Freighter's own code): `IotaDbBlobBackend`, a `BlobBackend` over iotaDB's blob face. Not in the `oci`-OFF graph: it is an optional dependency of `freighter-server`'s `oci` feature.
- `freighter-server`: `OciConfig` gets `blob_backend` (`fs` default | `iotadb`), `iotadb_blob_url` and `iotadb_blob_key_file`, `check_oci_startup` refuses an inconsistent combination, `oci::open_registry_for` / `open_registry_over` open the registry over the chosen backend; `freighter`'s `main.rs` calls `open_registry_for` and logs `oci_blob_backend`.
