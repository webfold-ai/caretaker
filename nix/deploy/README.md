# Managed Freighter deployment: build, copy, run, prove

This directory builds the repo's own `nix/package.nix` with Crane on pinned nixpkgs / crane / rust-overlay, runs the unit that
`nix/module.nix` defines on a host that is **not** NixOS, and records a staging proof. Everything here was executed once for
item 182 (mini1 CT595 + mini2 build host, 2026-12-06); the sections "Proven" and "Not proven" are exact.

## Files
| File | Purpose |
| --- | --- |
| `flake.nix`, `flake.lock` | Packages `freighter` (module features `filesystem-index-backend` + `cloudflare-auth-backend`) and `freighter-proof` (same source, `filesystem-auth-backend`, **self-minted proof only**), plus `lib.unitDefinition` (the module evaluated alone). |
| `build.sh` | `nix build` of either package, prints the store path. |
| `copy-closure.sh` | Read-only `/nix/store` tar-pipe of the runtime closure into a container that has no Nix. |
| `unit-from-module.sh` | Renders the module's systemd unit from `nix eval` (needs `jq`). |
| `credential-unit.service` | Stand-in for the managed "credential unit" the module requires (copies the rendered 0600 YAML to `/run`). |
| `proof-staging.sh` | Staging proof with **self-minted auth**; refuses to run against a production-promoted configuration. |

## Pins and credentials
`flake.lock` pins only public inputs: nixpkgs `nixos-26.05` (c56a87d8), crane `v0.24.0` (32daa78a), rust-overlay (51c6dc40), rustc 1.99.0.
It was produced with `nix flake lock` on a host with **no GitHub credentials** and resolves there; re-check with
`nix flake metadata` (add `--no-update-lock-file` to fail on drift).

## The private dependency (Tasmanian-Cloud/lore)
`Cargo.lock` has one private git source. The Nix daemon has no credential, so the flake does not fetch it. Supply it as a
`cargo vendor` directory made on a host that does have GitHub access (the build box, or a CT with the forwarded agent):

```sh
CARGO_NET_GIT_FETCH_WITH_CLI=true cargo vendor --locked vendor      # download only; run where the credentials are
tar -C <dir> -c vendor | ssh <nix-host> 'tar -C /srv/freighter-src -x'   # pipe it; do not build where you vendor
export FREIGHTER_VENDOR_DIR=/srv/freighter-src/vendor
```

`flake.nix` reads `FREIGHTER_VENDOR_DIR` (so builds need `--impure`; `build.sh` passes it) and writes the matching
source-replacement `config.toml` for Crane's `cargoVendorDir`. If the lore rev in `Cargo.lock` changes, update the `rev` in `flake.nix`'s `vendored` block.

## Commands
```sh
# 1. build (on the Nix host)
FREIGHTER_VENDOR_DIR=/srv/freighter-src/vendor nix/deploy/build.sh freighter         # module package
FREIGHTER_VENDOR_DIR=/srv/freighter-src/vendor nix/deploy/build.sh freighter-proof   # proof package (never production)
# on a host without git: FLAKE_REF="tarball+file:///path/repo.tar.gz?dir=nix/deploy" nix/deploy/build.sh freighter

# 2. copy the closure into a container without Nix (read-only store, no Nix install)
nix/deploy/copy-closure.sh /nix/store/<hash>-freighter-2.0.1 ssh root@<host> pct exec <CT> -- tar -C / -x

# 3. render the module's unit and the credential unit on the container
nix/deploy/unit-from-module.sh | ssh root@<host> 'pct exec <CT> -- sh -c "cat > /etc/systemd/system/webfold-freighter.service"'
install -m 0644 nix/deploy/credential-unit.service /etc/systemd/system/freighter-credential.service   # on the container
# render /etc/freighter/nix-staging.yaml (0600, never printed), then:
systemctl daemon-reload && systemctl enable --now freighter-credential webfold-freighter

# 4. staging proof, self-minted auth (NOT Cloudflare Access)
FREIGHTER_PROOF_SELF_MINTED_AUTH=yes PROOF_BIN=/nix/store/<proof-hash>-freighter-2.0.1/bin/freighter \
  PLAIN_BIN=/opt/freighter/releases/<previous>/freighter nix/deploy/proof-staging.sh
```
Run `nix` through your host's queueing wrapper if builds share a machine (on mini2: `NIX=/usr/local/bin/m1-nix`).

## Proven (2026-12-06, source e1b9383, tests/results in the item 182 report)
- The package builds under Crane with the module's exact features (Crane's check phase ran).
- `nix/module.nix` evaluates; its unit (ExecStart = the store path, `LoadCredential`, `DynamicUser`, `StateDirectory`,
  `ProtectSystem=strict`, empty `CapabilityBoundingSet`) was rendered from that evaluation and ran from the store path on Debian systemd.
- With the **self-minted** proof package: authenticated `cargo publish` of a synthetic crate, resolve, download; refusal of the
  other environment's token (publish, index, download) and of no token; restart durability of the registry and of the S3 backend plus registry; rollback to the previous plain build and forward again.

## Not proven
- **The module was evaluated with a stub `systemd.services` option, not activated on a NixOS host.** Crane/systemd semantics ran under Debian systemd.
- **The production Cloudflare Access path.** The module's backend verifies Cloudflare Access JWTs; with placeholder `auth_team_base_url`,
  `auth_audience`, `auth_publish_access_ids` the service starts, refuses unauthenticated index/download (401), and `/healthcheck`
  returns 500 (the team's keys cannot be fetched). Per environment these four owner-held values are needed: `auth_team_base_url`,
  `auth_audience`, `auth_publish_access_ids` and the publisher's Access JWT. Promotion, rollback rehearsal with real values and a real-token publish/resolve/download are not done.
- The self-minted proof says nothing about production authentication. `proof-staging.sh` refuses to run if `/etc/freighter/PRODUCTION-PROMOTED` exists or a YAML carries a non-placeholder Cloudflare team URL.
- Freighter's own unit tests were not run outside Crane's check phase; no CI covers this directory.
