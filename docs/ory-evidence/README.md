# docs/ory-evidence: Freighter authenticates against our stack (measured 2026-12-06, CT 595)

Item 253. Authentication is `ory-auth-backend`: Bearer JWTs from `auth.webfold.ai` (Ory Hydra), verified against its JWKS. See `docs/REGISTRY-PLAN.md`, "Authentication".

## Receipts

| receipt | what it shows | where |
| --- | --- | --- |
| box tests, `freighter-auth` | 7/7: token from the issuer accepted; bad signature, unknown key, wrong issuer, wrong audience, expired, not-yet-valid, malformed, absent each refused with its named reason; read vs write policy; cargo and OCI entry points agree; unreachable issuer is a 500, not a refusal | `cargo test -p freighter-auth --features ory-testkit` |
| box tests, `freighter-server` | 18/18 with `--features oci-test-engine --test ory_auth --test oci --test oci_blob_seam --test api`: the real router, six tokens, Cargo `/index` and OCI `/v2/` give the same status and the same named refusal; the token is never echoed | `crates/freighter-server/tests/ory_auth.rs` |
| box test, shipped configs | no build recipe, deploy script, sample config or doc we ship selects or describes the Cloudflare backend except as upstream, unused | `crates/freighter/tests/shipped_auth.rs` |
| deploy guard | 36 rows of `nix/deploy/test-guard.sh` (the placeholder classifier, now for the Ory keys) | run locally, bash + awk |
| live, CT 595 | `ory-live.out`, produced by `ory-live.sh` | below |

## Live check on CT 595 (`ory-live.out`)

Binary: `freighter` sha256 `664d40f7ddc3...b93e25` (release, features `filesystem-index-backend,ory-auth-backend,oci`, built on the build box from this branch), plus the test-only `ory_stub_issuer` sha256 `a2df007becb2...3af1bd`.

- **A, issuer = the real `https://auth.webfold.ai`.** `/healthcheck` 200 (the JWKS was fetched from the real issuer). No token: 401 `token_absent` on Cargo and OCI. A garbage token: 401 `token_malformed` on both. A token signed by a stub key: 401 `unknown_signing_key` on both, which can only be answered after the real JWKS was fetched (an unreachable issuer with no keys is a 500).
- **B, issuer = a local stub on loopback**, same binary, full matrix: the token minted by the issuer 404/200 (authenticated: Cargo finds nothing in the empty index, OCI `/v2/` pings), also accepted as the Basic password on OCI; wrong key `bad_signature`, wrong issuer `wrong_issuer`, wrong audience `wrong_audience`, expired `token_expired`, no token `token_absent`, each 401 with the same name on both surfaces. A reader token pushing to OCI: 403. An allow-listed publisher token: 202. No token in the instance logs, the stub log, the journal or any command line.

**Limitation, stated.** A token actually minted by `auth.webfold.ai` was NOT used: minting one needs a client secret (an owner-held value that was not read). So acceptance of a real Hydra token, including whether Hydra is configured to issue JWT (not opaque) access tokens, the `iss` string it puts in them (the discovery document says `https://auth.webfold.ai`, no trailing slash) and the audience it puts in them, is unproven. Everything else on instance A is real.

## What was changed on the guest (nothing else)

- created `/opt/freighter/releases/ory-auth/` with the two binaries above;
- during the run only: `/var/lib/freighter-ory-live/` (scratch: configs 0600, token header files 0600, logs, OCI data) and two throw-away processes on loopback ports 3200/3210 plus the stub on 3300; all removed or stopped by the script's exit trap (verified afterwards: no directory, no listener).
- No unit, drop-in, config, port or credential of the existing services was changed. Observed afterwards: `webfold-freighter` active; `freighter-production` inactive with `InactiveEnterTimestamp` 2026-12-06 15:02:09 UTC, which is before the live script started (15:03:44 UTC) and was not caused by any command of this work; its state before 15:02 was not captured here.
