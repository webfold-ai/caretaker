# Item 785 slice 1 — lifting rustpatcher into caretaker: design record

Status: slice 1 (design record + the updater feature). Slice 2 (the publish seam) is seated by the
coordinator after this lands. Operately task `orchestrate-active-pi-21-FJNEflstpE6xKp7tB2o4OR`.

## Source and pin

The updater is **Tasmanian-Cloud/rustpatcher** (MIT), taken from **crates.io: `rustpatcher = "0.2"`**, with
`rustpatcher-macros 0.2` arriving transitively (`rustpatcher` re-exports the `public_key` attribute). The
pin is a **version requirement, never a rev** — the house pin law; this is a registry dependency, so the
req is the pin, and `Cargo.lock` holds the exact version for reproducible builds. The dependency is
**optional**, enabled only by the cargo feature below, so a default build neither compiles nor links any
of it. One resolution fact goes on the record: the req resolves **0.2.1** in this workspace's graph —
0.2.2 is unresolvable here (proof in the resolution boundary below); the API surface the glue uses
(`spawn`, `UpdaterMode::{Now,OnRestart,At}`, `Version`, `Patch`/`PatchInfo`, `embed::{EMBED_BOUNDS,
EMBED_REGION_LEN,embed}`, the `public_key` attribute) is identical across 0.2.1 and 0.2.2 (verified
against both tarballs). One pin note: rustpatcher's own req on `ed25519-dalek` (`"3.0.0-pre.1"`) admits
the stable 3.0.0, whose rand_core bump breaks `distributed-topic-tracker`'s rand-0.9 usage; our direct
optional dep exact-pins `ed25519-dalek = "=3.0.0-pre.1"` so the resolved tree is the one upstream builds
against.

- `#[rustpatcher::public_key(<expr>)]` — attribute macro; accepts any expression of `&'static str`
  (it converts through `Cow`). It installs a `ctor` startup constructor that registers the key and
  the app crate's `CARGO_PKG_VERSION` into the crate's embed cells. The `env!` in the macro's
  generated code is expanded **in the app crate**, so `Version::current()` reports the app's
  manifest version.
- `rustpatcher::spawn(UpdaterMode)` — starts the DHT publisher/distributor/updater actors. In
  debug builds it logs and skips init. In release builds it **verifies the running binary's own
  embed region at spawn** (`Distributor::new` → `Patch::from_self()` → `verify()`): an unsigned
  binary fails at spawn. Fail-closed before anything else happens.
- `rustpatcher::Version::current()` — the installed version (app manifest version).
- `Patch::verify()` — ed25519 `verify_strict` over `version || sha512(data)[..32] || size` against
  the embedded owner key, plus data-hash and size equality. Runs inside `Distributor::get_patch`
  **before the patch returns to the updater**; the only write, `self_replace::self_replace`, happens
  later in `UpdaterActor::try_download_patch`. So inside the crate, the signature check strictly
  precedes the write.
- Discovery filter: `check_for_updates` keeps only PatchInfos with `p.version > Version::current()`
  — a downgrade is never even downloaded. It is a filter, not a refusal with evidence; our law
  module re-asserts it as a typed refusal.

Platforms: Linux x86_64/arm64 and macOS x86_64/arm64 upstream; Windows not yet. The release host in
this fleet is Linux x86_64.

## (a) Which binary carries the updater first: `caretakerctl`

**Pick: `caretakerctl`.** `caretakers-bump` is the release cutter: it is the only writer of release
versions (the 530 law) and it runs inside the release lane and CI gates (`semver.yml`,
`release-on-main.yml`, `fleet-update.sh` stage 4). A self-replacing binary in that path races its
own release: it could replace itself mid-`apply` with a binary whose version differs from the
release it is cutting — exactly the version/registry disagreement the guard exists to make
impossible — and after slice 2 it would be self-signing, so the cutter must never distribute to
itself. `caretakerctl` is the operator CLI: standalone, no daemon, idempotent verbs, safe to
restart (the crate's execv restart lands on the help screen). The person running it chose to run
it on a host. `caretakerd` (the resident daemon) is the natural home for scheduled updates but is
a deployment with its own supply chain — a later slice, not this one.

## (b) Flags

- **Cargo feature `self-update`, default off.** `rustpatcher` is an optional dependency; the glue
  module, the clap variant and the dispatch arm are `#[cfg(feature = "self-update")]`. The version
  law (`selfupdate_law.rs`) is compiled only under `cfg(any(test, feature = "self-update"))`, so
  the default non-test binary compiles neither module and its behaviour is unchanged — asserted
  by `caretakerctl/tests/selfupdate_default_off.rs` (the default binary does not offer the verb
  and errors on it, and the rest of the suite is unchanged).
- **Runtime: a `caretakerctl self-update` verb, not the At-schedule mode.** `UpdaterMode::At(h, m)`
  needs a process resident across the scheduled minute (the crate's updater ticks every 56 s inside
  a resident actor). The operator CLI exits after each verb; a resident `caretakerctl` would be a
  daemon in disguise, and the daemon role belongs to `caretakerd`, which does not carry the updater
  in this slice. The verb uses `UpdaterMode::Now` and takes `--wait-secs` (default 300 ≈ five
  discovery ticks): it parks while the crate watches for a strictly-newer owner-signed patch; if
  the binary is replaced, the crate execv-restarts it (with empty argv — the new binary prints its
  help; documented UX); if the wait expires without a replacement it exits **non-zero** saying no
  replacement happened and that the crate does not distinguish "already newest" from "fleet has
  none" from "DHT unreachable" — an updater that cannot establish an answer is not a pass.
  Scheduled behaviour, if wanted later, is a systemd timer calling the same idempotent verb, which
  is the At-schedule with better supervision.

## (c) Version-law integration (the hard rule)

**The rule.** The updater applies only owner-signed releases at versions the registry guard
(caretaker's 530 law: published versions come only from `caretakers-bump apply`, fail-closed,
`docs/RELEASE.md`) would bless. A downgrade is refused, an unsigned bundle is refused, a version
below the installed one is refused, a guard-dissented version is refused — **and every check runs
before any write**.

Where each refusal lives in slice 1:

| Refusal | Where enforced | Evidence |
|---|---|---|
| Unsigned bundle | rustpatcher `Patch::verify()` (`verify_strict` + hash + size) inside `Distributor::get_patch`, strictly before `self_replace` | upstream 0.2.2 `src/patch.rs`, `src/distributor.rs`, `src/updater.rs` |
| Wrong public key | same `verify_strict` against the compiled owner key; the law tests run the vendored verify path (checksum-pinned) with real signatures by a non-owner key and assert the refusal | our law module tests (`selfupdate_law.rs`) over `rustpatcher_0_2_1_vendored.rs` |
| Below installed / equal | (i) upstream discovery filter `p.version > Version::current()` — never downloaded; (ii) our law module re-asserts it as typed `Downgrade` / `EqualVersion` — a filter is not a refusal with evidence | upstream + our `judge` tests |
| Guard-dissented version | our law module's `GuardDissent` refusal, checked first inside `judge`, with the refuse-before-write ordering asserted by a spy writer. The **live** enforcement point in slice 1 is the publish seam: `caretakers-bump apply` signs and publishes only after the registry guard passed (slice 2), so a dissented version is never signed and never distributed. An updater-side re-check before the crate's write is **not reachable against 0.2.2's public API** — there is no hook between `verify` and `self_replace`; the resolution paths are named below. | our `judge`/`apply` tests + this record |
| Malformed advertised version | `SemVer::from_components` refuses negative components (rustpatcher's `Version` is three `i32`s; its weighted-sum ordering and tuple order agree only on non-negative triples) before any comparison | our law module tests (`negative_components_are_a_malformed_version`) |
| Placeholder owner key | the verb refuses before `spawn` while the compiled key equals the committed placeholder; the placeholder is the ed25519 identity point, which `verify_strict` refuses for **every** signature, so even a bypassed gate cannot bless a bundle | our module + tests |
| Unsigned self at spawn | `Patch::from_self()` verifies the running binary at `spawn` — fail-closed before discovery | upstream `src/distributor.rs` |

The law module (`caretakerctl/src/selfupdate_law.rs`) holds the ordering in one place: `apply()`
runs signature law first (the bundle's own verification against the compiled owner key — the glue
delegates it to the crate's `verify_strict`), then the advertised-version sanity (negative
components are a malformed version), then the version law (`judge`: guard dissent first — a
dissented version is refused whatever its position — then installed ordering), then, and only
then, the writer. `CandidateBundle` and `BundleWriter` are the seams; the spy-writer tests assert
zero writes on every refusal path and exactly one on the bless path, whose signature is real (the
test bundle signs with its own owner key over the exact verify construction).

**The signature-law tests run the dependency's real code, not a paraphrase.** Because the crate
cannot compile in this workspace (the resolution boundary above), the verify path is vendored
byte-identically into `caretakerctl/src/rustpatcher_0_2_1_vendored.rs` from the rustpatcher 0.2.1
tarball (tarball sha256 `7d81217d726367137a3eccde4256a1e9a2ec761870e3e7b307e602c02eba6377`; MIT,
attributed in NOTICE): `Patch::verify`'s body, `cut_embed_section` and the region constants, and
`Version`'s weighted-sum `Ord::cmp`. Six mechanical deviations are listed in the fixture header
(`crate::` paths, the owner-key injection, the `VERSION_ASCII` source, the dropped macOS branches,
public fields for construction, the `EMBED_REGION` static omitted so the feature-on link cannot
collide with the real `#[no_mangle]` symbol). The test bundles carry a real 176-byte embed region,
`verify_signature` runs the vendored verify body on them (cut → hash → sign-hash → `verify_strict`
→ hash/size equality), the ordering test asserts tuple order against the vendored weighted-sum
`cmp` over the realistic release domain — and pins the crate's one ordering divergence there
(`(0, i32::MAX, i32::MAX)` sorts above `(1, 0, 0)` by weighted sum) rather than hiding it — and a
test pins the fixture file's sha256 so any edit is a deliberate re-vendor, never a drift. The
verifier under the vendored code is ed25519-dalek 2.2 in
tests; the feature build compiles the same source against 3.0.0-pre.1 — that difference is part of
the disclosed upstream boundary.

**Named hazard: where the patch version comes from.** The version a signed binary advertises lives
in its embed region, whose version bytes compile from **rustpatcher's own** `CARGO_PKG_VERSION`
(`src/embed.rs` `VERSION_ASCII`) — upstream's README confirms the flow ("if you increase the
version in /crates/rustpatcher/Cargo.toml"). `Version::current()` instead reports the app's
manifest version. Left alone, a signed caretakerctl would advertise `0.2.2` against an installed
`0.6.x` — the strict-newer filter and our law both refuse it, so **the channel is fail-closed by
construction until the publish seam stamps the release version into the region** (slice 2: rewrite
the region's 16 version bytes before signing, verify by re-reading the signed binary). This is the
safe direction: nothing can update until both halves (a real key and a correct version stamp)
exist.

## (d) The key-policy conflict, plainly

rustpatcher signs update bundles with **ed25519** (iroh-adjacent; the public half is z-base-32).
The owner's standing law **excludes Ed25519 for new signing keys** — caretaker's own signing paths
moved to ML-DSA-87 (`caretakerctl evidence verify` trusts ML-DSA PEM keys; `policy sign` signs
ML-DSA-87 records, OpenBao transit supported). The crate has no ML-DSA support in 0.2.2.

**Resolution path on record (the item 654 pattern):** the mechanics land now — feature off by
default, placeholder in place, nothing can update — and **the owner generates the key himself**:
one command in his own session, the public half shared through the approved channel, the private
half never handled by an agent. **No key is minted, embedded or generated by this lane**: the
placeholder is the ed25519 identity point, which has no private half anywhere, and nothing in this
diff signs anything.

**The law question left for the owner's word at keygen time:** does the Ed25519 exclusion cover a
binary-update patch signature — a channel signature over compiled artefacts, verified by
`verify_strict` inside the updater on a host — or only document/policy signing? If it covers this
too, the options are (i) hold the feature off until the channel carries an ML-DSA outer signature
(needs upstream support that 0.2.2 does not have — an upstream-request or thin-fork lane), or (ii)
the owner blesses ed25519 for this one channel explicitly. Until his word, the feature stays
default-off and the placeholder stays in place.

**Keygen step for the owner (his own session, never through an agent):**

```sh
# 1. in your own session, on your own machine:
cargo install rustpatcher            # the crate's own CLI (crates.io, version-pinned)
rustpatcher gen ./owner_key          # refuses to overwrite; writes the private half (z-base-32)
chmod 0400 ./owner_key               # the private half never leaves your hands, never enters a repo, slot or agent

# 2. the gen output prints the public half (z-base-32) and the attribute snippet.
#    The PUBLIC half travels through the approved channel you use for registry slots.

# 3. the release build takes it as a build-time input (not a repo file, not argv):
CARETAKER_OWNER_UPDATE_PUBKEY=<public half> cargo build --release --features self-update
```

A malformed key string fails at the first run of the built binary (the ctor decodes it and fails
loudly) — fail-closed; the key comes verbatim from `rustpatcher gen` output.

## Resolution boundary: the feature-on build is upstream-blocked (slice 1)

rustpatcher 0.2.2's dependency tree is built on the ed25519-dalek **pre-release** stack:
`distributed-topic-tracker 0.2.x` and rustpatcher both require `ed25519-dalek "3.0.0-pre.1"`,
which exact-pins `curve25519-dalek =5.0.0-pre.1`, whose code imports `digest::crypto_common` —
a re-export that exists only in digest's 0.11 rc line (upstream's own `Cargo.lock` pins digest
`0.11.0-rc.3`). This workspace requires digest **0.11.2+ finals** in every resolution: `hmac
0.13.0` (via `aws-sdk-s3 1.165` through `freighter-storage`, a workspace member) requires
`^0.11.2`, and sqlx 0.9.1, sha2 0.11.0, blake2 0.11, ssh-encoding, spki and ecdsa require
`^0.11` finals. One `Cargo.lock` cannot satisfy both. Five attempts, each proven by the box:

1. ed25519-dalek left floating (rustpatcher's req admits the stable 3.0.0) → `distributed-topic-
   tracker` fails to compile: `ThreadRng` (rand 0.9) is not a `CryptoRng` for 3.0.0's rand_core.
2. ed25519-dalek exact-pinned to `3.0.0-pre.1`, digest at 0.11.3 → `curve25519-dalek 5.0.0-pre.1`
   fails: `could not find crypto_common in digest`.
3. digest exact-pinned to `0.11.0-rc.1` in the manifest → resolution conflict with `hmac 0.13`'s
   `^0.11.2`; the graph is unsatisfiable.
4. digest precise-pinned to 0.11.2 in the lock (the newest final satisfying hmac) → same
   `crypto_common` compile failure; the re-export died before 0.11.0 shipped.

Pinning `distributed-topic-tracker` down does not help: every 0.2.x (0.2.4 through 0.2.8) is on
the pre-release stack, and Tasmanian-Cloud/rustpatcher's `main` is byte-identical to the published
0.2.2 — no stable-stack release exists upstream (crates.io's newest is 0.2.2).

5. And the published 0.2.2 cannot even be *resolved* into this graph: `cargo update -p rustpatcher
   --precise 0.2.2` fails because iroh 0.94 depends on `aead = "=0.6.0-rc.2"`, which requires
   `crypto-common ^0.2.0-rc.4` with its rc-era `os_rng` feature — a feature the final crypto-common
   0.2.1 (already in the graph, semver-compatible, and therefore unified into one node) no longer
   carries. The lock therefore holds rustpatcher 0.2.1 on the iroh 0.92 line of the same pre-release
   stack; the boundary is identical.

**Cargo-deny and cargo-audit picture.** `cargo deny check advisories` is red on main itself, inherited:
git2 0.21 (RUSTSEC-2026-0706, unsound, via caretaker-bump), rsa 0.9.10 (RUSTSEC-2023-0071, Marvin) and
rustls-pemfile 2.2.0 (RUSTSEC-2025-0134, unmaintained). The optional rustpatcher tree adds no NEW
advisory that any shipped binary could reach — its crates are never compiled while the feature is off
and the tree cannot compile anyway — but the lock carries them, so both scanners see them: deny flags
the curve25519-dalek AVX-512 advisory (RUSTSEC-2026-0620) plus crypto-bigint 0.5.5 and seventeen
hickory-proto 0.25.2 DNS/DNSSEC advisories (no fix inside the parents' reqs — hickory's fixes are
0.26.0-beta, crypto-bigint's is 0.7.6), and cargo audit adds unmaintained/unsound warnings for
atomic-polyfill, instant, paste, lru 0.13/0.16.4 and heapless 0.7.17 on top. All are ignored in
`deny.toml` and `.cargo/audit.toml` with that reasoning and a shared removal condition, per the house
pattern (the freighter lift did the same); the licences the locked-but-uncompiled wasm-side deps bring
(Unlicense ×3, MPL-2.0 ×1) are added to the allow list with the same note. This PR's scanner verdicts
are exactly main's.

**What this means for the slice.** The feature's default-off state is complete, compiling and
behaviour-tested; the version law is complete, compiling and tested in the default build (real
ed25519 signatures on the stable 2.x stack, per the crate's own verify construction); the
rustpatcher glue is written but does **not compile under the feature** until one of:

- upstream (rustonbsd / the Tasmanian-Cloud fork) releases rustpatcher on the stable dalek stack
  — the wiring then needs at most a version-req bump (`rustpatcher = "0.3"`, say) here;
- the owner blesses a patched fork of `curve25519-dalek 5.0.0-pre.1` (one import moved from
  digest's removed re-export to the standalone crypto-common crate) behind `[patch.crates-io]` —
  a crypto-crate fork, which is an owner-level decision, not a lane's.

Slice 2 (the publish seam) is unaffected by this boundary: it touches caretakers-bump, not the
updater's dependency tree, and can proceed once the review lands.

## (e) Publish seam sketch (slice 2 only — nothing here implements it)

`caretakers-bump apply --publish-updates` (its own flag, default off), with the owner's private
half in a 0400 slot (`CARETAKERS_BUMP_UPDATE_KEY_FILE`, or a slot dir next to the registry push
token: path never value, exact mode, exact owner, symlink refused — the push-token discipline).
Order of side effects, mirroring RELEASE.md's image order:

1. The registry guard reads published tags **before any build** (already apply's behaviour); a
   refused release is never signed.
2. Build the release binaries; **stamp the embed region's version bytes to the release version**
   (see the hazard above; the sign flow's own `set_embedded_patch_info` re-writes the crate-const
   version, so the stamp is a targeted byte write after it, verified by cutting and re-reading the
   signed binary).
3. Sign in place (`rustpatcher sign <bin> --key-file <slot>` or `Patch::sign` in-process), record
   version/size/hash in the release commit body and the signed evidence receipt.
4. Publish: run the signed binary on the publisher host so its `Publisher` advertises the
   `PatchInfo` on the DHT minute slot (or a headless publisher if the crate exposes one by then).
5. Recovery mirrors `image-tag`: a failed sign leaves an unsigned release that cannot be published;
   a failed publish leaves a normal release whose only missing piece is the update channel.

The guard-dissent law is enforced at this seam by inheritance: signing happens only after the
guard passed, so only blessed versions are ever signed — and the updater-side re-check joins the
moment the crate offers a pre-write hook (upstream request) or the write path is forked thin.

## Test map

Default-build tests (`cargo test -p caretakerctl`, no feature):

- the placeholder is the ed25519 identity point: z32 round-trips, `from_bytes` accepts, and both
  `verify` and `verify_strict` refuse a genuine signature made by a test key — the placeholder is
  inert, and no private half exists;
- the placeholder gate separates the placeholder from any other key, and the compiled key equals
  the placeholder exactly while `CARETAKER_OWNER_UPDATE_PUBKEY` is unset;
- **wrong public key refused**: a bundle signed correctly by a non-owner key fails `apply`'s
  signature law — through the vendored verify path — and the writer is never called;
- **unsigned and tampered refused**: a valid signature over the wrong message, and a body byte
  flipped after signing, each refuse through the vendored verify path; the writer is never called;
- **downgrade refused**, **equal version refused** (`judge`);
- **guard-dissent refused**, and dissent wins over a downgrade (the check order is pinned);
- **the bless path writes exactly once** — a real owner-signed, strictly newer, guard-blessed
  bundle, through the full `apply`;
- **refuse-before-write ordering**: the spy writer sees zero writes on every refusal path;
- negative version components are a malformed version, refused before any ordering;
- the tuple ordering the law uses agrees with the vendored rustpatcher 0.2.1 weighted-sum `cmp`
  over the non-negative domain (a real agreement check against the dependency's ordering code,
  not a self-comparison);
- the vendored verify fixture is pinned by sha256 — any edit to it is a deliberate re-vendor;
- `tests/selfupdate_default_off.rs`: the default binary's `--help` does not offer `self-update`,
  and `caretakerctl self-update` errors as an unrecognized subcommand — the default binary's
  behaviour is unchanged.

The glue (`selfupdate.rs`, feature-gated) carries no tests of its own in this slice: its build is
upstream-blocked (see the resolution boundary), and the wiring it adds — the embed anchor, the
verb, the `CandidateBundle` impl delegating signature law to `Patch::verify` — is exercised the
moment the feature compiles.

## Build mechanics for this lane

All builds run on the box (`box-run --host box`, `nice 10`, `CARGO_BUILD_JOBS=4`,
`CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, target dir `factory/.target/rustpatcher-lift-785`,
deleted when the lane closes); nothing builds on the workstation. Gates run here, all green unless
noted: `cargo fmt -p caretakerctl -- --check` (stable rustfmt wants to re-reformat main's own
`caretaker-verification` files because `.rustfmt.toml` carries nightly-only options — a tooling
artifact affecting main equally, not this diff), `cargo check`/`cargo clippy --all-targets
-D warnings` for caretakerctl (default build), `cargo test -p caretakerctl` (default build: **9
targets, 95 tests, 0 failed** — 12 of the bin target's 33 unit tests are the law suite, and the two
default-off behaviour tests run against the real binary), and `cargo deny check advisories` (verdict
exactly main's inherited red; delta zero after the reasoned ignore above). The feature-on check fails
inside curve25519-dalek as proven above — it is not a gate this PR can pass, and the design record
says so. Branch `yokoszn/rustpatcher-785`, DCO sign-off, PR against `main`.

---

# Item 785 slice 2 — the publish seam + the PQ signature layer

Status: slice 2. The owner's ruling **`ml-DSA/kem pls`** (item 785, e20510) closes the key-law
question in (d): **Ed25519 is not the owner's signing identity.** The release carries an
ML-DSA-87 (FIPS 204) signed update manifest under the existing item-654 anchor; rustpatcher's
Ed25519 signature stays inside the transport as a carrier-level integrity check under a key pair
the publish seam owns. The updater verifies the ML-DSA manifest **first**, then the carrier
signature, then the version law.

## The manifest schema (`caretaker.update-manifest/v1`)

Canonical JSON is `serde_json::to_vec` of this struct (field order as written, no whitespace); the
anchor signs `b"caretaker-update-manifest-v1\0" || canonical`.

```json
{
  "schema": "caretaker.update-manifest/v1",
  "version": "0.6.1",
  "platform": "linux-x86_64",
  "artifact_sha256": "<64 hex>",
  "bundle_sha256": "<64 hex>",
  "anchor_key_id": "ml-dsa-87:<digest>",
  "carrier_key_id": "ed25519:<8 hex>"
}
```

The signed envelope on disk (`update-manifest.json`) is
`{"schema": "caretaker.signed-update-manifest/v1", "manifest": {…}, "signature": "<ML-DSA-87 hex>"}`.
The other artefacts are `update-bundle.bin` (the carrier container: magic `CTUB1\n`, a u32-LE
descriptor length, the descriptor JSON naming version/platform/artifact digest/delta base digest,
then the artifact bytes) and `update-carrier.sig` (Ed25519 over
`b"caretaker-update-bundle-v1\0" || bundle`, hex).

The rustpatcher patch encoding is the transport's own and is upstream-blocked here (the
"Resolution boundary" above). The container is the carrier payload the manifest and the carrier
signature bind; when the patch builder compiles in this workspace it replaces the bundle's
artifact member, not the manifest layer.

## The keys

* **The owner's identity: ML-DSA-87, the item-654 anchor.** No new owner key is created for the
  manifest. The publish seam signs through the same OpenBao transit key and the same policy path
  the harness-policy records use (`CARETAKER_POLICY_SIGNING_KEY`, `OPENBAO_TOKEN_FILE` /
  `OPENBAO_TOKEN`): no second credential. The updater embeds the anchor's **public** half as
  `CARETAKER_UPDATE_ANCHOR_PUBKEY` (hex, 2,592 bytes). OpenBao unreachable ⇒ the seam refuses;
  there is no unsigned-manifest fallback.
* **The carrier: Ed25519, seam-owned, never the owner's identity.** Its public half is embedded as
  `CARETAKER_CARRIER_UPDATE_PUBKEY` (hex); the same key pair's z-base-32 encoding is what
  rustpatcher's `#[public_key]` embed takes. The private half lives only in an owner-only slot
  (mode 0400, symlinks refused, checked before the bytes are read).

## The owner's one command (his own session; the pack's keygen text)

The ML-DSA anchor already exists from item 654 (`caretakerctl policy keygen --transit …`); there
is **no new owner key for the manifest**. The only new key is the carrier's, generated once:

```sh
# in your own session, on your own machine:
caretakers-bump carrier-keygen --key-file ~/.config/caretaker/update-carrier.key
# prints the public half (hex and z-base-32) and the key id; the private half never leaves the slot

# on the release build, embed the PUBLIC halves:
CARETAKER_UPDATE_ANCHOR_PUBKEY=<item-654 anchor public key, hex> \
CARETAKER_CARRIER_UPDATE_PUBKEY=<carrier public key, hex> \
CARETAKER_OWNER_UPDATE_PUBKEY=<carrier public key, z-base-32> \
cargo build --release --features self-update
```

## The order (the updater)

`caretakerctl self-update` (feature `self-update`, default off) refuses while any embedded key is a
placeholder, then, per candidate: (1) the ML-DSA manifest under the anchor, (2) the carrier
signature over the bundle, (3) the version law (guard dissent, then installed ordering), (4) the
write. `caretakerctl/src/selfupdate_manifest.rs` holds the layer; the manifest and carrier
verifiers are `caretaker_bump::publish_seam`'s, the same code the publish side reads its own
artefacts back with.

## The publish seam

`caretakers-bump apply --publish-seam` (default off) checks its prerequisites **before** cutting
the release (artifact readable, carrier slot owner-only, anchor reachable), and after apply:
builds the bundle, writes the manifest, has the anchor sign it, has the carrier sign the bundle,
re-verifies the artefacts with the updater's verifier, and writes the three files under
`<repo>/target/caretaker-update-evidence/v<version>/` (or `--update-evidence-dir`). A failure
leaves an unsigned release that cannot be published, the `image-tag` recovery shape.

## Tests

Publish seam (`caretaker-bump`, default build, real ML-DSA-87 and Ed25519 keys generated in-test):
the manifest schema round-trips; the bundle round-trips and is deterministic; the published
manifest verifies under the anchor and carrier; a tampered artifact digest fails; an unsigned
manifest is refused; the carrier signature verifies only against its own public key; a manifest
naming another carrier is refused; the anchor signature is checked before the carrier; the seam
refuses when the anchor is unreachable and writes nothing; a loose or symlinked carrier slot is
refused; keygen writes once and never overwrites; the carrier placeholder is the identity point
and is inert.

Updater (`caretakerctl`, default build through `cfg(test)`): the manifest is verified before the
version law; a tampered artifact digest fails; the carrier signature is checked before the law;
a downgrade and guard dissent are the law's refusals after the manifest verifies; the bless path
writes exactly once; a wrong carrier key is refused before the law; the compiled keys are
placeholders until the build sets them; a manifest version component that does not fit is
malformed.
