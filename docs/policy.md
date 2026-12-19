# The harness policy artefact: the schema, the change path, the receipt, the read API

Operately task `t3-the-floors-as-a-signed-CXSgyBzUNtqOEHKaImCk7F` (project "Harness policy by deployment", milestone M1).
The design is telos's: [`floors-as-data.md`](https://github.com/webfold-ai/telos/blob/main/docs/harness-policy/floors-as-data.md)
is the inventory of every owner-floor rule (29 rows, each with a proposed verdict) and
[`target-architecture.md`](https://github.com/webfold-ai/telos/blob/main/docs/harness-policy/target-architecture.md)
places each one. This page is what caretaker adds for them: **the floors as one reviewed, signed, versioned
document**, the path a change to it takes, and the receipt that path leaves.

Nothing consumes the artefact yet. T4 (the hook reading the deployed artefact through `policy load`) is the next
task; T5–T9 distribute, deploy and retire around it. What is here is the document, the change path, and the read API.

## The artefact: `policy/harness-policy.toml`

One declarative document, committed in this tree, carrying the **data** of every row the inventory marks KEEP or
MOVE, plus the rule texts an agent reads:

| section | the inventory row | measured at (telos `f33c9ee9`) |
|---|---|---|
| `[[floors]]` | the 29 rows: id, verdict, the secondary move, the section holding the row's data, the task that carries the rest | `floors-as-data.md` |
| `[[rules]]` | R-A … R-V (the fifteen `RULES` rows) and R-W, as text | `telos-harness/src/owner_floor.rs:47-62`, `docs/OWNER-FLOORS.md` |
| `[model_pools]` | R-M: the pools (provider, state, until, reset, lanes, reason), the models, the absolute bans | `telos-harness/policy/pools.toml` (v3), `owner_floor.rs:2062-2128`, `:3165` |
| `[limits]` | R-E: the three required flags, the build cpuunits, the cgroup default weight | `owner_floor.rs:787-808` |
| `[placement]` | R-P: forbidden segments, the hostname rule, the guests, the deployment tree, the resolution order | `telos-harness/policy/placement.json`, `owner_floor.rs:1009-1393`, `:2129-2616` |
| `[workstation]` | R-C: the recognition signals, every command list, the session cap, the remote-build record | `owner_floor.rs:100-318`, `:601-740`, `telos-harness/policy/remote-build-policy.json` |
| `[machine_admission]` | R-H: the build host, the desktop guardrails, the build and run words | `telos-harness/src/floor_f7.rs:118-142`, `:601` |
| `[exposure]` | the exposure scanner's nine shape classes and their vocabularies (a repository gate: T8) | `tools/owner-floors/exposure_scan.py:94-144` |
| `[bounded_loops]` | R-X: the loop phrases, the bound spellings, the verdict contract | `owner_floor.rs:5037-5459` |
| `[destructive_commands]` | both halves: the ten command-position classes and the six raw patterns | `telos-harness/src/auth.rs:282-340`, the Pi adapter's `rules.ts:58-68` |
| `[write_boundary]` | the machine floor (14 needles), the roots, the read-only heads, the lane rule, the task binding | `telos-harness/src/compile.rs:30-87`, `rules.ts:18-56`, `:70-86`, `:195-205` |
| `[completion_claims]` | what a completion claim must carry, derived from the task's own definition of done | `rules.ts:124-193` |
| `[refusal_tags]` | the tag each read floor's refusal carries, so refusal counts are per rule | `telos-harness/src/read_floor.rs:29-96` |

**Why TOML.** The artefact quotes the loop phrases as data. The R-X floor exempts a file that quotes them only
when it carries a standalone `max_rounds` line, and refuses to write one that does not. A JSON document cannot
hold a line that starts with a key; a TOML document holds it as a real key, so `max_rounds` is the first field of
the schema and [`policy check`](#the-change-path) proves the raw text still carries the marker. The precedent is
the same shape as `.caretaker/release-targets.toml` and the registry guard ([`RELEASE.md`](RELEASE.md)): a
declarative per-repo file, read by `caretakerctl`, refusing on a violation. What caretaker **signs** stays JSON:
the evidence record and the receipt are JSON, as every evidence line is.

**Two vocabularies, one schema.** The committed instance is `vocabulary = "documentation"`: RFC 5737 and RFC 2544
addresses, invented bridges, VLANs, CT ids and names (the vocabulary of telos's `placement.json`, so the exposure
scanner reads 0 on this tree). The owner's real tables are a `vocabulary = "private"` instance of the same schema,
placed by the owner, and never enter a public tree. The desktop host names R-H judges by are owner data: the
documentation instance lists none, so that refusal is inert in it.

**Strict parsing.** Every table refuses unknown keys (`deny_unknown_fields`), an unknown enum variant, a duplicate
key and a missing key. `schema` must be `caretaker/harness-policy` and `schema_version` must be the one version
this build reads; another version is refused by name, never migrated on read. A `[[floors]]` row's `data` must
name a section that exists; a section's `rule` a `[[rules]]` row that exists; its `floor` a `[[floors]]` row.

**Five places differ from telos's source, each on purpose.**

* **R-M** describes the written-line shape it refuses instead of quoting it. Quoting it puts the shape on the line
  (the inventory's recorded false positive on `owner_floor.rs`'s own text), and a rule text the floor refuses an
  agent to write could not have been written through the governed path.
* **R-H** says "the desktop the policy names" where the source names a machine: the name is data
  (`machine_admission.desktop_hosts`), not text.
* **R-W** is condensed from `OWNER-FLOORS.md`: main delivers no R-W text today (`constraints()` maps only `RULES`),
  and the artefact is where delivery by the bundle (T6) will read it from.
* **R-C** is carried verbatim, including the sentence the inventory measured stale ("ADVISORY is the install
  default"); its `note` says so, and the data below it says `strict`, which is what the code does.
* **R-P** names the system configuration path by the function that resolves it (`policy_paths`,
  `owner_floor.rs:1258-1276`) instead of spelling the constant out, and so do `placement.resolution` and
  `workstation.remote_build.system_path`: a public-source path constant of that kind reads as a server path to
  the house exposure scanner (fix round 1, G2).
* the documentation instance's forbidden bridge is word-shaped (`lab-wan`) where telos spells it in the owner's
  `vmbr<N>` scheme: the classifier matches forbidden bridges by exact name, and a name of that shape reads as a
  real segment to the house scanner (G2).

## The change path

A change to the policy is a pull request to this file. Nothing else changes it.

```text
 1  a pull request changes policy/harness-policy.toml
 2  caretakerctl policy check            the strict parse, the marker, the referential checks, the pattern compiles
 3  the pull request merges              a merge commit, a `(#N)` squash, or a `See merge request … !N` body
 4  caretakerctl policy sign             a stable key signs the record into the evidence stream
 5  caretakerctl policy apply            the signed record is verified, the bytes installed, the receipt written
 6  .caretaker/policy/receipts/<id>.json who, what, when, the digests, one step per stage
 7  caretakerctl policy show | load      the chain, verified; the document, by digest
```

```sh
caretakerctl policy check  --repo .                                   # the pull-request stage; exit 1 on a finding
caretakerctl policy sign   --repo . --principal service:policy-evaluator --signing-key transit:https://bao.example:8200/v1/transit/keys/harness-policy
caretakerctl policy apply  --repo . --principal service:policy-evaluator --signing-key transit:https://bao.example:8200/v1/transit/keys/harness-policy --keys-dir ~/.config/caretaker/keys
caretakerctl policy show   --repo . --receipt polrec_01J… --keys-dir ~/.config/caretaker/keys
caretakerctl policy load   --repo . --digest sha256:… --keys-dir ~/.config/caretaker/keys
```

Exit codes: **0** the command did what it says; **2** it REFUSED (the refusal is recorded and printed); **1** it
could not run (a missing key, a malformed argument, an unreadable file). Stdout is the command's JSON; the log
and the refusal's sentence go to stderr.

### `policy check`

Read-only; no signature, no repository state: the stage a pull request runs. It is the strict parse, then the
R-X marker on the raw text, then every referential fact the document can contradict itself on:

| finding code | fires when |
|---|---|
| `schema-invalid`, `marker-missing` | the document does not parse strictly; the raw text has no standalone `max_rounds` line |
| `reference-unknown` | a `rule`, a `floor`, a `data` or a `carried_by` names nothing |
| `id-shape`, `id-duplicate`, `list-empty` | a malformed, repeated or missing table entry |
| `model-banned-allowed` | a model of an absolutely banned provider is `allowed`, or a banned provider's pool is not `banned` |
| `until-not-rfc3339`, `net-not-cidr`, `vlan-conflict`, `net-forbidden-and-allowed` | a timestamp, a network or a VLAN that contradicts the table |
| `tool-in-two-classes`, `number-not-positive`, `swap-max-not-zero` | a tool both built and clustered; a guardrail of zero; swap allowed |
| `pattern-does-not-compile` | an exposure class, a destructive raw pattern or a claim pattern does not compile |
| `pattern-not-compiled` | the `regex-checks` feature is compiled out: the compile cannot be established, so it is a finding, never a skip |
| `phrase-not-lowercase`, `tag-not-bracketed`, `class-has-no-condition`, `root-not-absolute`, `root-forbidden-and-allowed`, `trigger-incomplete` | the smaller shape rules |

The patterns are compiled with `fancy-regex`, because the exposure classes are Python `re` syntax with lookaround,
which the `regex` crate cannot compile. The report names every check that ran (`checks`), so a pass never reads
as one by omission.

### The review proof

The proof is the **forge's answer**, never the commit's text: a direct push can end in `(#N)` and anybody can make
a local `--no-ff` merge (the review measured both signed at `5b7033a`). `git` names the commit (the last one on the
base branch that touched the artefact, `--first-parent`) and its blob for the artefact; then the forge is asked,
through `gh api` and the repository's `origin` (GitHub only):

1. `repos/{owner}/{repo}/commits/{sha}/pulls`: is one of the pull requests associated with the commit **merged**,
   with the commit as its `merge_commit_sha`? (A merge commit or a squash. A rebase-and-merge is not recognised:
   its commits are not the pull request's merge commit.)
2. `repos/{owner}/{repo}/pulls/{n}/files`: does the pull request's head hold **the same blob** for the artefact as
   the reviewed commit? (A merge whose tree is not the head is refused.)
3. `repos/{owner}/{repo}/pulls/{n}/reviews`: is there an **`APPROVED` review by a login other than the pull
   request's author**?

Three yeses are the basis `pull-request-approval`, and the signed record carries it: `review_basis`, `pr_number`,
`pr_merge_commit`, `pr_reviewer`, `pr_review_id`. The working file must also be that commit's bytes: an edit after
the merge is `uncommitted-change`. Anything else the forge says is `unreviewed-change`; a forge that cannot be
asked at all (no `origin`, a repository that is not on GitHub, `gh` failing, a token without the scope, a page of a
list that cannot be read) is `review-unverifiable`. Both refuse at sign and at apply, and both are recorded as a
signed `refused` record whose `review_basis` says which.

**Every list is read to its last page** (`gh api --paginate`, 100 items asked for per page; fix round 2, G3).
GitHub pages a list at 30 items by default, and this repository's own change that introduced the proof carried 45
files with the artefact the 32nd: reading one page, the proof refused its own merge ("did not change the
artefact"). A page that cannot be read makes the whole list an error, so the refusal is `review-unverifiable`;
a first page alone is never taken for the list, whatever it holds. Through the binary, with a stand-in `gh` that
pages like GitHub: a pull request whose artefact and approval are past the first page is signed; a next page
that cannot be read is refused as `review-unverifiable`, with the artefact on the first page and without it
(0 of 3 at `bd404e6`, 3 of 3 after).

**The precondition this proof enforces itself.** A change to the artefact reaches the base branch only through a
merged pull request that at least one person other than its author approved. The repository's `Main` ruleset does
**not** carry a pull-request rule (measured by the review at `5b7033a`: `deletion` and `non_fast_forward` only,
and classic branch protection answers "not protected"), so git's record alone is writable by a non-owner actor.
Until the owner adds that rule through the repository settings (not a change a pull request can make), this proof
is where the rule is enforced: a commit the forge does not show as such a merge is refused, whatever its subject
says. What it does not cover: a stale approval (an approval made before the last push counts, unless the ruleset's
"dismiss stale pull request approvals" is on), and who may approve (any login other than the author, a bot's
included).

### The signing key

The scheme is **ML-DSA-87** (FIPS 204, the CNSA 2.0 signature profile). Ed25519 and RSA are not accepted
for a new signing key (owner decisions e8287, e16755), and a record that names another algorithm is
refused **by name** (`algorithm-not-allowed`): there is no silent downgrade, so an `ed25519:` record from
before does not verify as ML-DSA.

**Two backends, one record.** The signed message is unchanged (the algorithm, the signing key id and the
event); only where the private key lives and how the signature is produced differs.

| backend | key lives | configured by | for |
|---|---|---|---|
| OpenBao transit | in OpenBao; the process holds a token | `--signing-key transit:<address>/v1/transit/keys/<key-name>` | production |
| seed file | in the process, from a 32-byte seed | `--signing-key-file F` (or `CARETAKERS_BUMP_SIGNING_KEY_FILE`) | tests, air-gapped hosts |

**OpenBao transit is the production route** (the owner's ruling, 19 Dec, e17187): the policy signing key
belongs in our OpenBao instance, not in a seed file on a host. The backend posts the canonical bytes -
the same `{algorithm, signing_key_id, event}` JSON the seed signer signs - to `transit/sign/<key-name>`
with `prehashed=false`, the pure ML-DSA form OpenBao supports, and hex-encodes the returned signature.
The key id is computed once at startup from `transit/export/public-key/<key-name>` (the public half
exports even when the key is not exportable), so the record's `signing_key_id` is
`key_id_for(public_key)` exactly as before, and `Verifier` is untouched: it never learns which backend
signed. A key of another type is refused by name at startup (`mldsa-65` is not `mldsa-87`).

The address comes from the spec (`transit:<address>/...`) or `OPENBAO_ADDR` (`transit:<key-name>`).
The token comes from `OPENBAO_TOKEN_FILE` - an owner-only file, mode 0400/0600, checked before it is read,
the same rule as a seed - or from `OPENBAO_TOKEN`. It is never printed, logged or carried in an error.
There is **no fallback to a seed**: a call that cannot reach OpenBao is a typed error, and the command
writes a `refused` receipt (`signing-failed`, the error class in its record step - never a token or a URL)
instead of a `Signed` one. Nothing unsigned is appended to the stream.

The seed-file backend stays for tests and air-gapped hosts: `policy sign` and `policy apply` with
`--signing-key-file` read the 64-hex-character seed, mode 0400 or 0600, refused by name otherwise. There is
**no throwaway fallback** on either backend: a policy record is signed by a stable key or not at all (the
bump lane's ephemeral default does not apply here). Pass `--keys-dir D` to `apply`, `show` and `load`: a
record under a key the directory does not hold is `unknown-signing-key`.

**The public key's format** (what the T7 anchor holds, root-owned): the raw ML-DSA-87 public key bytes the
API exports, **2592 bytes**, in a PEM whose body is that raw key base64-encoded and whose label is
`ML-DSA-87 PUBLIC KEY`. The file's stem is the key id, `ml-dsa-87:<first 8 bytes of BLAKE3(public key), hex>`:
the algorithm id and a digest of the key, so an anchor can recompute it from the bytes it holds. A PEM body
of any other length is refused. `caretakerctl evidence pubkey --signing-key-file F --keys-dir D` writes a
seed's public half as `D/<key id>.pem`; `caretakerctl policy keygen --transit ... --public-key-file F`
writes the transit key's, the form `evidence verify` and the anchor trust.

#### The one-time owner commands

Run once, by the owner. The private key is created in OpenBao and never exists on any host an agent can
read; only the token and the public anchor are placed.

```sh
# 1. the OpenBao policy and a token scoped to this one key (OpenBao's admin token is the owner's)
bao policy write harness-policy-signer - <<'HCL'
path "transit/sign/harness-policy"              { capabilities = ["update"] }
path "transit/keys/harness-policy"              { capabilities = ["create", "read", "update"] }
path "transit/keys/harness-policy/config"       { capabilities = ["update"] }
path "transit/export/public-key/harness-policy" { capabilities = ["read"] }
HCL
bao token create -policy=harness-policy-signer -ttl=0 -format=json \
  | jq -r .auth.client_token > "$HOME/policy-keys/harness-policy.token"
chmod 400 "$HOME/policy-keys/harness-policy.token"

# 2. the transit key (or `bao write -f transit/keys/harness-policy type=mldsa-87 ...`):
#    non-exportable, no plaintext backup, no deletion. It prints the key id and the PUBLIC key.
export OPENBAO_ADDR=https://bao.example:8200 OPENBAO_TOKEN_FILE="$HOME/policy-keys/harness-policy.token"
caretakerctl policy keygen --transit "$OPENBAO_ADDR/v1/transit/keys/harness-policy" \
    --public-key-file "$HOME/policy-keys/harness-policy.pub"

# 3. on the host the hook runs on, as root: the anchor directory and the PUBLIC key, root-owned 0644
install -d -o root -g root -m 0755 /etc/telos-policy/keys
install -o root -g root -m 0644 "$HOME/policy-keys/harness-policy.pub" \
    "/etc/telos-policy/keys/<the key id keygen printed>.pem"
```

The equivalent key creation by hand is `bao write -f transit/keys/harness-policy type=mldsa-87
exportable=false allow_plaintext_backup=false` followed by `bao write transit/keys/harness-policy/config
deletion_allowed=false`; `keygen` does both. Wiring the staging OpenBao instance (its unseal and admin
token are the owner's) and rotating to a second key version are separate tasks.

**The retired Ed25519 path.** An anchor or record from before this change names `ed25519:`. It is refused **by
name**, never checked as something else (`algorithm-not-allowed`, or `key-id-mismatch` when the anchor's file name
is not its key's id). There is no downgrade and no automatic migration: remove the `ed25519:` key from the anchor,
place the ML-DSA-87 key above, and re-sign and re-apply the policy with the new key (a seed file, or the transit key). There is no Ed25519 seed
path any more: a signing seed is 32 bytes, and `caretakerctl evidence pubkey` - like `policy keygen` and every
`Signer::from_seed_hex` - always derives an ML-DSA-87 key from it, whatever the hex happens to resemble. Its output
is therefore the 2,592-byte ML-DSA-87 PEM the anchor accepts, never an Ed25519 key.

**Dependency follow-up (not fixed here).** `RUSTSEC-2023-0071` (rsa 0.9.x, a Marvin timing side channel in
PKCS#1 v1.5 decryption) remains in the graph through zen-engine -> reqsign; no patched stable release exists. It
is not part of the ML-DSA path and caretaker does no RSA decryption on attacker-chosen input. The ignore is
recorded with its removal condition in `.cargo/audit.toml`; removing it is a dependency upgrade (zen-engine
dropping reqsign, or a fixed rsa), not this change.

### The refusals, in the order they are asked

| reason code | command | when | what is recorded |
|---|---|---|---|
| `schema-invalid` | sign, apply | the artefact does not parse strictly | a `refused` record, a receipt |
| `check-failed` | sign, apply | `policy check` has a finding | a `refused` record, a receipt |
| `review-unverifiable` | sign, apply | the forge could not be asked: no `origin`, a repository not on GitHub, `gh` failing, a token without the scope, a page of a list that cannot be read | a `refused` record (`review_basis: unverifiable`), a receipt |
| `unreviewed-change` | sign, apply | the forge lists no merged pull request naming the commit as its merge, or the pull request's head is not the reviewed tree, or nobody but its author approved it | a `refused` record (`review_basis: none`), a receipt |
| `uncommitted-change` | sign, apply | the working file is not the reviewed commit's bytes | a `refused` record, a receipt |
| `unsigned-record` | apply | no `signed` record covers the artefact's path, or the record's signature is blank | a `refused` record, a receipt |
| `unknown-signing-key` | apply | the record was signed under a key `--keys-dir` does not hold | a `refused` record, a receipt |
| `bad-signature` | apply | the record's signature does not verify under its key | a `refused` record, a receipt |
| `key-id-mismatch` | apply, load | the record's `signing_key_id` is not the id of the public key that would verify it (or the anchor's file name is not its key's id) | a `refused` record, a receipt; load exits 2 |
| `algorithm-not-allowed` | apply, load | the record names a signing algorithm other than `ml-dsa-87` (an Ed25519 record from before): no downgrade | a `refused` record, a receipt; load exits 2 |
| `tampered-artefact` | apply | the bytes are not the bytes the `signed` record was about: the first differing byte is named against the signed copy | a `refused` record, a receipt |
| `not-applied`, `unsigned-record`, `unknown-signing-key`, `bad-signature`, `algorithm-not-allowed`, `key-id-mismatch`, `chain-broken`, `copy-missing`, `tampered-artefact`, `schema-invalid` | load | nothing is in force under the digest, or what is cannot be verified | exit 2; the sentence names the line, the key or the byte |

A refusal is an outcome, not an error: the command prints the receipt, appends a **signed** `refused` record to
the stream, and installs nothing. The negative controls are tests, one per row: in
`caretaker-harness-policy/src/apply.rs` (unit; CI's `--lib` run executes them) and through the real binary, with a
stand-in `gh` on `PATH`, in `caretakerctl/tests/harness_policy.rs` and `caretakerctl/tests/harness_policy_forge.rs`
(a forged `(#N)` subject, a local `--no-ff` merge, a merged pull request nobody but its author approved, an
unreachable API: each refused and recorded; a merged, approved pull request signed with its basis in the record) and, for G3, a pull request with more files than
one page read to its last page, and a next page that cannot be read refused.

## What lands where

```text
policy/harness-policy.toml                  the artefact (committed; a change is a pull request)
.caretaker/policy/evidence.jsonl            the signed policy records, one JSON line each (the evidence stream)
.caretaker/policy/receipts/<receipt>.json   one receipt per `policy sign` / `policy apply`
.caretaker/policy/signed/<sha256>.toml      the bytes each `signed` record was about
.caretaker/policy/applied/<sha256>.toml     the bytes in force: what `policy load --digest` reads
```

`.caretaker/` is git-ignored in this workspace and is a repository's own evidence directory: nothing under it is
committed, and nothing under it is trusted without a signature.

## The receipt

One JSON document per command, under `.caretaker/policy/receipts/<receipt id>.json` (`caretaker-domain`'s
`PolicyReceipt`, `deny_unknown_fields`):

```json
{
  "schema_version": 1,
  "receipt_id": "polrec_01J…",
  "outcome": "applied",
  "reason": "ok",
  "command": "apply",
  "repository": "https://github.com/webfold-ai/caretaker.git",
  "policy_path": "policy/harness-policy.toml",
  "policy_digest": "sha256:…",
  "diff_digest": "sha256:…",
  "review": { "commit": "…", "parents": 2, "subject": "Merge pull request #…", "basis": "merge_commit" },
  "actor": { "Service": "policy-evaluator" },
  "signing_key_id": "ml-dsa-87:…",
  "record": "{\"kind\":\"policy_apply\",…}",
  "record_digest": "sha256:…",
  "previous_policy_digest": "sha256:…",
  "previous_record_digest": "sha256:…",
  "recorded_at": "2026-12-17T21:00:00Z",
  "steps": [
    { "stage": "read",    "status": "ok", "digest": "sha256:…", "detail": "… bytes" },
    { "stage": "schema",  "status": "ok", "digest": "sha256:…", "detail": "schema_version 1" },
    { "stage": "check",   "status": "ok", "digest": "sha256:…", "detail": "… checks ran" },
    { "stage": "review",  "status": "ok", "digest": "sha256:…", "detail": "MergeCommit, commit …" },
    { "stage": "diff",    "status": "ok", "digest": "sha256:…", "detail": "the reviewed change's diff" },
    { "stage": "record",  "status": "ok", "digest": "sha256:…", "detail": "line …: the signed record …" },
    { "stage": "tamper",  "status": "ok", "digest": "sha256:…", "detail": "the bytes are the signed bytes" },
    { "stage": "apply",   "status": "ok", "digest": "sha256:…", "detail": ".caretaker/policy/applied/….toml" },
    { "stage": "record",  "status": "ok", "digest": "sha256:…", "detail": "applied ok: …" }
  ]
}
```

* **who**: `actor` (a service principal or the operator) and `signing_key_id` (the key that signed; the proof).
* **what**: `policy_digest`, SHA-256 of the artefact's exact bytes; `diff_digest`, SHA-256 of the reviewed change's
  diff (`git diff <merge>^1 <merge> -- <file>`).
* **when**: `recorded_at`.
* **one step per stage**: `steps`, each with a status and the digest the stage produced. A refusal is a receipt
  whose `outcome` is `refused`: the step that refused says `refused`, and the rest are absent.
* `record` is the signed evidence line exactly as it was appended, and `record_digest` the SHA-256 of its bytes.

## The evidence record

The record is an `EvidenceEvent` of a new kind, `policy_apply` (`caretaker-evidence`, §3.15; adding a variant is
backwards-compatible). It is signed by `Signer::sign`, the same path every other evidence line takes (the redaction
seam included), and the stream line is byte for byte what `JsonlFileSink` writes, so `caretakerctl evidence verify`
reads a policy stream. It carries the actor, the repository (an origin URL or `-`; never a credential), the commit
under review, **the basis** (`review_basis` and, for a review, the pull request, its merge commit, the approving
login and the review id), the two digests, and the two links of the chain:

```json
{"kind":"policy_apply","ts":"…","outcome":"applied","reason":"ok","detail":"…","command":"apply",
 "actor":"service:policy-evaluator","repository":"…","commit":"…",
 "review_basis":"pull-request-approval","pr_number":"122","pr_merge_commit":"…","pr_reviewer":"reviewer-one","pr_review_id":"11",
 "policy_path":"policy/harness-policy.toml","policy_digest":"sha256:…","diff_digest":"sha256:…",
 "previous_policy_digest":"sha256:…","previous_record_digest":"sha256:…",
 "signing_key_id":"ml-dsa-87:…","signature":"…"}
```

`outcome` is `signed`, `applied` or `refused`; `reason` is one of the codes above; a refusal carries
`review_basis` `none` or `unverifiable` and `-` in the `pr_*` fields. The record does not carry the receipt's id:
the receipt names its record by digest, and `policy load` finds the receipt through that. (Until the redaction
core learned ULIDs, a prefixed ULID did not survive the seam: measured against its entropy rule, a 26-character
base32 id behind a prefix read above the threshold. The core is re-vendored here at telos `cc6867a94923`, whose
`is_ulid` knows the typed ids, and `caretaker-redact`'s `typed_ids.rs` pins that a `chg_` and a `polrec_` evidence
line survive while a commit token over the same ULID does not.)

**What the signature covers.** The signed message is the canonical JSON of
`{"algorithm":"ml-dsa-87","signing_key_id":"…","event":{…}}`: the algorithm id and the key id are inside the
signature, not merely beside it. Every verifier checks that the key id is the id of the public key it holds
(`ml-dsa-87:<blake3 prefix>`) before it trusts a signature, and refuses a mismatch by name
(`key-id-mismatch`). ML-DSA-87 signing is hedged (FIPS 204 permits it): two signings of the same record differ.
The record digest is SHA-256 of the whole signed line, the signature included, so re-signing a record changes
its digest and therefore the chain link of every record after it: the chain commits to signatures, not only
to the signed message.

## The digest chain

Each record names its predecessor twice: `previous_record_digest` is the SHA-256 of the previous line in the
stream (`-` at genesis), and `previous_policy_digest` is the policy digest of the previous **applied** record
(`-` for the first). `policy show --receipt <id>` prints the whole chain up to the receipt and verifies every
link: each line's signature against the trusted keys, each record's link to its predecessor, each applied
record's link to the policy applied before it. A line removed, reordered or edited after signing breaks the chain
at its successor, and `policy load` refuses the whole stream (`chain-broken`) rather than serve from it.

## The read API

`caretakerctl policy load --digest sha256:… --keys-dir D` is what T4's hook calls. It returns the **parsed
document in force under that digest** as JSON (the schema's own field names), plus the proof: the record digest,
the key that signed, the time it was applied. `receipt_id` is **advisory**: it comes from an unsigned, optional
file and is `null` when the receipt is gone; it is no part of what makes the document trusted. It refuses, naming the cause, when nothing is in
force under the digest (`not-applied`), when the record is unsigned, under an unknown key or badly signed, when
the chain is broken, when the applied copy is missing, and when a copy is not the signed bytes: the first
differing byte is named, with the signed byte and the found byte. The signed copy is checked the same way: when
it exists it must still hash to the record's digest (the review's N7).

## Where the code lives, and why

| what | where | the layering rule it follows |
|---|---|---|
| the schema: the document, the strict parse, the content digest, the receipt | `caretaker-domain::harness_policy` | "All persistence shapes are first declared in `caretaker-domain`": the artefact is committed and the receipt lands under `.caretaker/`. It is the lowest layer that can hold a shape, and it adds one dependency, `toml` |
| the signed record | `caretaker-evidence::EvidenceEvent::PolicyApply` | the evidence crate owns the event kinds; it is below the domain |
| the engine: check, the review proof (`review.rs` over `forge.rs`), sign, apply, show, load | `caretaker-harness-policy` (new) | its only workspace dependencies are those two. `caretaker-evidence` cannot see the shapes; `caretaker-domain` declares shapes and runs no process; `caretaker-policy` is four layers up and is the merge policy |
| the commands | `caretakerctl/src/policy_cmd.rs` | "that file holds no policy": each subcommand is a call into the engine |

The existing `caretaker-policy::PolicyBundle` loader was not used: it is lenient (unknown keys are ignored), it is
TOML layers deep-merged into a digest over the merged data rather than over the artefact's bytes, and it is the
merge policy. The harness artefact needs strict parsing and a digest of the exact bytes, because one byte changed
after signing has to be a different digest.

`caretaker-harness-policy` has one feature, `regex-checks` (default on): the pattern compile of `policy check`.
A reader that only loads an applied artefact never re-compiles a pattern and can build without it.

## Limits

* The review proof is the forge's answer, and its limits are stated with it: a rebase-and-merge is not recognised,
  a stale approval counts unless the ruleset dismisses stale approvals, any login other than the author may
  approve, and the host that signs needs `gh` with a token that may read the repository's pull requests.
* The local stream under `.caretaker/` is a repository's own copy; publishing it to the daemon's evidence sink is
  not done here, and neither is a registry of key ids beyond a directory of PEM files.
* The artefact is not yet read by anything: the compiled-in tables in `telos-hook` are still what enforces.
* `policy check` is a command, not a `verify --profile` gate; adding it to a profile is a one-line follow-up once
  a consumer wants the gate in CI.
