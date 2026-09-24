# Plan format

A *plan* is what the planner produces. A *change* is what the daemon does
about it. The two are deliberately separate so that plans can be explained,
audited, replayed, and rolled back independently of the work that
materialised them.

## Identity

```json
{
  "planId": "plan_01JCNQ9XTYQY3VR1R3M4TTAB5S",
  "schema": "https://caretaker.dev/schemas/plan/v1.json",
  "tenantId": "tenant_acme",
  "repository": "acme/telemetry-agent",
  "baseCommit": "4d3e2c1b7a8f9e0d6c5b4a392817061514131211",
  "policyRevision": "sha256:9f1d6c...",
  "createdAt": "2026-09-21T13:45:00Z",
  "planner": {
    "name": "caretaker-planner",
    "version": "0.1.0",
    "ruleset": "rust-service-v3",
    "configDigest": "sha256:..."
  }
}
```

## Plan body

```json
{
  "groups": [
    {
      "groupId": "grp_01J...A",
      "kind": "patch",
      "ecosystem": "crates.io",
      "rationale": "Lock-file-only patch refresh of a single transitive dep family; per rust-service-v3 §3.2.",
      "risk": "low",
      "concurrency": 1,
      "updates": [
        {
          "dependency": "serde",
          "currentVersion": "1.0.217",
          "targetVersion": "1.0.220",
          "constraint": "^1.0",
          "scope": "workspace.dependencies",
          "role": "runtime",
          "direct": true,
          "registry": "crates-io",
          "manifestPath": "Cargo.toml:18",
          "lockfilePath": "Cargo.lock",
          "reasons": ["outdated", "security-fix-available"],
          "advisoryIds": ["RUSTSEC-2026-0001"],
          "releaseAgeDays": 12
        },
        {
          "dependency": "serde_json",
          "currentVersion": "1.0.140",
          "targetVersion": "1.0.143",
          "constraint": "^1.0",
          "scope": "workspace.dependencies",
          "role": "runtime",
          "direct": true,
          "registry": "crates-io",
          "manifestPath": "Cargo.toml:19",
          "lockfilePath": "Cargo.lock",
          "reasons": ["lockfile-congruence"],
          "releaseAgeDays": 5
        }
      ],
      "verification": ["rust-fast", "cargo-deny"],
      "automerge": {
        "eligible": true,
        "reason": "patch + tier-2 + 12d release age + cargo-deny passes",
        "conditions": ["evaluation-state=passed", "review-state=not-required-or-satisfied"]
      }
    },
    {
      "groupId": "grp_01J...B",
      "kind": "minor",
      "ecosystem": "crates.io",
      "rationale": "Direct dep minor; per rust-service-v3 §3.4 require human review.",
      "risk": "medium",
      "concurrency": 1,
      "updates": [
        {
          "dependency": "tokio",
          "currentVersion": "1.40.0",
          "targetVersion": "1.41.1",
          "constraint": "^1.40",
          "scope": "dependencies",
          "role": "runtime",
          "direct": true,
          "registry": "crates-io",
          "manifestPath": "Cargo.toml:32",
          "lockfilePath": "Cargo.lock",
          "reasons": ["outdated"],
          "advisoryIds": [],
          "releaseAgeDays": 18
        }
      ],
      "verification": ["rust-standard", "rust-clippy-strict"],
      "automerge": {
        "eligible": false,
        "reason": "minor + tier-2 needs human review",
        "conditions": ["review-state=satisfied"]
      }
    }
  ]
}
```

## Update kinds

| `kind`     | Description                                             |
|------------|---------------------------------------------------------|
| `patch`    | SemVer patch bump                                       |
| `minor`    | SemVer minor bump                                       |
| `major`    | SemVer major bump                                       |
| `digest`   | Container / image digest bump                           |
| `pin`      | Floating → exact pin                                    |
| `rollback` | Reverting a previously merged bump                      |
| `replace`  | Migrating to a replacement crate                        |
| `toolchain`| `rust-toolchain.toml` channel bump                      |
| `lockfile` | Lockfile-only refresh (no manifest change)              |
| `security` | Forced minimum-secure-version bump for an advisory      |
| `workspace`| Internal / workspace member version bump                |

## Risk classification

The planner assigns one of `low`, `medium`, `high`, `critical`. Inputs are
declared on every group:

- `updateType` (kinds above; `major` / `replace` / proc-macro bumps default to `high`).
- `dependencyRole` (`proc-macro`, `native-ffi`, `tls`, `crypto`, `runtime` all
  bump risk by one).
- `directness` (`direct` only — never inferred transitive).
- `changeSize` (manifest lines touched + new transitive deps introduced).
- `registryTrust` (`crates-io` is base; unknown Git = `deny` unless an
  explicit policy allow exists).
- `releaseAgeDays` (less than 7 → bump risk by one).
- `advisoryState` (any advisory in the new state bumps risk by one to a
  minimum of `high`).
- `repositoryTier` (`tier-0` adds one; `tier-3` subtracts one).

## Concurrency caps

`automerge.eligible: true` is **not** the same as `automerge: granted`. The
plan records *eligibility* — the daemon has its own concurrency queues and
may refuse to merge because a higher-priority change is already in the
queue.

## Verification selection

The plan declares the *required* verification profile and *additional*
checks. The daemon may add its own checks (e.g., `cargo-deny` always runs
under a tier-0 repo's policy). If a plan claims a check but the daemon
doesn't have the verification driver, the plan is **not** executed — it
must be re-planned with a profile the daemon knows.

## Why is the plan signed by policy-revision?

Two plans produced an hour apart with two different policy revisions may
differ even on the same base commit. The daemon binds every decision to a
specific `(planId, policyRevision, baseCommit)` triple. If the policy
package rotates, every pending plan from before the rotation is
invalidated — they have to be re-planned under the new policy.
