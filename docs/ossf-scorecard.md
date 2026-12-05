# OpenSSF Scorecard compliance (`caretaker-ossf`)

The `caretaker-ossf` crate turns the scorecard work done once, by hand, on
`figma-import` (score 5.5 → all content-checkable checks green) into fleet
automation: one desired-state profile, applied over any forge adapter, with
templates embedded in the crate so drift is impossible from the outside.

## Check → asset mapping

| Scorecard check | Closed by (template) | Automation |
|---|---|---|
| Pinned-Dependencies | every third-party action in `.github/workflows/*` pinned by full commit SHA; container base images pinned by digest (repo's own Dockerfile — see note) | template + invariant test |
| SAST | `codeql.yml` (Rust, `security-extended`, on every PR + push + weekly) and Hadolint job in `ci.yml` | file ensure |
| Fuzzing | `fuzz/` cargo-fuzz crate (two targets, grep-able `libfuzzer_sys`) + `fuzz.yml` (PR + daily cron) | files |
| Signed-Releases | `release.yml`: cosign keyless signatures (`.sig`/`.cert`) + SLSA provenance (`.intoto.jsonl`, GitHub Artifact Attestations) | files + tag push |
| Packaging | `release.yml` container job publishing to GHCR with build provenance | files + tag push |
| Branch-Protection | ruleset `default branch protection (OpenSSF)`: deletion + force-push blocked, 2 approving reviews, code-owner review, last-push approval, up-to-date branches, required `Rust checks` status check, stale-review dismissal, **no admin bypass** | `upsert_branch_ruleset` |
| CI-Tests | `ci.yml` on every PR | files |
| Dependency-Update-Tool | `dependabot.yml` | files |
| Token-Permissions | least-privilege permissions on every workflow | templates by construction |
| Security-Policy / License / Binary-Artifacts | repo already carries them; template set adds nothing conflicting | — |

Note on Dockerfile pinning: the base-image digests live in the target repo's
own `Dockerfile`, which differs per service. The ruleset does not rewrite it;
the `figma-import` case shows the two-line change (`FROM …@sha256:…`).

## Flow

```sh
# offline render + inspect (no forge access)
caretakerctl ossf render --repo-path acme/widget-service \
  --crate-name widget-service --import-entry widget_service::fig::import \
  --code-owners '@acme/caretakers @acme/bob' --out /tmp/widget-ossf

# full plan as JSON (what apply would do)
caretakerctl ossf plan   --repo-path acme/widget-service ...

# direct apply against GitHub (token from $CARETAKER_GITHUB_TOKEN;
# never passed on the command line)
caretakerctl ossf apply  --repo acme/widget-service \
  --crate-name widget-service --import-entry widget_service::fig::import \
  --code-owners '@acme/caretakers @acme/bob' --skip-ruleset
```

`apply`:

1. Upserts the branch ruleset (unless `--skip-ruleset` — recommended on the
   first run of an unprotected repo with open changes, so open work isn't
   suddenly held to the new gate; flip it after the compliance change
   merges with `caretakerctl ossf apply` again — upsert is idempotent by
   ruleset name).
2. Creates `caretaker/ossf-scorecard-<digest>` from the default branch head.
3. Writes each file with a per-file commit message; files already identical
   are skipped (`files_unchanged` in the summary).
4. Opens the change with the `<!-- caretaker:ossf -->` trailer and a
   summary of what each file closes.

The ruleset payload is the full OpenSSF tier ladder (all five tiers), which
is what scores 10 on Branch-Protection; one required review or a single
admin bypass lands it at 8 or lower, so the template enforces the complete
ladder.

## What cannot be automated (deliberately)

- **Maintained** — 0 until the repository is older than 90 days; time-gated.
- **Contributors** — requires genuine contributors from multiple
  organisations; fabricating them is out of scope.
- **Code-Review** — the ruleset forces ≥2 human approvals per merge, so the
  check converges as approved changesets accumulate (needs 5).
- **CII-Best-Practices** — a human files the badge survey at
  bestpractices.coreinfrastructure.org (OAuth login required; the API is
  rate-limited and cannot be driven headlessly from the daemon).

## Invariants (tests, not review)

`caretaker-ossf/tests/template_invariants.rs` guards the scorecard-relevant
properties of the templates: SHA pinning of every third-party action, the
`.sig`/`.intoto.jsonl` release assets, the `Rust checks` context matching
the CI job name, the complete ruleset ladder with empty bypass actors, and
the `libfuzzer_sys` marker that scorecard's Rust fuzzer detection greps
for. Template edits that regress the score fail CI, not the audit.

## Provenance

Every template in this crate is the exact file set applied to
`github.com/Tasmanian-Cloud/figma-import` in the score-to-10 sweep
(2026-09-27), with repo-specific values (`REPO_PATH`, `CRATE_NAME`,
`IMPORT_ENTRY`, `CODE_OWNERS`) lifted into substitution keys.

## Daemon + dashboard integration (landed)

- `caretakerd`'s reconciliation sweep measures every GitHub repository in
  the inventory against its `SsdlcTier`-mapped profile (`Tier0`/`Tier1`
  → `ossf-full` with two-eyes reviews, `Tier2`/`Tier3` → `ossf-core`
  with one review and no scheduled jobs). Read-only: drift is recorded,
  never silently fixed — remediation is an explicit
  `caretakerctl ossf apply`.
- Each sweep emits `EvidenceEvent::OssfCompliance` (§3.12) into the
  signed evidence stream and refreshes the dashboard matrix.
- `GET /api/v1/compliance` on the dashboard serves the fleet matrix.

## Reviewer policy

CODEOWNERS is a **human** list: at least two owners, never bot accounts.
`RepoIdentity::code_owners` with fewer than two `@` owners is refused at
plan time (`TooFewCodeOwners`) — a single owner would let the authoring
owner lock a repo out of merging, and a bot owner satisfies the required
code-owner review without human judgement.

## Rendering and raw copies

Templates that carry placeholders are stored as `*.tmpl` (`release.yml.tmpl`, `CODEOWNERS.tmpl`, `fuzz_*.rs.tmpl`), so a raw copy is never a live workflow or source file. `rust_service_files` validates the identity (non-empty `owner/repo` and crate name, no `{{...}}` in any value), substitutes in one pass, and refuses any `{{...}}` left in a rendered file whatever its name (`unrendered_placeholders`; GitHub `${{ ... }}` expressions are not placeholders). `tests/placeholder_regression.rs` pins this; the original leak was a raw copy of `release.yml` in `webfold-saas-api`.
