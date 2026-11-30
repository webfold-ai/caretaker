# QA checks

caretaker owns the lifecycle of three QA checks: **visual regression**
(Argos-style baseline review), **accessibility** (WCAG) audits and **passive
web-security** scans. It runs or ingests a producer's report, gates the change
by policy, records the result, publishes it as a required forge check and keeps
baseline decisions with humans.

It does **not** link `webfold-qa`, `webfold` or `sangsec`. It reads their
versioned JSON, which keeps the build light and keeps `webfold-qa`'s transitive
GPL-3.0 dependency out of caretaker. Architecture and principals:
`docs/architecture.md`.

## Check kinds and forge contexts

| `kind` | Forge status context |
|---|---|
| `visual_regression` | `caretaker/qa/visual-regression` |
| `accessibility_audit` | `caretaker/qa/accessibility` |
| `web_security_scan` | `caretaker/qa/web-security` |

Verdicts map to commit-status states every adapter understands:
`passed` -> `success`, `failed` -> `failure`, `awaiting_review` -> `pending`,
`errored` -> `error`. A check that cannot run (missing report, producer timeout,
unsupported schema) is `errored`; it never passes.

## Report formats

`parse_report` (caretaker-verification) accepts, all as data:

| Format | Producer output | Notes |
|---|---|---|
| `webfold_qa` | `webfold-qa visual run` `report.json` (`"version": 1`) plus optional `manifest.json` | webfold-qa's `failed` is a changed screenshot. `a11y.violations` with `WCAG-<sc>[-suffix]` rule ids become accessibility findings (level from a WCAG 2.2 table, unknown SC treated as level A); `SEC-*` become security findings (Critical -> high, Warning -> medium, Info -> info); other rule ids are skipped with a warning. The report has no producer version; supply `producer_version` in the check config. |
| `sangsec_json` | `sangsec-scan --web --format json` (`"schema": "sangsec.web.report/1"`) | Findings the producer already suppressed with its own baseline are not evaluated here; a warning records the count. |
| `sarif` | any SARIF 2.1.0 file, e.g. `sangsec-scan --web --format sarif` | Severity from `properties.severity`, else `level` (error -> high, warning -> medium, note -> low). Results with producer-side `suppressions` are skipped. |
| `webfold_a11y_lines` | webfold `A11yFinding::summary_line` lines: `sc|rule|level|severity|confidence|selector|message` | webfold's A11yFinding has no JSON form yet (webfold-ai/webfold#35). |
| `caretaker_qa` | the native envelope below | For CI wrappers. |
| `auto` (default) | detected from the JSON | |

All parsers tolerate unknown fields. An unknown schema **major** version is a
typed error (`unsupported QA report schema major version N`); an unknown
per-target visual status becomes `error` with a warning; an unparseable hash or
severity is an error rather than a default.

### Native envelope (`caretaker.qa-report`, schema 1.x)

```json
{
  "schema": "caretaker.qa-report",
  "schema_version": "1.0",
  "producer": "webfold-qa", "producer_version": "0.4.1",
  "branch": "feat/redesign",
  "targets": [{"name": "home", "viewport": {"name": "desktop", "width": 1280, "height": 720},
               "theme": "light", "locale": "en-US"}],
  "visual": [{"target": {"...": "..."}, "status": "changed",
              "baseline_blake3": "<64 hex>", "current_blake3": "<64 hex>",
              "baseline_branch": "main", "current_size": {"width": 1280, "height": 720},
              "changed": {"region_count": 1, "changed_pixels": 8400, "changed_percentage": 14.0,
                          "largest": {"x": 0, "y": 0, "w": 140, "h": 60}, "regions": []},
              "baseline_image": {"path": "baseline/h.png", "blake3": "<64 hex>"},
              "current_image": {"path": "current/h.png"}, "diff_image": {"path": "diff/h.png"}}],
  "a11y": [{"rule": "WCAG-1.1.1", "sc": "1.1.1", "level": "A", "severity": "critical",
            "confidence": "deterministic", "selector": "img", "message": "Image missing alt"}],
  "security": [{"rule": "SS-WEB-HDR-001", "severity": "high", "location": "https://app.example.test/",
                "title": "Missing CSP", "evidence": "...", "cwe": "CWE-693"}],
  "report_url": "https://ci.example/run/9/report.html"
}
```

Visual `status`: `passed | changed | new | accepted | error`. A11y `level`:
`A | AA | AAA`; `severity`: `minor | moderate | serious | critical`; `confidence`:
`deterministic | advisory`. Security `severity`: `info | low | medium | high | critical`
(omitted = unrated; unrated findings always gate, as in sangsec). Target key =
name + viewport + theme + locale (the same key `webfold-qa` stores baselines under).

## Run modes

`qa-checks.toml` (one `[[check]]` per kind; unknown keys are rejected):

```toml
version = 1

[[check]]
kind = "visual_regression"
mode = "run"                          # run the producer, then read its report
executable = "webfold-qa"             # an id in the OPERATOR allowlist, never a path
args = ["visual", "run", "--config", "qa.toml"]
timeout_secs = 600                    # default 600, max 3600
env = ["CI"]                          # variable NAMES to pass through
report = "qa/output/report.json"      # relative to the checkout
manifest = "qa/output/manifest.json"  # optional, adds file BLAKE3s
format = "webfold_qa"
ok_exit_codes = [0, 1]                # default; webfold-qa exits 1 on regressions
report_url = "https://ci.example/run/9/report.html"
producer_version = "0.4.1"

[[check]]
kind = "web_security_scan"
mode = "ingest"                       # CI already ran sangsec-scan --web
report = "sangsec.sarif"
format = "sarif"
```

Producer execution (`caretaker-verification::qa::producer`, following the
conduit CLI-allowlist pattern): no shell; the operator allowlist
(`CARETAKER_QA_ALLOWLIST_JSON` for `caretakerctl`) maps ids to absolute
executable paths with approved argument prefixes and permitted environment
names:

```json
{"webfold-qa": {"path": "/usr/local/bin/webfold-qa",
                "arg_prefixes": [["visual", "run"]],
                "env": ["CI"], "max_timeout_secs": 900}}
```

The full argument vector must start with an approved prefix (empty prefixes are
rejected at load). The environment is cleared; only `PATH`, `LANG`, `HOME` and
the requested-and-allowed names are set. Limits: at most 64 arguments of at most
4096 bytes; stdout and stderr capped at 1 MiB each (excess discarded); the child
is killed on timeout (only the direct child: run producers in a sandbox if they
fork long-lived processes). Report paths must be relative, contain no `..` and
resolve inside the checkout after symlinks; reports over 32 MiB are refused.

## Gate policy

```toml
[visual]
fail_on_change = true            # a changed screenshot gates until a human decides
fail_on_missing_baseline = true  # a target with no baseline gates until a human decides
unreviewed = "fail"              # or "pending" (published as an awaiting-review check)
baseline_drift = "error"         # error | warn | ignore: producer used a different baseline
                                 # than the one in effect at the merge-base

[a11y]
fail_at = "serious"              # minor | moderate | serious | critical | none
levels = ["A", "AA"]             # WCAG levels that count
include_advisory = false         # advisory (heuristic) findings gate only when true

[security]
fail_on = "high"                 # info | low | medium | high | critical | none; unrated always gates
```

Unknown keys are rejected so a typo cannot silently weaken a gate. An empty
visual run (no targets) is `errored`, not a pass. The effective policy digest
(policy plus suppressions) is recorded on every run.

### Suppressions

```toml
version = 1
[[suppression]]
kind = "web_security_scan"      # accessibility_audit | web_security_scan (visual: use baselines)
rule = "SS-WEB-HDR-012"
location = "https://app.example.test/*"   # glob; a11y uses target / selector globs
evidence_contains = "permissions-policy"  # optional
expires = "2027-03-31"          # REQUIRED, quoted, valid through the end of that day (UTC)
reason = "Permissions-Policy rollout tracked in SEC-142"   # REQUIRED
```

An expired entry stops suppressing and is reported in the evaluation warnings;
an entry that matched nothing is reported as stale. A missing `expires` or
`reason`, or an unknown key (for example `expiry`), is an error.

## Baselines

* Target key + BLAKE3 content address, per repository and branch.
* Statuses: `pending` (candidate), `proposed` (an agent suggested accepting it;
  recorded with the proposing principal), `accepted`, `rejected`.
* **Only an authenticated human accepts or rejects.** The database refuses an
  accepted/rejected row whose `decided_by` is not a `human_*` id, and a trigger
  makes a decision final. Reject needs a reason.
* A decision applies to the exact candidate hash: a new push that produces a
  different screenshot needs a new decision.
* Merge-base: a pull request is compared against the baseline in effect at its
  merge-base on the default branch. Accepted candidates are promoted to the
  default branch when the change merges, recording the merge commit.
* Optional governance gate (`BaselineGate`): consulted after the policy allows;
  maps to `telos gate caretaker.baseline <payload>`; can only tighten; an
  unavailable gate denies.

## API and CLI

```text
GET  /api/v1/qa/changes/{change_id}            latest run per kind + pending diffs
GET  /api/v1/qa/changes/{change_id}/diffs      hashes, sizes, changed regions, image links
GET  /api/v1/qa/changes/{change_id}/findings   a11y + security findings
POST /api/v1/qa/baselines/{id}/accept          human bearer token
POST /api/v1/qa/baselines/{id}/reject          human bearer token, {"reason": "..."} required
```

Writes need a bearer token the operator mapped to a human (configured as
SHA-256 hashes). 401 unauthenticated, 403 denied by policy, 404, 409 already
decided, 400 invalid id / missing reason. Reads follow the rest of the dashboard
and are unauthenticated. Responses carry hashes and links, never image bytes.

```sh
caretakerctl qa show|diffs|findings <change-id>
CARETAKERCTL_HUMAN_TOKEN=... caretakerctl qa accept <baseline-id> --reason "intended redesign"
CARETAKERCTL_HUMAN_TOKEN=... caretakerctl qa reject <baseline-id> --reason "unintended shift"
caretakerctl qa check --config qa-checks.toml --repository acme/web --branch feat/x \
    [--policy policy.toml] [--suppressions suppress.toml] [--default-ref origin/main]
```

`qa check` is standalone (no daemon, no database) and exits non-zero unless every
check passes.

## Persistence and retention

`migrations/20260101000002_qa_checks.sql`: `qa_runs`, `qa_visual_results`,
`qa_baselines`, `qa_findings`, `qa_publications`. All writes are idempotent
(ids derived from content; a replayed candidate never overwrites a row, so it
cannot reset a decision). Retention hook: `purge_runs(QaRetention, now)` removes
runs older than `keep_days` (default 365, minimum 90) except the newest run per
repository/branch/kind; results and findings cascade; baselines are never
purged. SQL lives only in `migrations/` and `caretaker-evidence`.

## Limits and status

* Report: 32 MiB; 10,000 targets; 50,000 findings; 16 regions kept per target
  (the count is exact); forge status description 140 characters, counts only.
* Verified: unit and integration tests in the touched crates; the migration and
  every SQL statement against a real PostgreSQL 16 (`scripts/check-qa-migration.sh`);
  the webfold-qa adapter against real captured `webfold-qa` output
  (`caretaker-verification/tests/fixtures/webfold-qa`).
* Not verified: the `sangsec-scan` JSON/SARIF adapters were written from the
  producer's source (`src/web/report.rs`, webfold-ai/sangsec PR #12) and hand-built
  documents, not a live run; webfold's finding format is the `summary_line`
  text, not JSON. No SQL driver is linked (the in-memory store implements the
  same semantics); the dashboard/ctl modules were compiled and tested in an
  isolated scratch crate because those crates depend on the private
  private Webfold graph (at the time) via `caretaker-review`.
* Not wired: the daemon does not yet ingest runs, drive `reconcile`, or mount the
  QA API (no change/head enumeration and no SQL-backed store exist yet).
