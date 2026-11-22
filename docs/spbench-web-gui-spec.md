# sang-codspeed Web GUI Specification

## 1. Architecture

```
┌─ Browser (SPA) ────────────────────────────────────────────┐
│  sang-codspeed dashboard · flame graphs · settings         │
│  React SPA served by sang serve --app :8080                │
└─────────────────────────┬──────────────────────────────────┘
                          │ HTTP fetch (JSON API)
                          ▼
┌─ sang serve --app :8080 ───────────────────────────────────┐
│  Serves:                                                    │
│    GET  /                    → index.html (SPA)             │
│    GET  /api/runs            → sang data "SELECT ..."       │
│    GET  /api/runs/:id        → sang db redis GET            │
│    GET  /api/compare/a/b     → sang-codspeed compare JSON   │
│    GET  /api/flamegraph/:id  → flame graph JSON             │
│    POST /api/acknowledge     → mark regression acknowledged  │
│    GET  /api/settings        → project config               │
│    POST /api/settings        → update config                │
│    GET  /auth/github/start   → OAuth redirect               │
│    GET  /auth/github/callback → OAuth callback              │
│    GET  /auth/gitlab/start   → OAuth redirect               │
│    POST /api/github/check_run → create check run            │
└─────────────────────────┬──────────────────────────────────┘
                          │ data queries
                          ▼
┌─ sang db :5432 / :6379 ────────────────────────────────────┐
│  RESP store: run:* (benchmark data)                       │
│  RESP store: comparison:* (cached compare results)        │
│  RESP store: acknowledge:* (regression acks)              │
│  RESP store: settings:* (project config)                  │
│  RESP store: github_token:* (OAuth tokens)                │
└────────────────────────────────────────────────────────────┘
```

The entire backend is the existing `sang serve --app :8080` endpoint, augmented with API routes that wrap `sang data` and `sang db` queries. No separate server process.

## 2. Pages

### 2a. Dashboard (`/`)
Analogous to `app.codspeed.io/dashboard`.

**Layout:**
- Top bar: project selector, auth status, settings gear
- Main: card grid of recent repositories, each showing:
  - Latest run summary (binary, commit, timestamp)
  - Impact gauge (semicircular SVG: red←0→green, -0.75 to +1.5 range, mapped non-linearly as CodSpeed does)
  - Run count + last run time

**Data source:**
```
sang data "SELECT * FROM runs ORDER BY timestamp DESC LIMIT 50"
```
Or for individual repo:
```
sang db redis GET run:{commit}:{run_id}
```

**Gauge rendering:** SVG arc with color interpolation:
- `impact < 0` → red arc (regression), angle proportional to `-impact`
- `impact = 0` → neutral (grey dot)
- `impact > 0` → green arc (improvement)
- Arc sweeps from `-135°` to `+135°`, needle at the impact value
- Mapping: `angle = sign(impact) * (1 - 1/(1 + |impact|)) * 135°`
- (CodSpeed's non-linear mapping — small changes visible, large ones saturate)

### 2b. Run Detail (`/runs/:run_id`)
Per-benchmark results for a single run.

**Layout:**
- Header: commit SHA, branch, timestamp, binary name
- Summary bar: total benchmarks, regressions, improvements, new
- Table of benchmarks (matching CodSpeed's expanded PR table):
  | Benchmark | Executor | Time | Instr.% | Cache% | Mem% | Sys% |
  |---|---|---|---|---|---|---|
  | sort_1M | simulation | 904ms | 72% | 8% | 3% | 17% |
- Each row expandable → shows inline flame graph (Base/Head/Diff tabs)
- Acknowledge button per benchmark (POST /api/acknowledge)

**Distribution breakdown (from eBPF counters):**
- `instructions` / `cpu_cycles` → instruction-bound %
- `l1d_cache` / `l2d_cache` → cache-bound %
- `cache_misses` → memory-bound %
- `wall_time — cpu_cycle_time` → system-bound %

**Data source:** `sang db redis GET run:{commit}:{pid}` → JSON Run object

### 2c. Comparison (`/compare/:base_id/:head_id`)
Side-by-side comparison of two runs.

**Layout:**
- Header: base commit vs head commit, branch, dates
- Overall impact gauge (geometric mean across changed benchmarks)
- Table (matching CodSpeed's compareRuns output):
  | Benchmark | Base | Head | Change | Status |
  |---|---|---|---|---|
  | sort_1M | 904ms | 812ms | -10.2% | 🟢 improvement |
  | parse_json | 12.3ms | 15.1ms | +22.8% | 🔴 regression |
- Each row expandable → diff flame graph (slow/fast spans color-coded)
- Bulk acknowledge button for all regressions

**Impact formula (from CodSpeed docs, reproduced exactly):**
```
impact = (speed - baseSpeed) / baseSpeed
```
Geometric mean for commit impact (only benchmarks exceeding threshold):
```
commitImpact = (∏(1 + changedImpact_i))^(1/k) - 1
```

**Data source:** `sang-codspeed compare :base_id :head_id` → JSON Comparison[]

### 2d. Settings (`/settings/:owner/:repo`)
Per-project configuration.

**Layout:**
- Regression threshold slider (0%–50%, default 10%)
- Per-benchmark threshold overrides (table with override input)
- PR comment frequency: Always / On Change / Never
- Informational status check toggle
- GitHub/GitLab connection status (connected, token expiry)
- Danger zone: delete project data

**Data source:**
```
sang db redis SET settings:{owner}:{repo} {json}
sang db redis GET settings:{owner}:{repo}
```

### 2e. Flame Graph Viewer (`/flamegraph/:run_id/:benchmark`)
Interactive flame graph, matching CodSpeed's implementation.

**Layout:**
- Tabs: Base / Head / Diff (only when in comparison context)
- Color mode selector: By Origin / Differential / By Bottleneck / By Function
- System calls toggle (show/hide kernel frames)
- Search bar (filter frames by name)
- Inspector panel (sidebar on hover/focus):
  - Function name
  - Source file + line
  - Self time (time in body, excluding children)
  - Total time (self + children)
  - Code origin (user / library / system / unknown)
  - Bottleneck classification (instruction / cache / memory / system)

**Flame graph data format** (speedscope JSON — the standard):
```json
{
  "name": "Flame Graph",
  "version": "0.1.0",
  "profiles": [{
    "type": "evented",
    "name": "sort_1M",
    "unit": "nanoseconds",
    "startValue": 0,
    "endValue": 904000000,
    "events": [
      {"type": "C", "name": "main", "cat": "user", "ph": "B", "ts": 0},
      {"type": "C", "name": "sort", "cat": "user", "ph": "B", "ts": 100000},
      {"type": "C", "name": "quicksort", "cat": "user", "ph": "B", "ts": 200000},
      {"type": "C", "name": "quicksort", "cat": "user", "ph": "E", "ts": 800000},
      {"type": "C", "name": "sort", "cat": "user", "ph": "E", "ts": 900000},
      {"type": "C", "name": "main", "cat": "user", "ph": "E", "ts": 904000}
    ]
  }]
}
```

**Flame graph data pipeline:**
```
eBPF perf events / valgrind callgrind
  → sang sec observe (processes raw events)
  → speedscope JSON serialization
  → sang db redis SET flamegraph:{run_id}:{benchmark_name} {speedscope_json}
  → GET /api/flamegraph/:run_id/:benchmark_name returns the JSON
  → Browser renders with d3-flame-graph or speedscope-web
```

**Color mode implementation:**

| Mode | Algorithm |
|---|---|
| **By Origin** | `user` = #1864ab (blue), `library` = #2f9e44 (green), `system` = #e8590c (orange), `unknown` = #868e96 (grey) |
| **Differential** | Slower than base = #e03131 (red), faster = #2f9e44 (green), added = #1971c2 (blue), removed = #f08c00 (orange) |
| **By Bottleneck** | Instruction-bound = #e03131, cache-bound = #e8590c, memory-bound = #2f9e44, system-bound = #1971c2 |
| **By Function** | Hash of function name → HSL hue (stable across runs/projects) |

## 3. GitHub/GitLab OAuth Integration

### 3a. GitHub App Setup

The sang-codspeed instance runs its own GitHub App. The user registers it at
`https://github.com/settings/apps`:

| Field | Value |
|---|---|
| App name | `sang-codspeed-{instance}` |
| Homepage URL | `http://your-host:8080` |
| Callback URL | `http://your-host:8080/auth/github/callback` |
| Webhook URL | `http://your-host:8080/api/github/webhook` |
| Permissions | Pull requests R/W, Checks R/W, Contents R/O, Issues R/W, Metadata R/O |
| Events | Pull request, Check run, Push |

**OAuth flow:**
```
1. User clicks "Connect GitHub" in /settings
2. GET /auth/github/start
   → redirect to: https://github.com/login/oauth/authorize?client_id=...&redirect_uri=...
3. User authorizes → GitHub redirects to /auth/github/callback?code=...
4. sang exchanges code for access_token via POST https://github.com/login/oauth/access_token
5. sang stores token: sang db redis SET github_token:{owner}:{repo} {encrypted_token}
6. sang fetches repos via GET /installation/repositories
7. sang creates check run via POST /repos/{owner}/{repo}/check-runs
```

### 3b. GitLab Integration

```
1. User generates GitLab PAT with `api` scope
2. User pastes PAT into /settings → POST /api/settings with gitlab_pat
3. sang stores token: sang db redis SET gitlab_token:{owner}:{repo} {encrypted_token}
4. sang fetches repos via GitLab API
5. sang posts MR comments via GitLab API
```

### 3c. Check Run API (GitHub Checks)

When a benchmark completes, sang creates a GitHub Check Run:

```
POST /repos/{owner}/{repo}/check-runs
{
  "name": "sang-codspeed Performance Analysis",
  "head_sha": "{commit}",
  "status": "completed",
  "conclusion": "success" | "failure" | "neutral",
  "output": {
    "title": "Performance Analysis — {impact_pct}",
    "summary": "{n} benchmarks, {regressions} regressions, {improvements} improvements",
    "text": "{markdown_table}"
  }
}
```

Conclusion logic:
- **success**: all benchmarks within regression threshold (default 10%)
- **failure**: any benchmark exceeds threshold (unless acknowledged)
- **neutral**: informational check (when "informational on failure" is enabled)

### 3d. PR/MR Comment

When a PR/MR benchmark completes, sang posts/updates a comment:

**GitHub** — POST /repos/{owner}/{repo}/issues/{pr_number}/comments
**GitLab** — POST /projects/{id}/merge_requests/{mr_iid}/notes

Comment body = `sang-codspeed report markdown` output.

## 4. Flame Graph Generation Pipeline

### 4a. From eBPF counters (simulation mode)

```
sang-codspeed run "./bench" --mode simulation
  → hyperfine measures walltime
  → sang sec observe captures perf_event_open counters
  → /proc/{pid}/maps provides symbol mapping
  → /tmp/perf-{pid}.map provides perf symbols
```

**Flame graph data sources:**
- **Stack samples**: `perf script` output or `/tmp/perf-{pid}.map` sampled stacks
- **Call graph**: Valgrind callgrind `.out` files (when available) or perf call-graph
- **Symbols**: DWARF debug info from the binary, loaded via `dladdr` or `addr2line`

**Conversion to speedscope JSON:**
```
perf script --call-graph 2>/dev/null
  → sang adapt --src (α=perf_script)
  → sang db redis SET flamegraph:{run_id}:{benchmark} {speedscope_json}
```

**File layout for a run:**
```
/tmp/sang-codspeed/{run_id}/
├── perf-script.txt          # raw perf samples with call stacks
├── flamegraph.speedscope.json  # cached speedscope format
├── results.json             # benchmark results (hyperfine JSON)
├── symbols.map              # symbol table from /proc/{pid}/maps
└── ebpf-counters.json       # instructions, cycles, cache from perf_event_open
```

### 4b. From walltime samples (walltime mode)

When `--profiler perf` or Tetragon events are available, the unwinder produces
stack samples at a fixed frequency (e.g. 100 Hz). These are folded into the
speedscope JSON directly:

```
PerfSample { timestamp, pid, tid, comm, stack: [ip, ...] }
  → resolve IPs to symbols via /proc/{pid}/maps
  → build call tree (parent→child via stack depth)
  → emit speedscope events
```

### 4c. Data retention

Flame graph data is large (can be hundreds of MB per run). Retention policy:
- **Current run**: kept in `/tmp/sang-codspeed/{run_id}/` (local filesystem)
- **Archived runs**: stored via `syncfold s3 backup` to S3/R2/rustfs
- **Metadata only** in sang db (run_id, commit, summary stats)
- Flame graph JSON served from the archive on request (streamed, not kept in RAM)

## 5. API Endpoints

All served by `sang serve --app :8080` with route detection.

| Method | Path | Description | Data source |
|---|---|---|---|
| GET | `/` | SPA index.html | static file |
| GET | `/api/runs` | List recent runs (paginated) | sang data SELECT |
| GET | `/api/runs/:id` | Single run detail + results | sang db redis GET run:* |
| GET | `/api/runs/:id/flamegraph/:benchmark` | Flame graph JSON | sang db / archive read |
| GET | `/api/compare/:base_id/:head_id` | Comparison result | sang-codspeed compare |
| POST | `/api/acknowledge` | Acknowledge a regression | sang db redis SET acknowledge:* |
| GET | `/api/acknowledgements/:run_id` | List acknowledged regressions | sang db redis KEYS acknowledge:* |
| GET | `/api/settings/:owner/:repo` | Project settings | sang db redis GET settings:* |
| POST | `/api/settings/:owner/:repo` | Update settings | sang db redis SET settings:* |
| GET | `/api/projects` | List configured projects | sang db redis KEYS settings:* |
| GET | `/auth/github/start` | GitHub OAuth redirect | env GITHUB_CLIENT_ID |
| GET | `/auth/github/callback` | GitHub OAuth callback | token exchange |
| GET | `/auth/gitlab/start` | GitLab OAuth redirect | env GITLAB_CLIENT_ID |
| POST | `/api/github/check_run` | Create GitHub Check Run | GitHub API |
| POST | `/api/github/comment` | Post/update PR comment | GitHub API |
| POST | `/api/webhook/github` | GitHub webhook receiver | event parsing |
| GET | `/api/health` | Health check | sang db ping |

## 6. Supply Chain Hardening

### 6a. Token Storage

OAuth tokens and GitLab PATs are stored in sang db redis:
```
sang db redis SET github_token:{owner}:{repo} {encrypted_token}
sang db redis SET gitlab_token:{owner}:{repo} {encrypted_token}
```

Encryption: `cerealize` (when built) + HS256 key from `$CODESPEED_SECRET_KEY`.
Without cerealize, plaintext tokens scoped to the sang user only.

### 6b. Webhook Verification

GitHub webhooks carry an `X-Hub-Signature-256` HMAC header. Every webhook
receiver verifies:
```
expected = HMAC-SHA256(secret_key, request_body)
if X-Hub-Signature-256 != "sha256=" + expected: reject
```

The secret key is loaded from `$CODESPEED_WEBHOOK_SECRET`.

### 6c. GitHub App Private Key

The GitHub App's private key is stored at:
```
$CODESPEED_DATA_DIR/github-app.pem
```
Read at startup, never exposed to API responses. JWT is generated in-memory
for GitHub API calls, rotated every 10 minutes.

### 6d. Check Run Authentication

Check runs are created using the GitHub App installation token, scoped to the
specific repository. Tokens expire after 1 hour.

### 6e. Regression Acknowledgment Authorization

Only users with `admin` role can acknowledge regressions. Role is determined by:
- GitHub App installation permissions (admin = has `pull_requests: write`)
- Or a local user list: `sang db redis SET acl:{owner}:{repo}:{user} admin|member`

### 6f. CORS

The SPA is served from the same origin as the API (`:8080`), so no CORS
configuration is needed. If a separate static host is used, the API must
return `Access-Control-Allow-Origin: <spa-origin>`.

### 6g. Rate Limiting

`sang serve --app` already has no built-in rate limiting. For production:
- GitHub API has its own rate limits (5,000 req/hr for authenticated, 60 req/hr unauthenticated)
- sang db is single-threaded through Lean, so it self-limits by throughput
- A reverse proxy (nginx/caddy) should add rate limiting in production

### 6h. Data Isolation

Each project's data is isolated by key prefix:
```
run:{owner}:{repo}:{commit}:{pid}
settings:{owner}:{repo}
acknowledge:{owner}:{repo}:{run_id}:{benchmark}
```
No project can read another's data without knowing its key. The API endpoints
validate that the requesting user has access to the project (via GitHub App
installation check or local ACL).

## 7. SPA Stack

| Layer | Choice | Why |
|---|---|---|
| Framework | Preact or Svelte | Lightweight, no build step needed for simple SPA |
| Flame graph renderer | `d3-flame-graph` or speedscope-web | Both produce interactive flame graphs matching CodSpeed's |
| Gauge component | SVG custom component | No library needed, ~50 lines of SVG math |
| HTTP | `fetch()` | Native, no axios needed |
| Build (optional) | Vite | Only if using JSX; plain HTML+JS works with sang serving static files |

All static assets are served by `sang serve --app` — the app endpoint already
handles HTTP GET for files. A single `index.html` + `app.js` + `app.css` is
sufficient for the MVP.

## Supplement: Kiosk Architecture

Instead of running Grafana server + Perses server (two processes, two
datasource configs, two authentication systems), the sang-codspeed dashboard
is a **single bundled binary** — a dashboard kiosk.

### Architecture

```
┌─ sang-codspeed kiosk binary ──────────────────────────────────┐
│  (single ELF, no runtime deps)                                │
│                                                                │
│  ┌─ Embedded renderer ──────────────────────────────────────┐  │
│  │  Perses React UI  │  Grafana plugin layer  │  Jsonnet     │  │
│  │  (dashboard grid)  │  (panel types)         │  (templating)│  │
│  └──────────────────────────────────────────────────────────┘  │
│                         │                                       │
│  ┌─ sang db client ─────────────────────────────────────────┐  │
│  │  speaks PG wire directly — no HTTP proxy, no datasource   │  │
│  │  queries are sang data SELECT / sang db redis GET         │  │
│  └──────────────────────────────────────────────────────────┘  │
│                         │                                       │
│  ┌─ Kiosk mode ────────────────────────────────────────────┐  │
│  │  --kiosk        full-screen (info TV, CI dashboard)     │  │
│  │  --kiosk=embed  iframe-snippet for embedding in docs    │  │
│  │  --port :8080   standalone HTTP server                  │  │
│  └──────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

### Dashboard as Code

Dashboards are defined in **Jsonnet** using the **Grafonnet** library:

```jsonnet
// benchmarks.libsonnet
local grafana = import 'grafonnet/grafana.libsonnet';
grafana.dashboard.new('Benchmark Overview')
  .addPanel(
    grafana.panel.timeseries.new('CPU Time')
      .addTarget(grafana.target.iotadb(
        query="SELECT time, value FROM runs WHERE metric='wall_time'"
      ))
  )
  .addPanel(
    grafana.panel.flamegraph.new('Call Graph')
      .addTarget(grafana.target.iotadb(
        query="GET flamegraph:{commit}:{benchmark}"
      ))
  )
```

The kiosk compiles this at startup:
```
sang-codspeed kiosk --dashboard benchmarks.jsonnet --port 8080
```

### Merged corpus

The kiosk is built from the merged `.seed` of all six dashboard tools:

```
  perses.seed     8,193 files · 808MB  (Go + React — CNCF dashboard)
  grafana.seed   21,889 files · 244MB  (TypeScript core + plugins)
  jsonnet.seed    4,126 files ·  81MB  (C++ data templating language)
  grafonnet.seed  4,161 files ·  32MB  (Jsonnet lib for Grafana dashboards)
  ─────────────────────────────────────────────────────────────
  merged.seed    38,369 files · 170MB  (lossless, source-only)

  Bridge scan → primitives:
    web (graph layout), codebook (panel types, colors),
    encoding (Jsonnet eval), native (render loop), syscall (HTTP)
```

The kiosk reads dashboards from Jsonnet/Grafonnet, renders them via
Perses's React grid, queries sang db directly, and serves as a single
binary — no Grafana server, no Perses server, no datasource proxies.

## 8. Build Order

| Phase | What | Depends on |
|---|---|---|
| P1 | SPA scaffold: index.html, dashboard page with run list + gauges | sang serve --app |
| P2 | Run detail page: benchmark table + expand/collapse | P1 |
| P3 | Flame graph renderer: speedscope JSON → interactive SVG | P2 |
| P4 | Comparison page: side-by-side with diff flame graphs | P3 |
| P5 | Settings page: regression thresholds, PR comment config | P4 |
| P6 | GitHub OAuth: App setup, token storage, check run API | P5 |
| P7 | GitLab OAuth: PAT integration, MR comments | P6 |
| P8 | Supply chain hardening: webhook verification, token encryption, ACLs | P7 |
| P9 | Production hardening: rate limiting, CORS, data retention | P8 |
