# Proposed full one-shot Bun admission packet — INELIGIBLE / NOT ADMITTED

Operately `prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy`; item112, original
producer item98 `destinations-ui-gateway-FHCcTV6Ivai00K1nHXWwrz`.
This is a proposed packet for Home to review AFTER the independent live-control
blockers are resolved. Source-review readiness is not install/provision/probe/trial
authority. No Bun invocation/download/install/format/test/check/lint/build occurred.

## 1. Immutable subject — mandatory missing values, never inferred

| Field | Proposed value / present evidence |
|---|---|
| Envelope source | this draft branch's commit and `SHA256SUMS`; **no live adapter** |
| Producer harness | original hashes in `source-manifest.json`; blocked by P1–P6; replacements must come from original writer and be separately frozen/reviewed |
| Format application input | producer reports660 positive public files at875f48e22dc1002e2bbee4a3c57c4336c56a6b17; actual out-of-band approved path/per-file manifest + uncompressed tar SHA256 **MISSING** |
| Later producer head | reported d2ba31b5f19ce396e8949662d69bd3258b7e2746, not substituted for format source; no new bundle was supplied |
| package.json / bun.lock | claimed unchanged from fc8d73a; exact complete revision, approved per-file hashes and624-entry acquisition manifest **MISSING** |
| Bun |1.4.4 linux-x64 ZIP,51794595bytes, producer SHA256 `bf8ccbfb2b0b80159e0f9a6d15c55317add8077534dbc6130a3edb52fccb395c`; hash provenance is producer evidence, not independently downloaded here |
| Host/boot/runtime | existing approved uid1000 `/run/user/1000` route reported; exact current host boot/invocation/cgroup metadata **MISSING** |
| Live control evidence | C1–C6 unresolved; mock receipts explicitly not evidence |
| Admission owner/window | Home named-lane decision, fresh host/root/runtime/RAM/ancestor checks and retained-parent authority **MISSING** |
| Scope | ONE mode only: first FORMAT; after returned/pinned source, GATES is a SECOND separately admitted job, not an automatic continuation/retry |

No wildcard source checkout, links, protected filename classes, authentication
material or inherited environment/config dump. Header identity must match an
independently approved manifest, not merely a digest declared by that same header.

## 2. Finite one-job limits (allocation proposals, not measured Bun peaks)

| Resource | Retained common parent | Job | Independent controller |
|---|---|---|---|
| CPU quota /100ms |200000us (2CPU) |190000us (1.9CPU) |10000us (.1CPU) |
| memory.max |6400MiB |6144MiB, optional high5120MiB |256MiB |
| memory.swap.max |0 |0 |0 |
| pids.max |288 |256 |32 |
| OOM |must NOT kill controller for job OOM |memory.oom.group=1, kill group |separate group/reservation |
| Wall |common1200s total, all staging/cleanup included |stop work inclusiveT+1140, runtime reduced by staging elapsed |present before byte1; at most1200s |
| Termination |retain limits/files on uncertainty |TERM scoped immutable membership,<=10s grace, pinned scope KILL byT+1150 at latest |final<=50s drain/receipt/cleanup budget |
| Core/restart |no crash-spool fallback |LimitCORE0, Restart=no |LimitCORE0, Restart=no |

RAM includes every tmpfs file, archive, cache, application heap, page cache and
charged kernel metadata. It is **not6GiB heap plus6GiB files**. The aggregate6400
must cover both children; verify parent/ancestors have no additional uncontrolled
members and effective zero-swap remains after exit. No migration or page
reparenting into an unbounded/swap-enabled ancestor. No out-of-scope helper,
transfer/SSH/tee queue or reservation retainer may consume an unaccounted budget.
CPU is quota, not guaranteed scheduling/completion. No cpuset/host-wide reservation
is claimed; only use an operator-provided optional cpuset after separate review.

## 3. Charged input / all writes / network

- No fixed2GiB disk image, formatting, mount or quota-helper install. Existing
  runtime tmpfs is the sole proposed job-data substrate. Its free-space snapshot
  is shared/stale, not a reservation. No other worker cache/source/image is reused.
- Trusted controller/control store must start under controller256MiB/swap0; the
  job receiver must start under job6144MiB/swap0 before accepting header byte1 or
  creating source directories. Do not scp/receive to ordinary home/tmp/SSH processes
  then move files. Bound pipe/transport and kernel/socket queues explicitly; raw
  input does not traverse an unbounded terminal or journal.
- Approved transfer: one JSON header<=128KiB, uncompressed tar<=16MiB; <=700 regular
  files, expanded payload<=16MiB, names<=240UTF8bytes, depth<=12, implicit directory+
  file inode count<=8401. Validate metadata before file writes, reject duplicate
  JSON keys, unknown header keys, links, special files, sparse/PAX entries, absolute/
  traversal/noncanonical/protected paths, file-directory collisions and unlisted/
  missing files. Every file is exclusive-created relative to an owned anchored
  no-follow directory fd. Deadline applies to slow/incomplete input too. These are
  proposed strengthened protocol limits, not assertions about the frozen bootstrap.
- Bound Bun ZIP to51794595compressed bytes and exact digest; only approved regular
  `bun-linux-x64/bun` and necessary documented archive entries, no arbitrary
  extraction. Expanded tool bytes<=256MiB, entries<=64, stream expansion/count/type/
  name/collision checks before publication. Directory/inode metadata stays under
  the same job charge. Missing size/integrity/support fails, no automatic expansion.
- Entire installed/cache/generated/source tree is charged to job RAM. No separate
 2GiB physical-file guarantee is claimed. Source16MiB, ZIP~50MiB, tool256MiB and
  other component allowances are proposals, not proof the install fits. The whole
  job needs an enforced inode ceiling too (proposed262144, including metadata
  charged in6144MiB); a cgroup alone does not enforce inode count. Exact mechanism
  is a LIVE BLOCKER, not a `du` watcher or preflight `df` substitute.
- Root readonly; host homes/runtime buses hidden; only uniquely owned job scratch
  writable. `/dev/shm` readonly; no writable shared `/tmp`, host `/run`, private
  uncharged tmpfs, device, inherited FD, namespace path, `/proc/<pid>/root`, cgroup
  migration or manager/control IPC escape. Private mount/PID/IPC/net isolation and
  descriptor closing must be proven with synthetic public sentinels. The producer's
  ProtectHome=tmpfs + owned BindPaths/ReadWritePaths + readonly/dev/shm combination
  is useful reported evidence, not proof of all these properties. Reject admission
  if any path/control effect is unconfined or unproved.
- HOME/TMPDIR/TMP/TEMP/XDG/Bun caches all inside owned scratch, explicit empty/minimal
  environment, no inherited tokens/options; redirects alone are not confinement.
  No Nix/Cargo store/target/global cache, service activation, browser, BFF, real API,
  iotaDB/gateway or destination-record acceptance in this allocation.
- Acquisition network proposed ONLY public HTTPS443: the exact Bun release URL
  `https://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip`,
  its approved release-asset redirect host(s), and public registry/package URLs
  from the exact frozen lock. Explicit DNS handling and route enforcement required;
  no localhost/LAN/metadata endpoints, auth, arbitrary redirects, proxy inheritance
  or host control sockets. Exact endpoint list + compressed acquisition-byte cap
  are **MISSING**, so networking is currently denied and trial ineligible.8 Bun
  HTTP requests is only concurrency, not a byte/routing bound. Prefer gates offline;
  if an application gate needs network, require separate explicit review rather
  than silently allowing it. Approved install is frozen, ignore-scripts, no package
  downloads outside job/charged network helper. No tools/dependency install NOW.

## 4. Independent receipts / output / operator service effects

- Controller's16MiB **maximum**, WITHIN256MiB charged memory, must be independent
  of job full scratch/OOM and inaccessible to job. Fixed preallocated bounded slots
  (or verified byte+inode quota) must be ready before job input. Proposed breakdown:
  own logs<=4MiB, combined raw tails<=256KiB, status/manifest<=1MiB, selected resource
  diagnostics<=2MiB; remainder overhead/failure margin. No unbounded temp+rename,
  journal or crash spool; bound buffers<=256KiB, each read<=64KiB. A directory/cgroup
  is not by itself a16MiB write quota. Exact implemented control allocation missing.
- Complete stdout+stderr across acquisition, hash/unpack, install and every phase:
 64MiB aggregate, optionally16MiB per phase, stored inside JOB charge. All raw waits
  need durable independent status even if log write fails. On overflow/error,
  cancel scoped work, record reason and actual raw wait separately; do not silently
  truncate and pass. Blocking reads/sinks must not suppress deadline handling.
- Bounded machine receipt: exact input/tool/command hashes, mode, phase starts/waits,
  raw exit or signal, controller reason, output completeness, monotonic start/stop/
  final deadline, UTC labels if available, boot/invocation/cgroup identities,
  population and supported memory.peak/events, cpu.stat, pids events/peak, byte/inode
  accounting. Unsupported/missing values remain UNKNOWN; OOM/event counts do not
  fabricate SIGKILL/137, disk-full does not fabricate exit1.
- Local incremental return hard limit<=81MiB: <=63MiB selected logs +<=1MiB metadata
  in a64MiB capture allocation, plus<=17MiB source/Git. Original source-return
  estimate was not enforcement; actual collection requires count/byte/path controls,
  excludes dependencies/whole cache/tree, rejects links and uses anchored reads.
  Full logs may be64MiB while metadata also needs space: if not all logs fit the
  selected63MiB, record INCOMPLETE evidence and no acceptance/pass. Do not claim
  complete evidence just because the job exited0. Never dump raw logs to chat.
- Local launcher proposed <=.1CPU,128MiB,swap0,16tasks where supported; its exact
  enforced route is **NOT implemented or granted**. No workstation build/browser.
  Orchestration app logs remain an explicit external operator capability.
- Bound user-manager operations/count/payload/time, no restart loops or unbounded
  SSH/control queues. Set unit stdout/stderr null except bounded inherited capture;
  obtain existing bounded/disabled systemd/journal/audit/coredump/session logging
  policy or a finite isolated equivalent for this one job. If all-host-writes
  cannot be bounded, reject that stronger guarantee and do NOT admit under it.
  Source code cannot promise a global service byte ceiling via LimitCORE0 alone.

## 5. Serial application phases and raw outcomes

A producer-corrected protocol must capture every attempted preparation phase as
well as these declared phases; this model currently only exercises seven named
application phases, so extra preparation statuses require a reviewed integration.
No raw command string is constructed from received input.

FORMAT job: verify fresh pinned tool; version/CLI support; frozen ignore-scripts
install (`--network-concurrency=8` only if supported); run existing Prettier on only
`web/src/lib/replication/client.ts`, `web/src/lib/replication/client.test.ts`,
`web/src/routes/(app)/destinations/pipelines/[id]/+page.svelte`. Return those bounded
public files/manifest, preserve/pin resulting revision through original producer.
No gates within that same admission; no implicit follow-on to job2.

GATES job (separate later approval): fresh corrected pinned input, fresh verified
tool/install, normal declared `test`, `check`, `lint`, `build`, one foreground phase
at a time; Vitest maxWorkers2/maxConcurrency1 only when pinned CLI support is
verified. No assertion/test skip or alternative command to turn failures green.
Proposed fail-fast on first nonzero/resource failure, actual raw wait retained;
producer currently continues ordinary nonzero gates, so this policy requires its
explicit correction/review. If owner chooses continue-to-collect instead, update
packet/model explicitly; never silently drift. Base install/comparison is a separate
serial admission, not another simultaneous tree.

No pass based on wrapper0 alone. Gate/nonzero137/125 versus OOM/output limit must
remain distinct. Proposed controller categories: PASSED only with complete required
raw statuses/evidence; GATE_FAILED; RESOURCE_FAILED(reason); DEADLINE;
UNKNOWN(transport/host/identity loss); UNSETTLED(population/wait/collection). Neither
UNKNOWN nor UNSETTLED permits cleanup/handoff/retry. No resource limit auto-raise.

## 6. Common deadline / immutable identity / cleanup

Start monotonicT before staging. Hard work-stopT+1140 includes transfer/extraction/
download/install. Before launching each phase verify remaining budget. Independent
bounded timer survives a blocking job/output sink. Scoped TERM tied to freshly
captured immutable boot/invocation/cgroup handle; no show-name/kill-name race,
`killpg`/PID fallback, UID-wide `pkill` or controls on K12/another slice. At most10s
grace, then force only the pinned scope. Actual wait + population0 required; signals
and service inactive/status do not by themselves prove all descendants exited.

ByT+1200 finish bounded drain/status/collection/cleanup or report UNKNOWN/UNSETTLED
and retain finite zero-swap parent/charged files. Kernel D-state, transport timeout,
host/controller loss or silence never prove exit. No autonomous recovery or new
trial in the reservation. Retention beyond1200 on uncertainty is a safety hold,
not a claim of successful finite teardown; operator fences/settles it explicitly.
The hard runtime limit cannot guarantee SIGKILL completes uninterruptible I/O.

Cleanup ordering: freeze new admissions; revalidate pinned identity, actual waits
and population0; collect bounded complete status and SHA256 acknowledgement;
remove only uniquely owned idle job files via anchored non-following handles;
remove owned control charged files after receipt return; only then release/revert
this unique parent's limits. Retain bounded final cleanup outcome locally; if its
transport fails, caller reports UNKNOWN, not an assumed successful release.
Never follow symlinks, recursively erase a shared cache/image, stop another slice,
or remove foreign sentinels. Parent and independent receipt must survive job
OOM/exit until charged files are removed; runtime implementation/evidence missing.

## 7. Fresh capacity, release residual and authorization

Immediately before a future admission, named-lane Home coordination plus exact
host RAM/runtime/root/ancestors checks and an operator-supported short capacity
window are mandatory. K12 is outside Home admission under its own coordinator;
no contact, signals, control or inferred quiescence/reservation for that lane.
Other consumers can invalidate a snapshot; tmpfs free/RAM readings are not leases.

Keep three unrelated knobs distinct: this release lane's retained8000MiB root
residual; wrapper `BOX_MIN_FREE_MB` default6000 (one pre-sync check, not a reservation);
Cargo `BOX_MAX_TARGET_MB` default8000 (a target watchdog, irrelevant to Bun and not
a whole-tree quota). No fleet-wide floor is invented. Revised tmpfs route removes
old2048+16MiB root-image arithmetic; it does NOT waive release residual, root
operating/control-service margin or fresh per-filesystem checks. Do not assert a
new numerical host-wide floor without the responsible owner's allocation.

**Eligibility is false until C1–C6, producer findings, exact hashes/manifests,
independent review/control evidence, missing network/inode/control quotas and
operator service/capacity decisions are supplied.** Existing unprivileged facilities
may suffice, but no privileged/global change has been shown indispensable. None
is approved/requested by this packet. If one later proves necessary, return one
minimal exact proposed action for separate approval; never expand the scope.
