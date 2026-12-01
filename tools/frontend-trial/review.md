# Source review and live blockers

Task `prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy`.
Disposition: **BLOCK LIVE EXECUTION**. e419 accepts the precise capability blocker
at5409f7bd, NOT a live route; its reported checks of14listed blob digests and5producer
attachment hashes and the original50passes/log5685bytes/RSS39020KiB are cited unchanged,
not repeated here. This follow-up is static self-review plus changed-input fake
controls, not goldfish convergence or owner approval; no helper reviewer was started.
The next missing capability is actual child wait/reaper authority plus independently
bounded output retained until receiver EOF/length/digest ACK, not blanket privileges.

## Frozen producer source findings — route to Home/original writer

Hashes and original attachment paths are in `source-manifest.json`. Line ranges
below refer to those exact immutable versions. No producer file was rewritten,
executed or repackaged; our stronger validator is a separate mock contract, not an
updated producer bootstrap. Application source/lock correctness was not audited:
no application bundle was attached, and hashes of the proposed bundle are absent.

| ID | Finding / consequence | Producer integration required |
|---|---|---|
| P1 (blocker) | `bootstrap.py` lines17–61 uses `assert` for security checks, trusts the header's own revision/path list/tar digest as its approval, and ignores tar directories before validating them; the source manifest is not authenticated against an independently approved bundle. Parent path/base checks follow links. Tar `getmembers()` constructs metadata before checking count; implicit directories have no explicit depth/inode bound. | Keep checks active under optimization, validate an out-of-band approved manifest, all entry types, canonical names and prefix/depth/inode budgets; open owned scratch via anchored non-following directory handles. Bound metadata before expansion. Approval must include harness and package/bun lock hashes, not just a claimed revision. |
| P2 (blocker) | `job.sh` lines18–21 downloads/checks/unpacks/chmods Bun outside `capture()`; raw stdout/stderr for these operations is not in its64MiB phase ledger and has no raw phase status. Failures under `set -e` can leave no independent phase receipt. ZIP central directory/count/size limits are planning checks, not complete hostile-archive/name/type/collision/streamed-output enforcement. | Capture preparation as first-class phases with raw wait outcomes; independently validate exact approved ZIP bytes and positive tool paths, reject duplicates/type/path collisions and bound streamed expansion; preserve raw download/hash/unpack failures. Do not silently add a different tool version. |
| P3 (blocker) | `capture.py` lines25–51 performs blocking reads/writes, creates a log after starting the child, and writes raw status only after log/ledger writes succeed. ENOSPC/OOM/exception can destroy the only raw wait evidence. A blocked/full sink can prevent timely draining. `killpg(p.pid, ...)` after a lookup/wait is neither immutable cgroup identity nor whole-descendant control; escaped sessions/grandchildren can survive. A successful leader wait does not prove empty cgroup or pipe EOF. | Original writer must use reviewed outer control protocol; independent bounded receipt channel, exclusive preopened bounded log sinks and nonblocking drain with the common deadline. Never treat process-group cancellation as sufficient. Record separate actual phase wait vs wrapper exit125/1. |
| P4 (major, corrected) | `capture.py` preserves actual raw125 (and signals/other exits) in its raw record when log/ledger/status writes succeed; ordinary command nonzero, including125, maps to wrapper1, while capture's OWN output cap returns wrapper125. The shell tests that wrapper, not a raw125. The raw record can still be lost on write failure; parent stdout has no implemented independent bounded collector. Producer shell continues ordinary failing gates. | Keep raw command125, wrapper1/125 and controller reason distinct; never infer output-limit evidence from raw125. FIRST FAILURE STOP is the proposed shared contract, not the frozen shell's behavior. Original writer owns corrections; no attachment is changed. |
| P5 (blocker) | `ProtectHome=tmpfs` plus one writable bind was probed, not a complete sandbox. The reconstructed runtime parent was writable. Job service has no established PID/IPC/network isolation, denial of abstract sockets/host process access/cgroup escape or bounded writable private runtime mounts. `PrivateUsers=yes` is not proof that same-real-UID host processes/control sockets cannot be reached. | Validate exact mount map and path/IPC/process/control-socket denial; remove inherited descriptors, service credentials and manager-bus access. Environment redirects and advisory locks are not confinement. Do not enumerate personal/configuration/secret contents to test denial: use synthetic owned public sentinels. |
| P6 (major) | Network allowance is open curl redirects plus Bun acquisition; no enforced domain/byte/port ceiling or approved package endpoint list was supplied. `--network-concurrency=8` and two-worker flags have not been validated for the pinned tool. Archive and package expansion can OOM charged RAM. | Producer supplies exact frozen dependency acquisition manifest, HTTPS redirect destinations, integrity and flag-support evidence. No credentials/browser/Nix/BFF/API traffic. Network must be denied during gates or explicitly reviewed with a finite route. Unsupported flags fail, never drop the flags. |

Source line anchors are approximate read ranges, not claims of executed traces.
The protected producer paths remain untouched. These findings are the Home-facing
integration report; a Home coordinator must route fixes to the original writer.

## Why the existing candidate cannot yet be safely enforced

The supplied evidence changed the earlier no-substrate finding: executable existing
`/run/user/1000` tmpfs, systemd255 user cgroups and one specific ProtectHome/bind
combination were demonstrated by the producer's tiny probes. Those observations
are explicitly **reported evidence**, not probes independently repeated here.
No new fixed2GiB disk image, quota package, root mount or privileged provisioning
is required by the proposal. Free/tmpfs/RAM snapshots are not capacity reservations.

1. **C1 — charged receiving/extraction is absent.** The model only validates an
   in-memory tar plan. There is no admitted charged receiver, safe extractor or
   positive bound on transport queues before it. Source must not be staged in an
   ordinary SSH/scp/controller process and later moved into job scratch: tmpfs
   pages could already be charged to an unbounded/swap-enabled ancestor. A live
   receiver must begin inside job6144MiB/swap0 before reading byte1, including
   metadata/tool caches, with bounded stdin transport and all file opens anchored.
2. **C2 — retained parent and independent durable receipt are unproved.** Fake
   controls retain the parent until files are removed, but no actual systemd
   lifetime/GC/OOM/charge-reparenting behavior has been established. A16MiB store
   requires enforced bytes+inodes (or fixed preallocated bounded slots with no
   arbitrary-write path), inaccessible to job, inside controller256MiB. A fresh
   tmpfs directory, statfs free space, `du` or a finite cgroup alone is not a16MiB
   filesystem cap. The controller must survive job OOM/full scratch, and finite
   zero-swap ancestry must persist even if the controller exits unexpectedly.
   Controller/host loss is UNKNOWN, never a guess of job exit or permission to GC.
3. **C3 — immutable control capability is missing.** A `systemctl show NAME` /
   compare InvocationID / `systemctl kill NAME` sequence has a name-reuse TOCTOU.
   Standard CLI flags do not supply an atomic compare-invocation-and-kill. A live
   design needs an already-authorized pinned cgroup-directory FD plus verified
   boot/invocation/cgroup identity for each operation, with removal/reuse failing
   harmlessly; TERM membership requires stable scoped membership/pidfds or an
   equivalent reviewed primitive, then force via that pinned cgroup at most10s
   later. No PID/name/UID-wide signal fallback. Whether current delegation permits
   those operations safely is unmeasured. `FakeControl.effect()` is an in-memory
   atomic oracle, not an implementation or evidence of this capability.
4. **C4 — no-escape sandbox is unproved.** Root readonly, hidden home and one bind
   do not exclude all writes: private runtime/tmp mounts, `/dev`, inherited FDs,
   `/proc/<pid>/root`, abstract AF_UNIX/control IPC, other shared writable mounts,
   namespace escapes/descendant migration and manager/socket effects must be
   evaluated. Hostile same-UID application code cannot be admitted on redirects.
   A bounded mount/PID/IPC/net route using existing facilities may suffice, but
   creating or testing it was not authorized now. No claim that root is inherently
   necessary; an untested unprivileged route is not an admitted substitute either.
5. **C5 — external control-plane side effects remain operator capabilities.** User
   manager metadata, system logs/audit, coredump services, SSH buffers/logs, Nix
   daemon or orchestration logging are outside job cgroups. `LimitCORE=0`,
   `StandardOutput=null`, Restart=no and bounded pipes help but do not bound every
   global service. Obtain an explicit existing operator policy/finite isolation
   guarantee for this job, or reject the stronger ALL-host-writes guarantee and
   do not admit under it. No unlimited journal/SSH/tee/crash queue is acceptable.
6. **C6 — exact immutable job packet and network authority remain missing.** The
   producer's format/gates staged protocol has no final approved public tar digest
   or package endpoint/expansion manifest. Formatting changes source; gates need a
   separately admitted returned/pinned revision. Current quoted commits are not
   proof of source identity or capacity. Do not package a different local checkout.

These are precise engineering/capability blockers, not a request that the owner
manually write routine code. Next engineering is charged I/O, pinned-handle control,
fixed-slot receipts, namespace/IPC denial tests and producer protocol corrections.
Their exact tiny probes require separate owner/coordinator authorization; no new
permanent service/global admission layer is proposed or authorized. No indispensable privileged/global action
was demonstrated, so **none is requested or presumed**. If delegation/namespace
probes later fail, return the exact denied operation and propose the smallest
one-job operator grant separately; never ask for blanket root/container privileges.

## Self-review of this new subtree

- Guards use explicit exceptions, not production asserts; source input is compared
  to an out-of-band approved revision/manifest/digest. Regular-only extraction plans
  refuse links/traversal/duplicates/PAX/sparse/special members, bound header128KiB,
  tar+expanded data16MiB, files700, name240bytes, depth12, inodes8401. No extraction
  occurs and no producer code is imported. Memory objects stay bounded; no full
 64MiB logs are accumulated in controller memory.
- Per-read64KiB, combined tail256KiB, receipt<=1MiB, seven fixed phase names, fake
  action ledger<=8. Full fake output accounting is64MiB aggregate; live charged log
  sink is explicitly missing. Selected return<=63MiB logs+1MiB metadata+17MiB source
  (<=81MiB); if any log is omitted, evidence is incomplete, never a mock pass.
- Phase ordering/concurrency is serial. Child runtime is1140minus staging elapsed;
  stop inclusive1140, TERM grace<=10, force by1150, common1200 deadline. A delayed
  tick never grants a fresh grace window. A model is not a scheduling guarantee:
  a real independent timer/watchdog is absent. Uninterruptible I/O can be UNSETTLED.
- Job raw wait, phase raw wait and controller reason are separate; OOM never
  fabricates137. Empty population without actual wait is UNSETTLED; actual leader
  wait without population0 is not idle. No recovery from UNKNOWN/UNSETTLED, no
  cleanup on partial receipt, no new invocation after release. Fake cleanup checks
  immutable identity and idle state again, preserves foreign sentinel and retains
  finite parent until both job and control charged files are removed.
- Actual first test run found repopulation after IDLE caused a TERM request during
  cleanup. Fixed by fencing repopulation as UNKNOWN. The second run passed all50;
  receipts/logs retain both results. No future real syscall behavior is inferred.
- Bounds are model invariants, not resource enforcement certificates. JSON receipts
  and Python dataclasses are non-production diagnostic shapes within this isolated
  prototype, not additions to caretaker persistence/API. A production service-plane
  implementation must use domain types and the existing house Rust conventions.

## Review remaining

e419's blocker acceptance does not approve the new source or packet. Independent
review of this corrected head and real control evidence remain pending. Original
CI has10failed/1successful jobs with runner steps according to Home; no independent
base/head causation was established. Gitleaks license setup, dependency loading and
formatting failures must not be relabeled billing-only or waived; existing source,
locks and workflows remain outside allowed changes. No CI rerun was requested here.
A successful mock run is neither a Bun gate nor a real systemd proof; no trial ran.

## Historical03bd source-only follow-up / proposed v0.1 interface

- Read Home's shared phase-interface v0.1 proposal and replied to the original
  producer: declarative phases only, trusted out-of-band subject and per-file
  manifest, fetch/extraction captured from their first operation, real controller/
  trusted-reaper wait, FIRST FAILURE STOP with remaining NOT_ATTEMPTED, raw outcome
  separate from wrapper/controller reason. No stable/live API is claimed. Producer
  owns the three scripts and will route its v2 hashes/schema through Home; this
  writer owns only these mock/receipt contracts and narrow probe bodies.
- Fixed the mock's contradictory continue-after-failure path: phase_wait now records
  the actual wait then stops on the first nonzero/signal, leaving later phases
  NOT_ATTEMPTED. Raw125 remains125 and reason is phase_nonzero, not output_limit.
- `receipt_protocol.py` now hashes received bytes incrementally, checks exact names,
  order, lengths/digests, frame EOF and transport EOF. Counts/receipt-hash-only ACKs
  are rejected. Producer-side log/source digests bind the return manifest. Missing
  job-output EOF blocks export; no mock_passed/evidence_complete before receiver
  verification and ACK. FORMAT additionally requires returned source, not log-only
  success. Selected incomplete logs can be retained/ACKed but never passed.
- `tiny_harness.py` contains immutable candidate signal-free synthetic child/reaper,
  independent fixed16KiB-slot and receiver/retention bodies, with default entry
  refusing. Its real fork/wait/open bodies were exercised ONLY with fake APIs;
  no real child, unit, control handle, network or transfer was used. Actual parent
  would be the trusted job reaper; outside controller does NOT waitpid that child.
  Manager main0 belongs to the reaper, not child23. Fixed4096byte file and independent
  slot remain held through receiver ACK; uncertain return is owner-only recovery.
- The exact named-host packet separates these bodies from the still-unimplemented
  unit/transport bridge. A single systemd-run --wait --pipe/SSH stream cannot merely
  be assumed to deliver transport EOF while its controller waits for ACK. The
  packet proposes separate finite FETCH and ACK transactions against the held
  slot; their actual adapter/EOF/lifetime behavior remains an explicit review and
  capability precondition, NOT a passed test or permission to execute prose.
- Changed-input tests only:58passed/0failures/errors/skips in e419-r2, log7000bytes,
  RSS23444KiB, wall0.111072s, one-CPU affinity/AS256MiB/prior bounded test route.
  The e419-r1 pass was superseded after source changed (required FORMAT output,
  phase states and manager/reaper PID validation); it is not a rerun of unchanged
  inputs. Original transfer/source-input tests and the accepted50-pass historical
  artifact were not recomputed. No per-file page attribution/OOM survival is inferred.

## Current fixed-purpose v0.3 adapter self-review

Task task_834cb2f79d8d supplies the formerly missing tiny bridge, not a generic or
full frontend controller. Complete literal SSH/service argv, budgets and execution
preconditions are in probe-packet/launch-plan/unit-plan; actual source52663bytes
requires separately reviewed64KiB ceiling, not an implicit extension of16KiB.

- Controller allocation is an aggregate96MiB child SLICE for the finite stage,
  controller and ACK helpers, alongside job64 under parent160, all swap0/CPU.1+
  .1/tasks12+12. An active-exited true anchor pins finite ancestry BEFORE receiving
  any source; it does not introduce an unbounded process or permanent service.
- First source byte is accepted only after charged scope/limit readback, executable
  tmpfs and uid/inode/free-space checks, independent16KiB allocation and authenticated
  readiness. Inline bootstrap is explicit bounded PUBLIC control-plane overhead,
  not ordinary temp/SSH staging or an all-host charging claim. Every compiled tail
  is generated from fixed approved bytes and strict subject fields, not job text.
- Reaper is held before fork. Kernel peer credentials plus real manager MainPID,
  invocation and cgroup inode/ancestry/effective limits are independently pinned;
  only then GO/fd rights authorize the one fixed child. Raw direct wait23 and actual
  pipe EOF are separate from reaper-main0 and historical manager PID/status. Child
  closes result writer so exit cannot be inferred from a leaked pipe handle.
- Sealing compares OBSERVED to the independently stored EXPECTED identity tuple;
  absent group, mismatched boot/invocation/inode/PID, unknown wait or populated
  cgroup cannot pass. Retained fixture bytes/identity are read before sealing and
  rechecked after ACK. Full positive inventory, source hash and root-path/anchored
  fd identity checks guard only-owned unlink; no foreign tree/slot is pruned.
- FETCH and ACK are two real short SSH commands/scopes; the held controller is
  independent and never waits for an SSH-wrapper EOF as child proof. The existing
  managed agent/strict-host route is pinned; no auth values are copied and kernel
  peer/cgroup checks are not job assertions. ACK's origin is the original REMOTE T
  from verified FETCH, not a new client clock. Local verified frame is fsynced
  BEFORE ACK. Parent release requires actual cleanup client exit and independently
  revalidated controller historical wait, then empty CONTROL/PARENT LAST.
- Unknown paths checkpoint exact stage and retain surviving bounded state; no
  retry, signal, fabricated raw status, cleanup/handoff/reservation reuse on silence.
  Finite observation is NOT a hard process lifetime. Parent hold across disconnect,
  unprivileged namespace/bind/fd-transfer and manager property/history behavior
  remain assumptions to test only after review and a fresh narrow Home decision.
- This is trusted fixed synthetic code, not a hostile same-UID actor sandbox,
  immutable signal handle, OOM-survival or per-file page-attribution proof. No
  demonstrated need for root/global/fleet changes, new mount/image or full Bun
  enforcement is asserted. Existing Linger required, never enabled here.
- 45 distinct new controls are evidenced across changed-input cohorts; 9 unchanged
  Session controls retain r1 results, 6 Driver r10, 12 Packet r5 (changed bind case r6),
  9 I/O r3 (changed root case r7), 8 Release r8 and 1 new mount predicate r9.
  The final cleanup input covers synchronous StopUnit raw0 and expected transient
  GC AFTER owned empty-stop, never absence as pre-seal exit proof; stop denial
  retains all files. It no longer requires an explicitly stopped object to survive. First two
  runs each exposed a fake fixture shadowing its population method; the corrected
  driver verifies exact failure reasons, so false-positive UNKNOWN cannot count
  as the successful normal path. No unchanged legacy suite/hash check is new proof.

Independent review of THIS frozen adapter and a new narrow Home window/decision
remain required; no actual probe/SSH/transfer/unit/child/handle/signal/Bun/build ran.
No new CI pass, baseline causation or merge-gate waiver is claimed. Producer v2 is
reported/unreviewed with header/phase contract differences, not edited/substituted
or used as a tiny dependency; source ownership and delivery warnings are preserved.
