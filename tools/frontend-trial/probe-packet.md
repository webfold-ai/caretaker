# Exit23/4096byte probe packet v0.2 — SOURCE ONLY, NOT AUTHORIZED

Operately `prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy`;
Orca task `task_9ff144448cfa`, dispatch `ctx_cbbffab6c6da`;
session `orca_session_id:d2ed2072-650f-4b26-97e9-d6e792157ae0`, terminal
`structworker_dc501b23-b87a-4659-9a2f-8869518bd8e3`.

**No actual probe, SSH/job transfer, unit launch, control-handle open, signal, Bun,
package or build is authorized.** Default entries in both supervisor and tiny
harness refuse. e419 accepted the5409f7bd capability-blocker artifact, not a live
route. This packet replaces the earlier mixed wait/handle/signal proposal: ONE
fixed offline child only, with fixture retained through verified ACK. Open-only
owned-control-handle, actual signal, OOM/full-tmpfs, escape and frontend tests are
separate later packets, not optional substages silently added to this one.

## Immutable review subject

- Named existing route: **ctown-admin@10.0.63.10**, uid expected1000; existing
  authenticated host-key route only, BatchMode/StrictHostKeyChecking, no forwarding,
  no PTY/proxy/agent exposure to job. No host/contact/capacity probe performed here.
- Run nonce: `c4a112e419c541f3a8b8469042e6d923`, never previously executed here.
  Refuse if any named unit/directory/file exists or any identity is uncertain;
  do not select a replacement nonce or retry after a transport timeout.
- Base: `/run/user/1000/frontend112pc4a112e419c541f3a8b8469042e6d923`.
  Only new `control/` and `job/` below this exact directory. Existing tmpfs only;
  verify uid/mode0700/no symlink and actual mount/ancestor metadata, no new mount.
- Parent slice: `frontend112pc4a112e419c541f3a8b8469042e6d923.slice`.
  Services: `frontend112pc4a112e419c541f3a8b8469042e6d923controller.service` and
  `frontend112pc4a112e419c541f3a8b8469042e6d923job.service`.
- Immutable candidate source: `tiny_harness.py` SHA256
  `c51a75d9cd7c81b9ad86ea37da289e22ded8f696cf012a1dbb554754c4147cfc`;
  inspect exactly this blob at the returned commit, not an attachment substitute.
  It contains real syscall-shaped bodies, but default execution is blocked and
  tests passed fake APIs only. Source<=16KiB, no dependency install/import side
  effects; one approved source file, no producer scripts or application bundle.
- Fixed fixture:4096bytes of0x41, SHA256 given by `FIXTURE_SHA256` in that immutable
  source and the proposed frame; receiver recomputes it, never trusts a sender's
  claimed length/digest alone. Intended child raw exit23, reaper main exit0.

Normative transient-unit property data (not commands executed here): both services
Type=oneshot, RemainAfterExit=yes, Restart=no, LimitCORE=0, StandardError=null,
CPUQuotaPeriodSec=100ms, MemorySwapMax=0; controller CPUQuota10%/MemoryMax96M/
TasksMax12 and job CPUQuota10%/MemoryMax64M/TasksMax12, both Slice equal the exact
named parent with CPUQuota20%/MemoryMax160M/MemorySwapMax0/TasksMax24. Parent has
no unrelated members. No service is enabled/installed; no daemon/global settings.
For this signal-free review target, TimeoutStartSec=infinity, RuntimeMaxSec=infinity,
SendSIGKILL=no and no explicit stop while populated; only the bounded trusted code
implements action cutoffs, with UNKNOWN retention on a blocked syscall. This is
NOT a hard process wall guarantee, and must not be admitted if that guarantee is
required. Normal empty-unit release is owner-only after ACK and inode checks.
Controller's ordinary stdout=null except the finite bridge FETCH result; job's
stdout is only the preopened<=2048byte independent result pipe. Job security data:
PrivateUsers=yes, NoNewPrivileges=yes, ProtectSystem=strict, ProtectHome=tmpfs,
ProtectControlGroups=yes, ReadOnlyPaths=/dev/shm, BindPaths/ReadWritePaths equal
ONLY the exact base/job directory, PrivateNetwork=yes, PrivateIPC=yes,
RestrictAddressFamilies=none; reject unsupported properties rather than removing
one. Close unneeded inherited fds and do not pass XDG/bus/SSH/auth environment.

The immutable source supplies child/reaper, fixed-slot, frame/receiver and retention
bodies, **not an installed end-to-end unit/SSH bridge**. Exact runtime command
vectors and their serialization must be reviewed against this packet before any
narrow grant. Do not execute prose, append an ad hoc launcher, use fake APIs as a
backend or treat source acceptance as permission to run. This is an explicit
remaining engineering precondition, not an operator demand to write the bridge.

## Finite allocation and phase budget

| Resource | Retained parent | Trusted controller | Job reaper + child |
|---|---|---|---|
| CPUQuota / period100ms |20% (20000us) |10% (10000us) |10% (10000us) |
| MemoryMax |160MiB |96MiB |64MiB |
| MemorySwapMax |0 |0 |0 |
| TasksMax |24 |12 |12 |
| Restart/core |none /0 |Restart=no /LimitCORE0 |Restart=no /LimitCORE0 |
| Work |T is before setup/receiving |setup consumes same budget |no new action afterT+20s |
| Closing |common transaction cutoffT+30 |T+22 throughT+30 reserved8s |T+20..22 observation only |

Not160MiB heap plus files. All source/slot/file/cache/kernel charges must stay in
these finite zero-swap cgroups; sum96+64=160, CPU.1+.1=.2, tasks12+12=24. No extra
unaccounted job helper. Expected job processes are trusted reaper and exactly one
forked child (including threads in task counts), not an application launcher.

No intentional signals or forced termination in this packet. job_reaper uses
waitpid(WNOHANG), <=401 polls/.05s pauses bounded byT+20; child has one fixed write
with<=8partial-write iterations and exits23 (write failure exits24). Controller
uses bounded/nonblocking transport/calls, no killing a timed-out subprocess.
A monotonic cutoff is not proof of process exit, especially blocked kernel I/O;
atT+30 return UNKNOWN/UNSETTLED and retain bounded parent/files for owner action,
not a claimed successful finite teardown. If a hard wall-exit guarantee requiring
signals is demanded, **do not admit this signal-free packet**. Do not add unit
RuntimeMax/stop timers that silently turn it into a signal test. Unit lifecycle/
retention properties must be explicitly reviewed, including avoiding inherited
manager timeouts/restarts/GC inside the observation/hold window.

## Exact data, inode, output and side-effect budgets

- Job: exactly one regular `job/public.bin`,4096bytes, one file inode; job dir
  pre-created0700 by trusted controller, exclusive fd-relative O_NOFOLLOW open,
  mode0600, no links. Entire source/dir creation/transfer starts under charged
  controller; first file byte is allocated by child under job64MiB/swap0.
- Controller: one immutable source<=16384bytes (0400 after validation), one
  **preallocated and fully zero-written16384byte receipt.slot BEFORE job launch**,
  no temp+rename/ring/journal expansion. Fixed source+slot<=32768bytes/two files,
  all under controller96MiB/swap0. Slot prefix length4bytes plus frame<=8192bytes
  fits without growth. Maximum3regular files total; base/control/job directories
  add3inodes, total owned inode ceiling6. No symlink, hardlink or extra file allowed.
- Reaper result<=2048bytes includes actual wait status, raw exit/signal and PIDs.
  Controller-only frame:4-byte big-endian header length + canonical JSON<=2048bytes
  + exact4096byte fixture; frame<=8192bytes. Do not publish a pass from exit0 alone.
- Combined own stdout/stderr log budget<=8192bytes, each read<=4096bytes; ordinary
  unit output=null except preopened bounded result pipe, stderr=null. Receiver
  captures<=8192byte frame and<=8192byte diagnostics, returns ACK<=160bytes; total
  local return<=32768bytes including fixed metadata. No whole journal, tee, SSH
  session log or raw output to chat. Harness/bridge source transfer<=16384bytes,
  only one attempt, no hidden shell/source archive, no disk image/store/cache writes.
- Controller service owns fixed slot and bounded pipe even after reaper/job exit;
  it does not depend on job ledger/status-file writes for its own result store.
  Slot loss/full/error is UNKNOWN, not product failure/pass. This tiny normal-exit
  test does NOT establish controller survival under OOM or full scratch.
- Setup/metadata/teardown: at most16 manager requests, serialized, each request
  payload<=32768bytes (source argv accounted), reply<=2048bytes,1s per call within
  common deadline, no auto retry. At most one parent + two transient services;
  runtime-only settings, no global/permanent service/policy or root/operator change.
- SSH/user-manager/journal/audit/coredump/socket/auth activity is an external
  control-plane dependency. Bound direct command/control payload and call count,
  preserve existing opaque authentication, expose no secrets/env/config dumps,
  require existing bounded/disabled service logging and finite transport queues.
  This source does NOT establish an ALL-host-writes or total host-daemon-memory
  bound. If no existing operator-supported one-job control-plane allowance covers
  these effects, keep packet INELIGIBLE, not a request for blanket privileges.

## Parent/reaper and identity evidence (the first missing capability)

The outside controller is **NOT the child's waitpid parent**. The trusted job main
runs immutable `job_reaper`: it records its PID/parent PID, forks ONE child and
observes waitpid(that exact child,WNOHANG). Result contains wait_pid, wait_status,
WIFEXITED/WEXITSTATUS23 or raw signal/UNKNOWN. A shell/systemd-run wrapper exit is
not this wait. Job main is the reaper and exits0 after emitting its bounded result;
manager `ExecMainCode=CLD_EXITED(1), ExecMainStatus=0` describes that REAPER only.
Read manager historical ExecMainPID and require equality to result.reaper_pid;
unsupported/missing semantics fail closed, never infer child23 from main0.

Before work, pin current boot UUID, exact controller/job InvocationIDs, parent/job
ControlGroup paths+inode identities from read-only metadata and exact owned names.
Require job path is a child of this unique parent; re-read boot/invocation/path/
inode/population before collection and cleanup. Only read normal cgroup metadata;
**do not open freeze/kill/procs control handles** under this packet. The manager
is trusted to launch the exact approved reaper source/argv in job unit; no producer
shell can invent commands or raw waits. Job/main/report disagreement =>UNKNOWN.

Read effective cpu.max/period, memory.max/swap.max and pids.max at both children,
parent and ALL ancestors; require exact child/parent ceilings and no tighter
unaccounted shared ancestor/capacity limitation, zero-swap accounting route and
no unrelated members in this unique subtree. Record scalar values plus identity,
not an environment or configuration dump. These fresh checks are preconditions,
not evidence already collected. Source/body/slot receiving must not happen first
in ordinary SSH/tmp and later be moved into a charged scope.

## Ordered proposed transaction — never delete before ACK

1. Fresh named-lane Home window and host/runtime/root/RAM/ancestor checks; validate
   unique names absent and existing route, parent160/controller96/job64 zero-swap
   allocation installed/read back before receiving source or creating files.
   Start trusted controller and keep parent/own identity active through final
   deletion. Validate single pinned source; create fixed slot and fully allocate it.
2. Start exactly one trusted job-reaper main with readonly root/hidden homes,
   NoNewPrivileges, PrivateUsers, ProtectSystem=strict, ProtectHome=tmpfs,
   ProtectControlGroups, readonly/dev/shm, and ONLY this owned job directory writable
   via the reported supported BindPaths/ReadWritePaths combination. Also deny
   network/IPC, inherited auth/control sockets and inherited descriptors except
   bounded result pipe. No shell/Bun/env dumps. Reject unsupported restrictions;
   synthetic trust is not proof of complete hostile-code confinement.
3. Reaper forks child; child writes4096 A bytes and exits23; reaper observes actual
   raw wait, emits bounded result and exits0. Controller validates exact trusted
   reaper result + manager historical PID/main0 semantics and immutable identity;
   observes job cgroup.events populated0 (not just leader exit). If cgroup vanished
   or metadata/reaper wait/EOF cannot be proven, UNKNOWN, retain. Reaper output EOF
   must be complete before a frame can be sealed; no blocking unbounded drain.
4. **Retain public.bin untouched** under bounded parent after job population0;
   record finite parent/ancestors still effective, inode identities and retained
  4096byte file. Read via anchored fd, regular/single-link/size4096, hash exact
   content. Store canonical frame and fixture copy independently in fixed slot.
   Aggregate memory.current may be recorded as diagnostic only: it proves NEITHER
   per-file page attribution nor OOM survival, and no such claim is made.
5. FETCH transaction: receiver obtains ONLY length-bounded fixed slot frame through
   an authenticated finite read-only bridge. It must receive actual transaction
   EOF, check exact frame/header/fixture lengths and hashes and identity fields,
   then derive `ACK <nonce> <frame_length> <frame_sha256>\n` (<=160bytes). ACK binds
   entire canonical frame, including identities, result and fixture, not counts.
   A single --wait --pipe SSH stream's EOF while controller waits for ACK is NOT
   assumed; propose separate FETCH and ACK transactions against the held slot.
6. ACK transaction: bounded authenticated return of that exact ACK plus EOF to the
   same still-held controller/run; controller compares nonce/length/digest to held
   frame. Missing/partial/extra data, transport silence/timeout, stale identity or
   deadline =>UNKNOWN/UNSETTLED, every source/slot/fixture/parent retained for
   owner-only settlement. No automatic re-ACK/retry/cleanup on an uncertain return.
7. ONLY after verified ACK + revalidated boot/invocation/cgroup identities,
   actual wait23 and populated0: owner-side anchored non-following unlink of owned
   public.bin, then receipt.slot and immutable source; remove exactly empty owned
   directories; release runtime parent LAST after no charge-bearing files remain.
   No stopping/signalling populated units, no shared cache/image/other slice, no
   release of a reservation on an unacknowledged return. Final cleanup return
   uncertainty is UNKNOWN; retain local verified evidence and seek owner settlement.

## Remaining narrow engineering/review preconditions

Candidate immutable bodies and pure tests now exist; the tiny unit/transport
bridge is not claimed implemented or exercised. A separate narrow grant must bind
its exact source/argv, host, source digest, nonce, fresh boot/ancestry observations,
capacity window, FETCH/ACK EOF semantics, bounded service effects and parent hold
behavior before any execution. This is not a request to approve an unspecified
helper or perform engineering manually; this writer retains ownership of that
bridge as later scoped source work. If existing unprivileged user facilities do
not establish a required control, return the exact denied operation/errno, never
claim root/global/fleet changes necessary without evidence. K12 remains outside
Home control; no contact, reservation inference or admission action for that lane.

No ALL-path sandbox, source transfer, job OOM/full scratch, inode quota, forced
termination, future capacity or actual frontend acceptance follows from this probe.
The full Bun proposal remains INELIGIBLE with its separate6400/6144/256MiB bounds;
release8000MiB residual, wrapper6000minfree and Cargo8000target cap stay unrelated.
