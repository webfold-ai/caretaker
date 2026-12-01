# Proposed minimum real-host control probe — NOT AUTHORIZED / NOT RUN

Task `prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy`.
This packet requests a future **separate** reviewed tiny synthetic probe, not Bun,
not a production sandbox launch. It targets NEW gaps C2/C3, not a repetition of the
producer's already-reported executable-tmpfs/ProtectHome probe. No commands in this
file were executed. No root/system/global change, image, install or network.

## Approval subject and exact ceiling

Before execution, Home reviews the final short harness source and its SHA256 under
this packet. That harness is not supplied as a live adapter in this branch; do not
turn prose or fake controls into shell commands. The approved subject must include
host/boot ID, operator-approved uid1000 runtime directory, immutable harness digest,
unique128-bit run nonce, start/deadline and named-lane coordination decision. If
exact harness/host/nonce/resource window is missing, **no execution**.

One new uniquely named user slice `frontend112probe-<nonce>.slice`, sibling
controller and synthetic job services, names never reused, all transient/runtime
only. Restrict all operations to the captured boot/invocation/cgroup identities.

| Boundary | Parent | Trusted controller | Synthetic job |
|---|---|---|---|
| CPU quota / period |20% /100ms |10% /100ms |10% /100ms |
| MemoryMax |160MiB |96MiB |64MiB |
| MemorySwapMax |0 |0 |0 |
| TasksMax |24 |12 |12 |
| Lifetime |retained until charges removed |30s common deadline |remaining work budget<=20s |
| Stop |no parent stop while files retained |final8s collection |TERM then<=2s grace then pinned-cgroup force |

Memory includes ALL charged files/cache/kernel, not additional tmpfs capacity.
Existing `/run/user/1000` only; no new mount/image. Job scratch<=8KiB payload/two
files, controller preallocated fixed receipt<=16KiB/two files, combined files<=4,
stdout/stderr<=8KiB aggregate with one4KiB buffer, local returned receipt<=32KiB.
No journal/tee/SSH raw stream; StandardOutput/StandardError=null except explicitly
bounded inherited control pipe. Restart=no, LimitCORE=0, KillMode=control-group;
job OOMPolicy=kill, effective memory.oom.group=1; controller must not share OOM group.
No application/source/package data, dependencies or environment dumps.

Synthetic job security properties use the previously supported combination:
PrivateUsers=yes, NoNewPrivileges=yes, ProtectSystem=strict, ProtectHome=tmpfs,
ProtectControlGroups=yes, ReadOnlyPaths=/dev/shm, only its uniquely owned scratch
BindPaths/ReadWritePaths. Also PrivateNetwork=yes, PrivateIPC=yes and
RestrictAddressFamilies=none for this NO-NETWORK probe. Reject unsupported properties.
Do not bind the runtime parent/control store. Close all inherited descriptors except
bounded stdin/stdout/stderr; no user-manager bus or SSH-agent/session inheritance.
This limited synthetic job does NOT certify hostile-code filesystem/IPC confinement.

## Exact proposed synthetic sequence

All receiving/creation starts only after controller/job cgroup effective limits and
finite zero-swap ancestors are checked, and monotonic start is fixed. Public input
is a single nonce plus fixed mode field, <=128bytes; no archive or shell strings.
The harness has a static action list, not an arbitrary command API.

1. Controller creates only `frontend112probe-<nonce>-control/receipt.slot` under
   the approved runtime directory, exclusive,0700 directory/0600 file, no links;
   slot is preallocated16384bytes before job work. Record parent properties and
   actual ancestor limits (allowlisted scalar fields only). Cap every control call
   at1s,<=1KiB output; at most16 calls. Before a timed-out mutation, mark UNKNOWN
   and do not retry; silence does not prove rollback or exit.
2. First job body (fixed stdlib Python, no shell/package/download) exclusively
   creates `frontend112probe-<nonce>-job/public.bin`, writes exactly4096bytes of
   `0x41`, closes it, emits exactly `{"probe":"exit","raw":23}` plus newline to
   bounded pipe, and exits23. No directory enumeration outside owned scratch.
   Controller observes ACTUAL wait23 and population0; user manager status alone
   must not fabricate the wait. Retain job file while recording its charged
   cgroup/parent memory.current and active state for2s; verify finite zero-swap
   parent still applies after job exit. Do not claim those scalar reads identify
   every page: report ambiguity if charge/lifetime cannot be established.
3. Remove that proven-idle job's4096byte file via anchored non-following handles,
   keep parent/control slot. Second synthetic job, fresh immutable identity, only
   opens a bounded pipe and blocks in a deadline<=5s wait; it has no write paths
   except its new empty owned job directory. Controller pins this job's cgroup
   directory handle, records boot/invocation/cgroup inode and checks ability to
   open relevant freeze/kill control files without writing. If not delegated,
   stop this stage with the precise errno/property; **no systemctl-name-kill
   fallback** and no new privilege. Its own configured finite runtime may end it;
   collect its actual wait and population, or UNKNOWN/UNSETTLED if not provable.
4. Only if the separately reviewed harness already implements stable membership
   and pidfd-backed scoped TERM, exercise that operation on job2, bounded2s grace,
   then pinned cgroup.kill if necessary. Verify actual wait signal separately from
   requested action and wait for population0. A command success is not exit proof.
   If the primitive is not yet implemented/approved, explicitly report C3 UNPROVED
   and omit this action; that is an incomplete probe, not a passing live-control
   test. No signal touches a PID/name outside the pinned job identity.
5. Include exit23, job2 raw wait, controller reason, identities, parent properties,
   limits, monotonic elapsed, file bytes/count, control-call count and final
   population in fixed receipt. Unknown fields are null/UNKNOWN. Return only the
   <=16KiB receipt plus<=8KiB public diagnostics, bounded local capture<=32KiB;
   require exact receipt SHA256 acknowledgement. If any status/transport is
   partial, retain all owned files/parent and report UNKNOWN.
6. Only after both populations0, settled actual waits and receipt acknowledgement:
   unlink each owned idle job scratch without following links, then control slot,
   then release/revert ONLY this parent's unique runtime properties. Confirm no
   shared cache/image or foreign sentinel was touched. Parent remains finite and
   zero-swap until the last charged file is removed. At common30s if uncertain,
   UNSETTLED, no slot handoff/deletion/automatic rerun.

The harness must fit this packet before approval; this file does not authorize
engineering around an unsupported operation at runtime. The substage refusal in
step4 is deliberate: checking an fd can open is not proof that TERM is safe.

## What success would and would not establish

At most: exact current-host limits, actual tiny wait, retained-parent charge
behavior, independent fixed receipt on a synthetic exit, and the specific
implemented identity-bound termination primitive. No extrapolation to Bun RAM,
future capacity, job OOM/full tmpfs, all write/IPC paths, package network, global
journal/audit/SSH effects or future invocation safety. Separate exact tiny OOM,
full-scratch and namespace-escape probes would still be required before a live
adapter could claim those properties. Their new bytes/time/actions require
separate review; they are not silently included here.

## Operator dependencies (not routine engineering assigned to owner)

Home/operator confirms a current short named-lane window, host/runtime/root/RAM
and ancestor headroom, existing user delegation, bounded manager/audit/SSH/coredump
policy and ability to retain the parent after controller loss. Engineer supplies
and reviews the exact bounded harness; owner need only approve the finite packet,
not write it. No root action is currently demonstrated necessary. If direct
control/retention is denied, return exact denied path/operation/errno and request
one scoped grant separately—never install a daemon or ask for broad sudo.
