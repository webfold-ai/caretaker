# item112-phase-plan/0.1 — proposed interface, SOURCE ONLY

Operately `prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy`.
This reconciles Home's shared interface proposal and the original producer's v2
proposal, NOT an accepted/deployed wire API. Producer owns bootstrap/job/capture;
this writer owns controller/wire contracts. Neither rewrites the other's source.
The current supervisor remains FakeControl-only; no frontend adapter is added.

## Trusted subject and declarative phases

Future trusted control input pins schema, complete source revision, exact
producer-script hashes, manifest digest, mode and ordered phase plan digest before
job input. A sender's own revision/digest is not approval. Plan phases are
`id`, exact `argv`, allowlisted minimal `env`, anchored `cwd`, immutable input
references and declared byte/file/inode/CPU/RAM/time/network requirements. These
are compared with the approved plan, never interpreted as new execution authority.
Source/tool fetch and extraction must each be explicit captured phases from their
FIRST operation, followed by version/install and format OR gates. Phase IDs/argv
must be agreed against producer v2 before implementing serialization. The current
seven-name fake sequence does NOT claim to implement those added phases.

FIRST FAILURE STOP: raw nonzero or signal terminates phase admission; all later
application phases are NOT_ATTEMPTED, not passed. Bounded receipt/retention handling
may continue independently. FORMAT and GATES remain separate admissions with
returned/pinned corrected source between them. No test skip, omitted unsupported
flag, uncaptured shell launcher or optimistic download/write-budget claim.

## Actual result authority

Controller or a precisely identified trusted reaper owns launch/actual wait;
producer's helper/ledger/status assertion is not wait authority. Record attempted
phase ID+immutable command/input references, actual exit code OR signal OR UNKNOWN,
output identity/length/digest/EOF and separate `controller_reason`. Genuine raw125
stays125; frozen capture maps ordinary nonzero to wrapper1 and its own output cap
to wrapper125 when its writes succeed. Never fabricate child125/137 from an output
limit/OOM/transport reason. Main/leader wait does not prove empty descendants.

The proposed narrow probe's actual direct parent is `job_reaper`, whose
waitpid(child) observes23; trusted manager main0 belongs to that reaper. Controller
must correlate reaper PID/result with immutable manager invocation/ExecMainPID and
separate cgroup populated0. This does not yet solve real frontend phase launch/
wait, descendant lifecycle or immutable signalling authority.

## Proposed return/ACK serialization

Current pure mock: ordered manifest of `Artifact(name, kind, length, sha256)`,
positive names `job.log` and optional `source.tar`; logs<=63MiB selected,
source<=17MiB, independent receipt<=1MiB, aggregate<=81MiB. Sender computes actual
output digests; receiver incrementally checks actual bytes, exact lengths/digests,
ordered per-artifact EOF, receipt bytes/digest/EOF and transport EOF. Only then
controller accepts that verified manifest+receipt and permits mock success or
owner cleanup. Missing output/job EOF/partial ACK stays held, not passed. FORMAT
requires nonempty returned source. This is a strengthened MOCK API, not the future
multi-phase frontend transport or claim of safe source tar collection.

Narrow probe uses a separate fixed canonical frame documented in probe-packet:
header length4bytes, canonical JSON<=2048, exact4096A fixture, total<=8192; ACK
`ACK <nonce> <frame_length> <frame_sha256>\n` <=160bytes, after actual transaction
EOF. Both original fixture and independently bounded slot remain held until
verified ACK, empty job scope and same immutable identity; uncertain return is
owner-only settlement. No automatic retry/delete/release on silence.

Receiver length/digest/EOF verification is integrity, NOT proof of charged
allocation, transport authentication, page attribution, OOM survival or scope
identity. Those remain explicit live bridge/probe capabilities. Existing
--wait/--pipe SSH behavior cannot be assumed to provide EOF while awaiting ACK;
separate finite FETCH/ACK transactions against a retained slot are now supplied as
v0.3 tiny fixed-source adapter code, not established LIVE frontend compatibility.
Route concrete serialization/lifetime disagreements through Home before expansion.

## Producer v2 boundary (reported, unreviewed; not a tiny dependency)

Home reports new source/0.2 exact per-file mode/size/hash and phase-plan/0.1 with
explicit source/bun-fetch/bun-extract phases. These align directionally, but old
model HEADER_MAX128KiB differs from reported v2's256KiB and its seven-name fake
phase sequence is not a v2 adapter. Neither change is silently accepted, and
sender-supplied manifest/plan/scripts remain non-authoritative without out-of-band
pins. P5/P6 write/control/network/download/installation enforcement remains
INELIGIBLE for the full frontend. No new producer input was opened, edited,
rehashed or executed in this task. GUI's claimed hash/test checks are reported
provenance only, not Home/this worker verification; consumer_fenced dispatch send
is not successful delivery. The trusted tiny source has no producer dependency.
