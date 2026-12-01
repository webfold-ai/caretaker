"""One-job, source-review-only supervisor model. No operating-system control backend.

All control effects below occur exclusively in FakeControl's finite in-memory world.
They are NOT systemd/cgroup evidence. See README.md and review.md for live blockers.
"""
from dataclasses import dataclass
import hashlib
import io
import json
import math
from pathlib import PurePosixPath
import re
import tarfile

from receipt_protocol import Artifact, Receiver

MIB = 1024**2
HEADER_MAX = 128 * 1024
SOURCE_MAX = 16 * MIB
FILES_MAX = 700
INODES_MAX = 8401  # <=700 files * (<=11 ancestors + file), plus source root
PATH_MAX = 240
DEPTH_MAX = 12
CHUNK_MAX = 65536
LOG_MAX = 64 * MIB
TAIL_MAX = 256 * 1024
STATUS_MAX = MIB
CONTROL_MAX = 16 * MIB
RETURN_MAX = 81 * MIB
PHASES = ("version", "install", "format", "test", "check", "lint", "build")
TASK = "prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy"


class Refused(ValueError):
    """Bound, provenance, identity or ordering check failed."""


class CapabilityBlocked(RuntimeError):
    """No live backend exists; a fake result cannot authorize one."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def safe_path(name):
    require(type(name) is str, "path type")
    require(0 < len(name.encode("utf-8")) <= PATH_MAX, "path length")
    require(all(ord(c) >= 32 and ord(c) != 127 for c in name), "control character")
    p = PurePosixPath(name)
    require(not p.is_absolute() and str(p) == name and "\\" not in name,
            "noncanonical path")
    require(len(p.parts) <= DEPTH_MAX and all(x not in {".", ".."} for x in p.parts)
            and name != ".", "path traversal/depth")
    lower = name.lower()
    # Match the house floor, not just suffixes. These are strings, never accessed paths.
    forbidden = (".env", ".pem", ".key", ".p12", ".pfx", "credentials",
                 "secrets", ".ssh", ".aws", ".gnupg", ".git", ".claude",
                 ".agents", ".config/opencode")
    require(not any(x in lower for x in forbidden), "protected path class")
    return name


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


@dataclass(frozen=True)
class ApprovedSource:
    """Out-of-band producer/owner approval, never derived from the received header."""
    revision: str
    tar_sha256: str
    paths: tuple

    def validate(self):
        require(type(self.revision) is str and
                re.fullmatch(r"[a-f0-9]{40}", self.revision), "revision")
        require(type(self.tar_sha256) is str and
                re.fullmatch(r"[a-f0-9]{64}", self.tar_sha256), "digest")
        require(type(self.paths) is tuple and 0 < len(self.paths) <= FILES_MAX,
                "positive manifest count")
        for path in self.paths:
            safe_path(path)
        require(len(set(self.paths)) == len(self.paths), "duplicate manifest path")
        # Refuse file/directory prefix collisions before any extraction.
        names = set(self.paths)
        for path in self.paths:
            require(not any(str(p) in names for p in PurePosixPath(path).parents
                            if str(p) != "."), "file prefix collision")


@dataclass(frozen=True)
class FilePlan:
    name: str
    data: bytes
    executable: bool


def validate_transfer(header, archive_bytes, approved):
    """Bounded in-memory MOCK staging plan; does NOT transfer/extract/write files.

    A future receiver must run inside the charged job before reading even the header.
    No extraction API is exported: this validation is not a confinement certificate.
    """
    approved.validate()
    require(type(header) is bytes and len(header) <= HEADER_MAX and
            header.endswith(b"\n") and b"\n" not in header[:-1], "header bound/frame")
    require(type(archive_bytes) is bytes and 0 < len(archive_bytes) <= SOURCE_MAX,
            "archive bound")
    try:
        value = json.loads(header, object_pairs_hook=unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Refused("invalid source header") from exc
    require(type(value) is dict and set(value) == {"revision", "paths", "tar_sha256"},
            "source header fields")
    require(value == {"revision": approved.revision, "paths": list(approved.paths),
                      "tar_sha256": approved.tar_sha256}, "unapproved source")
    require(hashlib.sha256(archive_bytes).hexdigest() == approved.tar_sha256,
            "archive digest")
    seen, dirs, files = set(), set(), []
    expanded = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
            for member in archive:
                require(len(files) < FILES_MAX, "archive file count")
                safe_path(member.name)
                require(member.type in {tarfile.REGTYPE, tarfile.AREGTYPE} and
                        not member.linkname and not member.pax_headers and
                        not member.issparse(), "non-regular/extended tar member")
                require(member.name in approved.paths and member.name not in seen,
                        "unlisted/duplicate tar member")
                require(0 <= member.size <= SOURCE_MAX - expanded,
                        "archive expansion")
                seen.add(member.name)
                expanded += member.size
                dirs.update(str(p) for p in PurePosixPath(member.name).parents
                            if str(p) != ".")
                require(len(dirs) + len(seen) + 1 <= INODES_MAX, "inode count")
                stream = archive.extractfile(member)
                require(stream is not None, "missing file data")
                with stream:
                    data = stream.read(member.size + 1)
                require(len(data) == member.size, "short/oversize member")
                files.append(FilePlan(member.name, data, bool(member.mode & 0o111)))
    except (tarfile.TarError, OSError, EOFError, UnicodeError) as exc:
        raise Refused("invalid uncompressed tar") from exc
    require(seen == set(approved.paths), "missing approved files")
    return tuple(files)


@dataclass(frozen=True)
class Limits:
    memory_mib: int
    cpu_quota: int
    tasks: int
    swap: int = 0
    period: int = 100000


PARENT = Limits(6400, 200000, 288)
JOB = Limits(6144, 190000, 256)
CONTROLLER = Limits(256, 10000, 32)


@dataclass(frozen=True)
class Identity:
    run: str
    boot: str
    invocation: str
    cgroup_inode: int

    def validate(self):
        require(all(type(x) is str and re.fullmatch(r"[a-f0-9]{32}", x)
                    for x in (self.run, self.boot, self.invocation)), "immutable identity")
        require(type(self.cgroup_inode) is int and self.cgroup_inode > 0,
                "cgroup identity")


@dataclass(frozen=True)
class RawWait:
    """Actual wait observations in the fake world, never synthesized from a reason."""
    exit_code: int | None = None
    signal: int | None = None

    def validate(self):
        require((self.exit_code is None) != (self.signal is None), "one wait outcome")
        if self.exit_code is not None:
            require(type(self.exit_code) is int and 0 <= self.exit_code <= 255,
                    "raw exit")
        if self.signal is not None:
            require(type(self.signal) is int and 1 <= self.signal <= 64, "raw signal")


class FakeControl:
    """Finite, single-threaded FAKE atomic identity+action oracle, not a transport.

    A real backend would need to establish these postconditions without a lookup/kill
    race. In particular systemctl kill NAME after show NAME is not an implementation.
    The foreign sentinel deliberately never participates in any operation.
    """
    def __init__(self, identity):
        identity.validate()
        self.identity = identity
        self.known = True
        self.populated = 1
        self.raw_wait = None
        self.parent_held = True
        self.job_scratch = True
        self.control_scratch = True
        self.actions = []
        self.foreign_sentinel = b"untouched foreign lane"
        self.parent_limits, self.job_limits, self.controller_limits = PARENT, JOB, CONTROLLER

    def observe(self, identity):
        require(self.known and self.identity == identity, "unknown/reused identity")
        require(self.parent_held, "parent reservation lost")
        require((self.parent_limits, self.job_limits, self.controller_limits) ==
                (PARENT, JOB, CONTROLLER), "effective limit mismatch")
        require(type(self.populated) is int and self.populated in (0, 1), "population")
        return self.populated, self.raw_wait

    def effect(self, identity, action):
        self.observe(identity)  # atomic only in this in-memory fake
        require(len(self.actions) < 8, "control operation budget")
        self.actions.append(action)
        if action == "unlink_owned_idle_job":
            require(self.populated == 0, "busy job scratch")
            self.job_scratch = False
        elif action == "unlink_owned_control":
            require(not self.job_scratch, "job charge retained")
            self.control_scratch = False
        elif action == "release_owned_parent":
            require(not self.job_scratch and not self.control_scratch and
                    self.populated == 0, "charge-bearing file retained")
            self.parent_held = False
        else:
            require(action in {"TERM", "KILL"}, "unknown fake action")
        # A signal request deliberately does not establish exit/population=0.


class Supervisor:
    """Bounded one-shot decision kernel, only usable with the exact fake oracle."""
    def __init__(self, control, identity, start=0.0, mode="gates"):
        require(type(control) is FakeControl, "only MOCK controls supported")
        identity.validate()
        require(type(start) in (int, float) and math.isfinite(start) and start >= 0,
                "monotonic start")
        require(mode in {"format", "gates"}, "trial mode")
        self.control, self.identity, self.mode = control, identity, mode
        self.start = self.last = start
        self.work_stop, self.kill_at, self.deadline = start + 1140, start + 1150, start + 1200
        self.state = "STAGING"
        self.reason = None
        self.term_sent = self.kill_sent = False
        self.raw_wait = None
        self.phases = {}
        self.active_phase = None
        self.phase_order = (("version", "install", "format") if mode == "format" else
                            ("version", "install", "test", "check", "lint", "build"))
        self.log_bytes = 0
        self.log_digest = hashlib.sha256()
        self.output_closed = False
        self.source_bytes = 0
        self.source_digest = hashlib.sha256()
        self.source_closed = False
        self.return_manifest = None
        self.tail = b""
        self.logs_complete = True
        self.receipt_collected = False
        self.exported_receipt = None
        self.source_return = 0
        self.return_bytes = 0
        self.oom_events = 0
        self.control.observe(identity)

    def _time(self, now):
        require(type(now) in (int, float) and math.isfinite(now) and now >= self.last,
                "monotonic clock regression/invalid")
        self.last = now

    def _observe(self):
        try:
            return self.control.observe(self.identity)
        except Refused:
            self.state = "UNKNOWN"
            self.reason = self.reason or "control_identity_or_transport_lost"
            return None

    def tick(self, now):
        require(self.state != "RELEASED", "one shot already released")
        self._time(now)
        if self.state in {"UNKNOWN", "UNSETTLED"}:
            return  # no autonomous recovery, effects or handoff
        observed = self._observe()
        if observed is None:
            return
        population, wait = observed
        if now >= self.deadline:
            self.state = "UNSETTLED"
            self.reason = self.reason or "deadline_collection_or_exit_unsettled"
            return
        if population == 0:
            if wait is None:
                self.state = "UNSETTLED"
                self.reason = self.reason or "missing_actual_wait"
                return
            wait.validate()
            self.raw_wait = wait
            self.state = ("COLLECTED" if self.receipt_collected else
                          "EXPORTING" if self.exported_receipt is not None else "IDLE")
            self.reason = self.reason or ("job_exit_nonzero" if wait != RawWait(exit_code=0)
                                         else "job_exited")
            return
        if self.state in {"IDLE", "EXPORTING", "COLLECTED"}:
            self.state = "UNKNOWN"
            self.reason = "population_changed_after_idle"
            return
        if now >= self.work_stop:
            self.reason = self.reason or "deadline"
        if self.reason is not None:
            self.state = "STOPPING"
            if now >= self.kill_at:
                self._signal("KILL")
            elif not self.term_sent:
                self._signal("TERM")

    def _signal(self, kind):
        if kind == "KILL" and self.kill_sent:
            return
        try:
            self.control.effect(self.identity, kind)
            if kind == "TERM":
                self.term_sent = True
            else:
                self.kill_sent = True
        except Refused:
            self.state = "UNKNOWN"

    def start_job(self, now):
        self.tick(now)
        require(self.state == "STAGING" and now < self.work_stop, "work not admitted")
        self.state = "RUNNING"
        return self.work_stop - now  # child runtime is remaining budget, NOT 1140 anew

    def stop(self, now, reason):
        require(reason in {"output_limit", "scratch_full", "oom", "pids_limit",
                           "phase_nonzero", "source_rejected"}, "stop reason")
        require(self.state in {"STAGING", "RUNNING", "STOPPING"}, "not working")
        self._time(now)
        self.reason = self.reason or reason
        # Earlier failures get at most ten seconds too; never extend common kill time.
        self.kill_at = min(self.kill_at, now + 10)
        if reason == "oom":
            self.oom_events += 1
        self.tick(now)

    def output(self, now, chunk):
        require(self.state in {"STAGING", "RUNNING", "STOPPING", "IDLE"} and
                not self.output_closed, "not capturing")
        require(type(chunk) is bytes and len(chunk) <= CHUNK_MAX, "bounded read buffer")
        self.tick(now)
        require(self.state in {"STAGING", "RUNNING", "STOPPING", "IDLE"}, "control uncertain")
        remaining = LOG_MAX - self.log_bytes
        keep = chunk[:remaining]
        self.log_bytes += len(keep)
        self.log_digest.update(keep)
        self.tail = (self.tail + keep)[-TAIL_MAX:]
        if len(keep) != len(chunk):
            self.logs_complete = False
            self.stop(now, "output_limit")
        # Full logs are NOT kept in controller memory. A live charged sink is missing.
        return keep

    def output_eof(self, now):
        self.tick(now)
        require(self.state == "IDLE" and not self.output_closed, "job output EOF state")
        self.output_closed = True

    def source_output(self, now, chunk, eof=False):
        self.tick(now)
        require(self.state == "IDLE" and not self.source_closed and type(chunk) is bytes
                and len(chunk) <= CHUNK_MAX and type(eof) is bool, "source stream state")
        require(self.source_bytes + len(chunk) <= 17 * MIB, "source return bound")
        self.source_bytes += len(chunk)
        self.source_digest.update(chunk)
        self.source_closed = eof

    def phase_start(self, now, phase):
        self.tick(now)
        require(self.state == "RUNNING" and self.active_phase is None and
                len(self.phases) < len(self.phase_order) and
                phase == self.phase_order[len(self.phases)] and now < self.work_stop,
                "phase ordering/concurrency/deadline")
        self.active_phase = phase

    def phase_wait(self, now, phase, wait):
        self._time(now)
        require(self.state in {"RUNNING", "STOPPING"} and phase == self.active_phase
                and phase not in self.phases, "phase count/name/state/replay")
        require(type(wait) is RawWait, "raw phase wait type")
        wait.validate()
        self.phases[phase] = wait
        self.active_phase = None
        if wait != RawWait(exit_code=0):
            self.stop(now, "phase_nonzero")  # fail-fast, preserve raw125 as125

    def receipt(self):
        phases = {name: {"exit_code": wait.exit_code, "signal": wait.signal}
                  for name, wait in self.phases.items()}
        required = ({"version", "install", "format"} if self.mode == "format" else
                    {"version", "install", "test", "check", "lint", "build"})
        complete = (self.state in {"COLLECTED", "RELEASED"} and self.receipt_collected and
                    self.raw_wait is not None and self.logs_complete and self.output_closed and
                    set(self.phases) == required and
                    (self.mode != "format" or (self.source_closed and self.source_bytes > 0)))
        phase_states = {name: ("RUNNING" if name == self.active_phase else
                              "NOT_ATTEMPTED" if name not in self.phases else
                              "PASSED" if self.phases[name] == RawWait(exit_code=0) else "FAILED")
                        for name in self.phase_order}
        passed = complete and self.raw_wait == RawWait(exit_code=0) and all(
            x == RawWait(exit_code=0) for x in self.phases.values()) and self.reason == "job_exited"
        raw = None if self.raw_wait is None else {
            "exit_code": self.raw_wait.exit_code, "signal": self.raw_wait.signal}
        value = {"evidence": "MOCK_ONLY", "operately_task": TASK, "run": self.identity.run,
                 "boot": self.identity.boot, "invocation": self.identity.invocation,
                 "cgroup_inode": self.identity.cgroup_inode, "state": self.state,
                 "controller_reason": self.reason, "raw_job_wait": raw,
                 "raw_phase_waits": phases, "phase_states": phase_states,
                 "log_bytes": self.log_bytes,
                 "logs_complete": self.logs_complete, "job_output_eof": self.output_closed,
                 "receiver_verified": self.receipt_collected, "evidence_complete": complete,
                 "mock_passed": passed, "oom_events": self.oom_events,
                 "start_monotonic": self.start, "last_monotonic": self.last,
                 "work_stop_monotonic": self.work_stop, "deadline_monotonic": self.deadline,
                 "parent_retained": self.control.parent_held,
                 "metrics": "UNMEASURED: no live backend"}
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        require(len(encoded) <= STATUS_MAX, "receipt bound")
        return encoded

    def prepare_collection(self, now, artifacts):
        self.tick(now)
        require(self.state == "IDLE" and self.output_closed,
                "collection requires actual wait, empty cgroup and output EOF")
        require(type(artifacts) is tuple and 1 <= len(artifacts) <= 2,
                "artifact manifest, not counts")
        for spec in artifacts:
            require(type(spec) is Artifact, "artifact type")
            spec.validate()
        require(artifacts[0].name == "job.log" and
                len({x.name for x in artifacts}) == len(artifacts), "artifact order/unique")
        log = artifacts[0]
        require(log.length <= self.log_bytes, "collected log bound")
        if log.length == self.log_bytes:
            require(log.sha256 == self.log_digest.hexdigest(), "log origin digest")
        else:
            self.logs_complete = False
        if self.source_bytes or self.source_closed:
            require(self.source_closed and len(artifacts) == 2 and
                    artifacts[1] == Artifact("source.tar", "source", self.source_bytes,
                                             self.source_digest.hexdigest()), "source origin")
        else:
            require(len(artifacts) == 1, "undeclared source bytes")
        receipt = self.receipt()  # exported receipt NEVER reports success before ACK
        self.return_bytes = sum(x.length for x in artifacts) + len(receipt)
        require(self.return_bytes <= RETURN_MAX, "local return bound")
        self.return_manifest = artifacts
        self.source_return = self.source_bytes
        self.exported_receipt = receipt
        self.state = "EXPORTING"
        return receipt

    def acknowledge_collection(self, now, receiver):
        self.tick(now)
        require(self.state == "EXPORTING" and self.exported_receipt is not None,
                "no complete exported receipt")
        require(type(receiver) is Receiver and
                receiver.matches(self.return_manifest, self.exported_receipt),
                "receiver must verify every length/digest, frame EOF and transport EOF")
        self.receipt_collected = True
        self.state = "COLLECTED"

    def cleanup(self, now):
        self.tick(now)
        require(self.state == "COLLECTED" and self.receipt_collected, "cleanup ordering")
        try:
            self.control.effect(self.identity, "unlink_owned_idle_job")
            self.control.effect(self.identity, "unlink_owned_control")
            self.control.effect(self.identity, "release_owned_parent")
        except Refused:
            self.state = "UNKNOWN"
            return
        self.state = "RELEASED"


def live_launch():
    raise CapabilityBlocked(
        "NO LIVE ADAPTER: charged receiver/extractor, no-escape sandbox, atomic immutable "
        "identity termination, bounded independent receipt storage and external service "
        "accounting have not been established; review probe-packet.md, never launch Bun")


if __name__ == "__main__":
    # Intentionally no --force, approval boolean, shell command or alternate live path.
    try:
        live_launch()
    except CapabilityBlocked as error:
        print(str(error))
        raise SystemExit(125)
