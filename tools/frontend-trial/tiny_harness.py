"""Immutable candidate bodies for the ONE offline exit23 probe, NOT authorized.

Default entry refuses. No systemd/SSH launch, control-file open or signal backend.
job_reaper() contains real fork/wait code: tests MUST use fake APIs, never os.
The exact proposed manager/transport integration is in probe-packet.md.
"""
import hashlib
import json
import os
import stat
import math
import re

NONCE = "c4a112e419c541f3a8b8469042e6d923"
HOST = "ctown-admin@10.0.63.10"
BASE = "/run/user/1000/frontend112p" + NONCE
FIXTURE = b"A" * 4096
FIXTURE_SHA256 = hashlib.sha256(FIXTURE).hexdigest()
SLOT_SIZE = 16384
FRAME_MAX = 8192
JOB_WORK_SECONDS = 20
CLOSE_START_SECONDS = 22
OVERALL_SECONDS = 30


class ProbeBlocked(RuntimeError):
    pass


def demand(ok, message):
    if not ok:
        raise ProbeBlocked(message)


def child_body(api, job_dir_fd):
    """Only public.bin, exclusive/no-follow; no inherited output/log/IPC writes."""
    fd = None
    try:
        fd = api.open("public.bin", api.O_WRONLY | api.O_CREAT | api.O_EXCL |
                      api.O_NOFOLLOW | api.O_CLOEXEC, 0o600, dir_fd=job_dir_fd)
        offset = 0
        for _ in range(8):
            count = api.write(fd, FIXTURE[offset:])
            demand(type(count) is int and 0 < count <= len(FIXTURE) - offset, "short write")
            offset += count
            if offset == len(FIXTURE):
                return 23
        return 24
    except (OSError, ProbeBlocked):
        return 24
    finally:
        if fd is not None:
            api.close(fd)


def job_reaper(api, clock, pause, job_dir_fd, start):
    """Real wait authority is this job reaper, NOT the outside controller.

    job service main=reaper; its forked child writes/exits23. Main returns a
    bounded structured result then exits0. Manager ExecMainStatus0 therefore is
    NOT child23. A missing direct wait stays UNKNOWN, no wait/signal invention.
    No kill, timeout-kill, pidfd, cgroup control-file or network operation exists.
    """
    demand(clock() < start + JOB_WORK_SECONDS, "job work budget already expired")
    reaper_pid, reaper_parent = api.getpid(), api.getppid()
    child = api.fork()
    if child == 0:
        api._exit(child_body(api, job_dir_fd))
        raise ProbeBlocked("_exit returned")
    demand(child > 0, "fork failed")
    result = {"schema": "frontend112-exit23/1", "nonce": NONCE,
              "reaper_pid": reaper_pid, "reaper_parent_pid": reaper_parent,
              "child_pid": child, "wait_pid": None, "wait_status": None,
              "raw_exit": None, "raw_signal": None, "state": "UNKNOWN"}
    for _ in range(401):  # bounded polls, never signals a late child
        waited, status = api.waitpid(child, api.WNOHANG)
        if waited:
            demand(waited == child, "foreign wait result")
            result.update(wait_pid=waited, wait_status=status, state="WAIT_OBSERVED")
            if api.WIFEXITED(status):
                result["raw_exit"] = api.WEXITSTATUS(status)
            elif api.WIFSIGNALED(status):
                result["raw_signal"] = api.WTERMSIG(status)
            else:
                result["state"] = "UNKNOWN"
            return result
        if clock() >= start + JOB_WORK_SECONDS:
            return result
        pause(0.05)
    return result


def result_bytes(result):
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    demand(len(encoded) <= 2048, "result bound")
    return encoded


def validate_result(result):
    demand(type(result) is dict and set(result) == {
        "schema", "nonce", "reaper_pid", "reaper_parent_pid", "child_pid", "wait_pid",
        "wait_status", "raw_exit", "raw_signal", "state"}, "result shape")
    demand(result["schema"] == "frontend112-exit23/1" and result["nonce"] == NONCE,
           "result identity")
    demand(all(type(result[k]) is int and result[k] > 0 for k in
               ("reaper_pid", "reaper_parent_pid", "child_pid", "wait_pid")), "PID metadata")
    demand(result["reaper_pid"] != result["child_pid"] and
           result["wait_pid"] == result["child_pid"], "direct parent/reaped child")
    status = result["wait_status"]
    demand(type(status) is int and os.WIFEXITED(status) and os.WEXITSTATUS(status) == 23
           and result["raw_exit"] == 23 and result["raw_signal"] is None
           and result["state"] == "WAIT_OBSERVED", "actual raw23 required")


def make_frame(result, fixture, metadata):
    validate_result(result)
    demand(type(fixture) is bytes and len(fixture) == 4096 and
           hashlib.sha256(fixture).hexdigest() == FIXTURE_SHA256, "fixture digest")
    # Metadata is allowlisted scalar evidence, never an environment/config dump.
    required = {"boot_id", "controller_invocation", "job_invocation", "parent_cgroup",
                "job_cgroup", "parent_inode", "job_inode", "parent_retained",
                "job_populated", "manager_main_code", "manager_main_status", "manager_exec_main_pid",
                "start_monotonic", "observed_monotonic", "ancestor_check"}
    demand(type(metadata) is dict and set(metadata) == required, "metadata fields")
    demand(all(type(v) in (str, int, float, bool) for v in metadata.values()), "metadata scalar")
    demand(type(metadata["boot_id"]) is str and re.fullmatch(
        r"[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}", metadata["boot_id"]), "boot identity")
    demand(all(type(metadata[k]) is str and re.fullmatch(r"[a-f0-9]{32}", metadata[k])
               for k in ("controller_invocation", "job_invocation")), "invocation identity")
    demand(type(metadata["parent_cgroup"]) is str and
           metadata["parent_cgroup"].endswith("/frontend112p" + NONCE + ".slice") and
           metadata["job_cgroup"] == metadata["parent_cgroup"] + "/frontend112p" + NONCE +
           "job.service", "owned cgroup ancestry")
    demand(all(type(metadata[k]) is int and metadata[k] > 0 for k in
               ("parent_inode", "job_inode")) and metadata["parent_inode"] != metadata["job_inode"],
           "cgroup inode identity")
    demand(all(type(metadata[k]) in (int, float) and math.isfinite(metadata[k]) for k in
               ("start_monotonic", "observed_monotonic")) and
           metadata["observed_monotonic"] >= metadata["start_monotonic"], "clock identity")
    demand(metadata["parent_retained"] is True and type(metadata["job_populated"]) is int and
           metadata["job_populated"] == 0 and
           type(metadata["manager_main_code"]) is int and metadata["manager_main_code"] == 1 and
           type(metadata["manager_main_status"]) is int and metadata["manager_main_status"] == 0 and
           type(metadata["manager_exec_main_pid"]) is int and
           metadata["manager_exec_main_pid"] == result["reaper_pid"] and
           metadata["ancestor_check"] == "EXACT_LIMITS_OBSERVED", "manager/limits/population")
    demand(metadata["observed_monotonic"] < metadata["start_monotonic"] + CLOSE_START_SECONDS,
           "collection window")
    header = result_bytes({"result": result, "metadata": metadata,
                           "fixture_length": 4096, "fixture_sha256": FIXTURE_SHA256,
                           "evidence": "PROPOSED_PROBE_NOT_OOM_OR_ATTRIBUTION_PROOF"})
    frame = len(header).to_bytes(4, "big") + header + fixture
    demand(len(frame) <= FRAME_MAX, "frame bound")
    return frame


def verify_frame(frame, eof):
    """Receiver verifies exact framing, content digests and actual transport EOF."""
    demand(type(frame) is bytes and 4 <= len(frame) <= FRAME_MAX and eof is True,
           "bounded frame and EOF required")
    size = int.from_bytes(frame[:4], "big")
    demand(0 < size <= 2048 and len(frame) == 4 + size + 4096, "frame lengths/trailing data")
    header = json.loads(frame[4:4 + size])
    demand(type(header) is dict and set(header) == {
        "result", "metadata", "fixture_length", "fixture_sha256", "evidence"}, "header fields")
    demand(header["fixture_length"] == 4096 and header["fixture_sha256"] == FIXTURE_SHA256,
           "approved fixture metadata")
    demand(make_frame(header["result"], frame[4 + size:], header["metadata"]) == frame,
           "canonical header/content verification")
    return ("ACK " + NONCE + " " + str(len(frame)) + " " + hashlib.sha256(frame).hexdigest()
            + "\n").encode()


def ack_matches(frame, ack, eof):
    return (eof is True and type(ack) is bytes and len(ack) <= 160 and
            ack == verify_frame(frame, True))


def allocate_slot(api, control_dir_fd):
    """Before any job launch, write all16KiB (ftruncate alone is NOT allocation)."""
    fd = api.open("receipt.slot", api.O_RDWR | api.O_CREAT | api.O_EXCL |
                  api.O_NOFOLLOW | api.O_CLOEXEC, 0o600, dir_fd=control_dir_fd)
    try:
        api.ftruncate(fd, SLOT_SIZE)
        demand(api.pwrite(fd, b"\0" * SLOT_SIZE, 0) == SLOT_SIZE, "slot allocation short write")
    except BaseException:
        api.close(fd)
        raise
    return fd


def write_slot(api, fd, frame):
    """Reuse the preallocated slot; caller retains fd/files/parent until verified ACK."""
    demand(type(frame) is bytes and len(frame) <= FRAME_MAX, "slot payload")
    data = len(frame).to_bytes(4, "big") + frame
    offset = 0
    for _ in range(8):
        written = api.pwrite(fd, data[offset:], offset)
        demand(0 < written <= len(data) - offset, "slot short write")
        offset += written
        if offset == len(data):
            return
    raise ProbeBlocked("slot write count")


class Retention:
    """Pure owner-side gate. Does NOT unlink or release a real unit."""
    def __init__(self, frame):
        verify_frame(frame, True)
        self.frame = frame
        self.state = "HELD"

    def acknowledge(self, ack, eof):
        demand(self.state == "HELD", "uncertain return is owner-only recovery")
        if not ack_matches(self.frame, ack, eof):
            self.state = "UNKNOWN"
            raise ProbeBlocked("ACK absent/partial/corrupt: retain every file and parent")
        self.state = "ACKED"

    def owner_cleanup_plan(self, same_identity, populated):
        demand(self.state == "ACKED" and same_identity is True and type(populated) is int
               and populated == 0, "no cleanup before receiver ACK and revalidated idle identity")
        self.state = "CLEANUP_PLANNED"
        return ("unlink_owned_idle_public.bin", "unlink_owned_receipt.slot",
                "remove_owned_source_and_idle_directories", "release_owned_parent_last")


def read_fixture(api, job_dir_fd):
    fd = api.open("public.bin", api.O_RDONLY | api.O_NOFOLLOW | api.O_CLOEXEC,
                  dir_fd=job_dir_fd)
    try:
        info = api.fstat(fd)
        demand(stat.S_ISREG(info.st_mode) and info.st_size == 4096 and info.st_nlink == 1,
               "owned regular fixture")
        data = api.read(fd, 4097)
        demand(len(data) == 4096 and hashlib.sha256(data).hexdigest() == FIXTURE_SHA256,
               "fixture read bound/digest")
        return data
    finally:
        api.close(fd)


def live_launch():
    raise ProbeBlocked("NOT AUTHORIZED: no remote/unit/handle/signal/Bun entry; separate narrow grant required")


if __name__ == "__main__":
    try:
        live_launch()
    except ProbeBlocked as error:
        print(str(error))
        raise SystemExit(125)
