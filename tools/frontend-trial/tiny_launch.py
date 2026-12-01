"""Local fixed two-exchange launcher CANDIDATE. No execution without recorded grant.
Default CLI refuses; --packet prints PUBLIC argv only, no contact/auth inspection.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import select
import subprocess
import sys
import time

import tiny_bootstrap as b
import tiny_harness as h

ROOT = Path(__file__).resolve().parent
SSH = ("/usr/bin/ssh", "-o", "IdentityAgent=/run/user/1000/gcr/ssh", "-o", "BatchMode=yes",
       "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "-T", "-o", "ForwardAgent=no",
       "-o", "ClearAllForwardings=yes", "-o", "UpdateHostKeys=no", "-o", "ControlMaster=no",
       "-o", "ControlPath=none", "-o", "PermitLocalCommand=no", "-o", "IdentityFile=none",
       "-o", "LogLevel=ERROR", "ctown-admin@10.0.63.10")
TASK = "prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy"


def sources():
    expected, payload = {}, bytearray()
    for name in b.FILES:
        data = (ROOT / name).read_bytes()
        b.need(0 < len(data) <= 65536, "local source size")
        expected[name] = [len(data), hashlib.sha256(data).hexdigest()]
        payload.extend(data)
    b.manifest_ok(expected)
    return expected, bytes(payload)


def plan(expected, boot_source, origin=None):
    b.manifest_ok(expected)
    b.need(hashlib.sha256(boot_source).hexdigest() == expected["tiny_bootstrap.py"][1], "bootstrap identity")
    b.need(origin is None or (type(origin) is float and math.isfinite(origin)), "ACK origin type")
    result = {}
    for mode in ("fetch", "ack"):
        remote = [b.PYTHON, "-I", "-B", "-c", b.script(boot_source, "seed(" + repr(mode) + "," + repr(expected) + "," +
                  repr(origin if mode == "ack" else None) + ")")]
        # SSH protocol executes one remote shell string; quote each literal argv.
        # No arbitrary host, command, environment, script or filename is accepted.
        command = b.shlex.join(remote)
        b.need(len(command.encode()) <= 32768, "remote bootstrap argv ceiling32KiB")
        result[mode] = list(SSH) + [command]
    return result


def decision(value, expected, now):
    b.need(type(value) is dict and set(value) == {
        "task", "host", "nonce", "source_hashes", "reviewed_head", "home_record", "not_before",
        "not_after", "authorized", "launcher_sha256"}, "decision fields")
    b.need(value["task"] == TASK and value["host"] == h.HOST and value["nonce"] == h.NONCE and
           value["source_hashes"] == expected and value["authorized"] is True and
           value["launcher_sha256"] == hashlib.sha256((ROOT / "tiny_launch.py").read_bytes()).hexdigest(),
           "decision subject")
    b.need(type(value["reviewed_head"]) is str and b.re.fullmatch(r"[a-f0-9]{40}", value["reviewed_head"])
           and type(value["home_record"]) is str and 0 < len(value["home_record"]) <= 160,
           "recorded independent review/Home decision")
    low, high = value["not_before"], value["not_after"]
    b.need(type(low) in (int, float) and type(high) in (int, float) and
           math.isfinite(low) and math.isfinite(high) and 0 < high - low <= 120 and
           low <= now < high, "fresh explicit <=120s Home observation window")
    # File fields alone are not a grant: the owning Run must independently record
    # and authorize this exact review/head/window. No credential is copied here.


def exchange(argv, payload, cap, end, wait_ready=False):
    """Actual SSH EOF AND raw ssh0 required; never use communicate timeout/kill.

    Caller records UNKNOWN and retains local frame on any uncertain exchange;
    we close local transport fds, never signal or infer remote process death.
    """
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, close_fds=True)
    streams = (proc.stdin, proc.stdout, proc.stderr)
    for stream in streams:
        os.set_blocking(stream.fileno(), False)
    pending, output, diagnostics = memoryview(payload), bytearray(), bytearray()
    readers = {proc.stdout.fileno(): output, proc.stderr.fileno(): diagnostics}
    writer = proc.stdin.fileno()
    admitted = not wait_ready
    try:
        for _ in range(4096):
            b.deadline(end)
            if writer is not None and not pending:
                proc.stdin.close()  # actual source/ACK stdin EOF
                writer = None
            ready, writable, _ = select.select(list(readers),
                [] if writer is None or not admitted else [writer], [], .02)
            if writable:
                count = os.write(writer, pending[:4096])
                b.need(count > 0, "SSH input write")
                pending = pending[count:]
            for fd in ready:
                chunk = os.read(fd, 4096)
                if not chunk:
                    del readers[fd]
                    continue
                readers[fd].extend(chunk)
                b.need(len(output) <= cap and len(diagnostics) <= 4096, "SSH output ceiling")
                if wait_ready and b"STAGING_READY " + b.N.encode() + b"\n" in diagnostics:
                    admitted = True
            code = proc.poll()
            b.need(code is None or code == 0, "SSH failed")
            b.need(code is None or not pending, "SSH exited before input admission")
            if not readers and writer is None and code is not None:
                b.need(code == 0, "SSH status not0")
                return bytes(output)
        raise b.Unknown("SSH poll count")
    finally:
        for stream in streams:
            if not stream.closed:
                stream.close()


def launch(value, persist):
    expected, payload = sources()
    decision(value, expected, time.time())
    vectors = plan(expected, (ROOT / "tiny_bootstrap.py").read_bytes())
    # Local transport ceiling is NOT used as a remote job origin/deadline.
    # The REMOTE seed records T before setup; every remote stage uses that T.
    receipt = {"task": TASK, "state": "UNKNOWN", "stage": "FETCH", "remote_frame": None}
    persist(receipt)
    try:
        frame = exchange(vectors["fetch"], payload, 8192, time.monotonic() + 38, wait_ready=True)
        ack = h.verify_frame(frame, True)
        receipt["remote_frame"] = frame.hex()  # bounded<=16KiB, retain before ACK
        receipt["stage"] = "ACK"
        persist(receipt)  # receiver-frozen frame DURABLY retained BEFORE return ACK
        decision(value, expected, time.time())
        size = int.from_bytes(frame[:4], "big")
        remote_t = json.loads(frame[4:4 + size])["metadata"]["start_monotonic"]
        vectors = plan(expected, (ROOT / "tiny_bootstrap.py").read_bytes(), remote_t)
        returned = exchange(vectors["ack"], ack, 128, time.monotonic() + 10)
        b.need(returned == b"RELEASED " + b.N.encode() + b"\n", "unknown parent release")
        receipt.update(state="COMPLETE", stage="RELEASED", tests="not a frontend gate")
    except Exception as error:
        receipt["error"] = type(error).__name__
        # Never retry, signal, clean remote state, infer child status or reuse nonce.
    persist(receipt)
    return receipt


def local_limits():
    available = os.sched_getaffinity(0)
    b.need(available, "local affinity absent")
    os.sched_setaffinity(0, {min(available)})
    for kind, bound in ((b.resource.RLIMIT_AS, 256 * 1048576), (b.resource.RLIMIT_CPU, 50),
                        (b.resource.RLIMIT_CORE, 0), (b.resource.RLIMIT_FSIZE, 32768),
                        (b.resource.RLIMIT_NOFILE, 64)):
        b.resource.setrlimit(kind, (bound, bound))


def main():
    if sys.argv[1:] == ["--packet"]:
        expected, _ = sources()
        value = {"sources": expected, "source_bytes": sum(v[0] for v in expected.values()),
                 "ssh": plan(expected, (ROOT / "tiny_bootstrap.py").read_bytes()),
                 "parent_properties": b.props(b.PARENT), "control_properties": b.props(b.CONTROL),
                 "job_properties": b.props(b.JOB), "status": "NOT_AUTHORIZED_NOT_RUN"}
        print(json.dumps(value, sort_keys=True, indent=2))
        return 0
    if sys.argv[1:] != ["--reviewed-decision"]:
        raise SystemExit("REFUSED: source only; separate recorded Home decision required")
    # No optional path or ambient approval variable; absent/false template refuses.
    path = ROOT / "narrow-decision.json"
    b.need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4096, "decision absent/oversize")
    value = json.loads(path.read_bytes())
    local_limits()
    expected, _ = sources()
    decision(value, expected, time.time())
    fd = os.open(ROOT / "tiny-live-receipt.bin", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    try:
        os.ftruncate(fd, 32768)
        b.need(os.pwrite(fd, b"\0" * 32768, 0) == 32768, "local receipt allocation")

        def persist(receipt):
            raw = b.canonical(receipt)
            b.need(len(raw) + 4 <= 32768, "local receipt bound")
            b.need(os.pwrite(fd, len(raw).to_bytes(4, "big") + raw, 0) == len(raw) + 4,
                   "local receipt write")
            os.fsync(fd)

        result = launch(value, persist)
    finally:
        os.close(fd)
    print(json.dumps({"state": result["state"], "stage": result["stage"]}))
    return 0 if result["state"] == "COMPLETE" else 125


if __name__ == "__main__":
    raise SystemExit(main())
