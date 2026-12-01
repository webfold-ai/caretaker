"""Fixed one-job adapter SOURCE CANDIDATE. Import is inert; default CLI refuses.
No producer dependency, package/network workload, signals or cgroup control writes.
Only separately approved literal role calls in tiny_bootstrap can execute this.
"""
import array
import fcntl
import hashlib
import json
import math
import os
import re
import socket
import stat
import struct
import sys
import time

import tiny_bootstrap as b
import tiny_harness as h

CG = "/sys/fs/cgroup"
STATUS_OFFSET = 8200
STATE_MAX = 8184


def text(path, cap=4096):
    with open(path, "rb") as stream:
        raw = stream.read(cap + 1)
    b.need(len(raw) <= cap, "metadata bound")
    return raw.decode("ascii").strip()


def boot():
    value = text("/proc/sys/kernel/random/boot_id", 64)
    b.need(re.fullmatch(r"[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}", value), "boot format")
    return value


def cgroup_path(pid):
    value = text("/proc/" + str(pid) + "/cgroup")
    b.need(value.startswith("0::/") and "\n" not in value, "unified cgroup")
    path = value[3:]
    b.need(".." not in path.split("/") and len(path) <= 512, "cgroup path")
    return path


def populated(path):
    values = dict(line.split() for line in text(CG + path + "/cgroup.events").splitlines())
    b.need(values.get("populated") in {"0", "1"}, "population unknown")
    return int(values["populated"])


def inode(path):
    obj = os.stat(CG + path, follow_symlinks=False)
    b.need(stat.S_ISDIR(obj.st_mode), "cgroup directory")
    return (obj.st_dev, obj.st_ino)


def snapshot(unit, end):
    values = b.show(unit, end)
    path = values["ControlGroup"]
    b.need(path.startswith("/") and ".." not in path.split("/"), "missing cgroup")
    value = {"unit": unit, "boot": boot(), "invocation": values["InvocationID"],
             "path": path, "inode": inode(path)}
    b.need(re.fullmatch(r"[0-9a-f]{32}", value["invocation"]), "missing invocation")
    return value, values


def same(expected, observed):
    # Tuple serialization may pass through JSON; compare canonical representation.
    b.need(b.canonical(expected) == b.canonical(observed), "changed pinned subject")


def check_limits(parent, control, job):
    """Observed normal-path limits, NOT a future reservation or OOM/page proof."""
    intended = {parent: (160, 24, 20000), control: (96, 12, 10000), job: (64, 12, 10000)}
    evidence = {}
    for path, (mem, tasks, cpu) in intended.items():
        values = {name: text(CG + path + "/" + name) for name in
                  ("memory.max", "memory.swap.max", "pids.max", "cpu.max")}
        b.need(values == {"memory.max": str(mem * 1048576), "memory.swap.max": "0",
                         "pids.max": str(tasks), "cpu.max": str(cpu) + " 100000"}, "exact limits")
        evidence[path] = values
    # Every ancestor outside this parent; root legitimately lacks resource files.
    current = parent.rsplit("/", 1)[0] or "/"
    for _ in range(8):
        if current == "/":
            evidence["/"] = "unified-root-no-controller-ceiling"
            break
        values = {name: text(CG + current + "/" + name) for name in
                  ("memory.max", "memory.current", "pids.max", "pids.current", "cpu.max")}
        for maximum, usage, required in (("memory.max", "memory.current", 160 * 1048576),
                                         ("pids.max", "pids.current", 24)):
            b.need(values[maximum] == "max" or int(values[maximum]) - int(values[usage]) >= required,
                   "shared ancestor headroom")
        quota, period = values["cpu.max"].split()
        b.need(quota == "max" or int(quota) / int(period) >= .2, "shared ancestor CPU")
        evidence[current] = values
        current = current.rsplit("/", 1)[0] or "/"
    else:
        raise b.Unknown("ancestor depth")
    b.need(len(b.canonical(evidence)) <= 4500, "ancestor evidence bound")
    return evidence


def safe_root():
    """Existing runtime mount, no new mount/provision or host reservation."""
    mountinfo = text("/proc/self/mountinfo", 32768)
    b.runtime_mount(mountinfo)
    runtime = b.checked_dir("/run/user/1000")
    os.close(runtime)
    available = dict(line.split(":", 1) for line in text("/proc/meminfo", 16384).splitlines())
    b.need(int(available["MemAvailable"].split()[0]) >= 224 * 1024, "fresh RAM floor224MiB")


def verify_sources(expected, directory):
    b.manifest_ok(expected)
    for name in b.FILES:
        size, digest = expected[name]
        fd = os.open(directory + "/" + name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            b.need(stat.S_ISREG(info.st_mode) and info.st_uid == 1000 and info.st_nlink == 1 and
                   info.st_size == size and stat.S_IMODE(info.st_mode) == 0o400, "source file")
            data = os.read(fd, size + 1)
            b.need(len(data) == size and hashlib.sha256(data).hexdigest() == digest, "pinned code")
        finally:
            os.close(fd)


def listener(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.bind(path)
    os.chmod(path, 0o600)
    sock.listen(1)
    return sock


def accept(sock, end):
    sock.settimeout(b.deadline(end))
    conn, _ = sock.accept()
    conn.settimeout(b.deadline(end))
    return conn


def credentials(conn):
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def peer(conn, unit, end, expected_pid=None):
    pid, uid, _ = credentials(conn)
    b.need(uid == 1000 and pid > 0, "peer credentials")
    observed, manager = snapshot(unit, end)
    b.need(cgroup_path(pid) == observed["path"], "peer not in approved unit")
    if expected_pid is not None:
        b.need(pid == expected_pid and int(manager["MainPID"]) == pid, "peer/main mismatch")
    return observed, manager, pid


def send(conn, data, end):
    conn.settimeout(b.deadline(end))
    conn.sendall(data)
    conn.shutdown(socket.SHUT_WR)


def receive(conn, cap, end):
    chunks = bytearray()
    for _ in range(64):
        conn.settimeout(b.deadline(end))
        chunk = conn.recv(min(4096, cap + 1 - len(chunks)))
        if not chunk:
            return bytes(chunks)
        chunks.extend(chunk)
        b.need(len(chunks) <= cap, "socket output bound")
    raise b.Unknown("socket read count")


def connect(path, end):
    for _ in range(80):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        sock.settimeout(min(.05, b.deadline(end)))
        try:
            sock.connect(path)
            return sock
        except (FileNotFoundError, ConnectionRefusedError, socket.timeout):
            sock.close()
            time.sleep(min(.025, b.deadline(end)))
    raise b.Unknown("socket startup missing")


def send_gate(conn, subject, write_fd, end):
    """Exactly one fd transfer after independently pinning a still-gated reaper."""
    data = b.canonical(subject)
    b.need(len(data) <= 4096, "GO subject bound")
    conn.settimeout(b.deadline(end))
    count = conn.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [write_fd]))])
    b.need(count == len(data), "partial GO")
    conn.shutdown(socket.SHUT_WR)


def recv_gate(conn, end):
    data, fds = bytearray(), []
    for _ in range(16):
        conn.settimeout(b.deadline(end))
        chunk, ancillary, flags, _ = conn.recvmsg(1024, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
        b.need(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), "truncated GO/fd")
        for level, kind, raw in ancillary:
            b.need((level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS) and len(raw) == 4,
                   "unexpected ancillary")
            fds.extend(array.array("i", raw))
        data.extend(chunk)
        b.need(len(data) <= 4096 and len(fds) <= 1, "GO bounds")
        if not chunk:
            b.need(len(fds) == 1, "missing result fd")
            return json.loads(data), fds[0]
    raise b.Unknown("GO EOF missing")


class ChildAPI:
    """Child MUST close the reaper-only result writer before its fixed body."""
    def __init__(self, result_fd):
        self.result_fd = result_fd

    def __getattr__(self, name):
        return getattr(os, name)

    def fork(self):
        pid = os.fork()
        if pid == 0:
            os.close(self.result_fd)
        return pid


def job(start, expected):
    verify_sources(expected, b.BASE + "/job")
    b.need(time.monotonic() < start + 20, "job admission deadline")
    conn = connect(b.BASE + "/job/gate.sock", start + 20)
    result_fd = None
    try:
        # Socket owner must be the independently trusted controller service.
        pid, uid, _ = credentials(conn)
        b.need(uid == 1000 and pid > 0, "gate server peer")
        conn.sendall(b.canonical({"ready": h.NONCE, "pid": os.getpid()}))
        subject, result_fd = recv_gate(conn, start + 20)
        b.need(set(subject) == {"origin", "boot", "controller", "job", "parent", "control", "anchor"} and
               subject["origin"] == start and subject["boot"] == boot() and
               subject["controller"]["pid"] == pid and subject["job"]["pid"] == os.getpid(),
               "GO expected identities")
        b.need(cgroup_path(os.getpid()) == subject["job"]["path"] and
               list(inode(subject["job"]["path"])) == subject["job"]["inode"], "GO job inode")
    finally:
        conn.close()  # not inherited by the synthetic child
    jfd = b.checked_dir(b.BASE + "/job")
    try:
        result = h.job_reaper(ChildAPI(result_fd), time.monotonic, time.sleep, jfd, start)
        b.write_fd(result_fd, h.result_bytes(result), start + 22)
    finally:
        os.close(result_fd)
        os.close(jfd)


class Session:
    """Pure protocol gates, shared by real driver and fake changed-input tests."""
    def __init__(self, origin):
        self.origin, self.stage = origin, "ALLOCATE"
        self.expected = None
        self.frame = None
        self.file_identity = None

    def pin(self, subject):
        b.need(self.stage == "ALLOCATE", "duplicate pin")
        self.expected = json.loads(b.canonical(subject))
        self.stage = "PINNED_BEFORE_FORK"

    def seal(self, observed, result, fixture, metadata, file_identity, eof):
        b.need(self.stage == "PINNED_BEFORE_FORK" and eof is True, "raw pipe EOF missing")
        same(self.expected, observed)
        b.need(result["reaper_pid"] == self.expected["job"]["pid"] and
               metadata["manager_exec_main_pid"] == self.expected["job"]["pid"], "historical reaper")
        self.frame = h.make_frame(result, fixture, metadata)
        self.file_identity = file_identity
        self.stage = "HELD"
        return self.frame

    def ack(self, data, eof, observed, file_identity):
        b.need(self.stage == "HELD", "unexpected ACK stage")
        try:
            b.need(h.ack_matches(self.frame, data, eof), "ACK digest/length/EOF")
            same(self.expected, observed)
            same(self.file_identity, file_identity)
        except Exception:
            self.stage = "UNKNOWN_ACK"
            raise
        self.stage = "ACKED"


def fixture_identity(jfd):
    info = os.stat("public.bin", dir_fd=jfd, follow_symlinks=False)
    b.need(stat.S_ISREG(info.st_mode) and info.st_uid == 1000 and info.st_nlink == 1 and
           info.st_size == 4096 and stat.S_IMODE(info.st_mode) == 0o600, "retained file identity")
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def inventory(basefd, cfd, jfd, has_fixture):
    root = os.stat(b.BASE, follow_symlinks=False)
    opened = os.fstat(basefd)
    b.need((root.st_dev, root.st_ino, root.st_mode) ==
           (opened.st_dev, opened.st_ino, opened.st_mode), "run root path replaced")
    expected = ((basefd, {"control", "job"}),
                (cfd, set(b.FILES) | {"receipt.slot", "control.sock"}),
                (jfd, set(b.FILES) | {"gate.sock"} | ({"public.bin"} if has_fixture else set())))
    result = {}
    for number, (directory, names) in enumerate(expected):
        b.need(set(os.listdir(directory)) == names, "unlisted owned-tree entry")
        for name in sorted(names):
            if name == "public.bin":
                continue  # separate content+mtime identity
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            b.need(not stat.S_ISLNK(info.st_mode) and info.st_uid == 1000, "inventory ownership")
            result[str(number) + "/" + name] = [info.st_dev, info.st_ino, info.st_mode,
                                                info.st_uid, info.st_nlink, 0 if stat.S_ISDIR(info.st_mode) else info.st_size]
        info = os.fstat(directory)
        result[str(number) + "/."] = [info.st_dev, info.st_ino, info.st_mode, info.st_uid]
    return result


def status(fd, session, extra=None):
    body = b.canonical({"stage": session.stage, "origin": session.origin,
                        "subject": session.expected, "file": session.file_identity,
                        "extra": extra})
    b.need(len(body) + 4 <= STATE_MAX, "status region bound")
    b.need(os.pwrite(fd, len(body).to_bytes(4, "big") + body, STATUS_OFFSET) == len(body) + 4,
           "status short write")


def observe(subject, end):
    found = {"origin": subject["origin"], "boot": boot()}
    managers = {}
    for key, unit in (("parent", b.PARENT), ("control", b.CONTROL),
                      ("controller", b.SERVER), ("job", b.JOB), ("anchor", b.ANCHOR)):
        value, manager = snapshot(unit, end)
        if key in {"controller", "job"}:
            # Historical PID is stable AFTER job main exits; controller still live.
            value["pid"] = int(manager["MainPID"] if key == "controller" else manager["ExecMainPID"])
        found[key], managers[key] = value, manager
    same(subject, found)
    b.need(populated(found["job"]["path"]) == 0, "job not empty")
    check_limits(found["parent"]["path"], found["control"]["path"], found["job"]["path"])
    b.need(managers["job"]["ExecMainCode"] == "1" and managers["job"]["ExecMainStatus"] == "0" and
           managers["job"]["MainPID"] == "0", "manager historical main0 absent")
    return found, managers


def cleanup(session, cfd, jfd, basefd, slotfd, ctrl_listener, gate_listener, end):
    b.need(session.stage == "ACKED", "cleanup before ACK")
    # KillMode=none, already observed empty. No signals even on an unexpected race.
    # No --no-block: raw0 is synchronous StopUnit completion, including unmount.
    # The now-owned-stopped transient unit may be GC'd; do not demand it survive.
    b.command([b.SYSTEMCTL, "--user", "stop", b.JOB], end)
    ctrl_listener.close()
    gate_listener.close()
    def unlink(name, directory):
        b.deadline(end)
        os.unlink(name, dir_fd=directory)

    unlink("public.bin", jfd)
    unlink("gate.sock", jfd)
    for name in b.FILES:
        unlink(name, jfd)  # zero-byte bind placeholders after unmount
        unlink(name, cfd)
    unlink("control.sock", cfd)
    unlink("receipt.slot", cfd)
    os.close(slotfd)
    os.close(cfd)
    os.close(jfd)
    for name in ("job", "control"):
        b.deadline(end)
        os.rmdir(name, dir_fd=basefd)
    os.close(basefd)
    b.deadline(end)
    os.rmdir(b.BASE)
    session.stage = "CLEANED"


def controller(start, expected):
    b.COMMAND_LIMIT = 40
    session, slotfd = Session(start), None
    phase = "PREPARE"
    try:
        safe_root()
        verify_sources(expected, b.ROOT)
        basefd, cfd, jfd = b.checked_dir(b.BASE), b.checked_dir(b.ROOT), b.checked_dir(b.BASE + "/job")
        slotfd = os.open("receipt.slot", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cfd)
        slotinfo = os.fstat(slotfd)
        b.need(stat.S_ISREG(slotinfo.st_mode) and slotinfo.st_uid == 1000 and
               slotinfo.st_nlink == 1 and slotinfo.st_size == 16384, "preallocated independent slot")
        ctrl = listener(b.ROOT + "/control.sock")
        gate = listener(b.BASE + "/job/gate.sock")
        readfd, writefd = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        fcntl.fcntl(readfd, fcntl.F_SETPIPE_SZ, 4096)
        owned = inventory(basefd, cfd, jfd, False)
        phase = "START_GATED_JOB"
        b.command(b.service(b.JOB, "job", start, expected), start + 16)
        conn = accept(gate, start + 20)
        try:
            ready = bytearray()
            # READY has no EOF yet: exact fixed JSON length is known from peer PID.
            pid, uid, _ = credentials(conn)
            approved = b.canonical({"ready": h.NONCE, "pid": pid})
            conn.settimeout(b.deadline(start + 20))
            while len(ready) < len(approved):
                part = conn.recv(len(approved) - len(ready))
                b.need(part, "READY EOF")
                ready.extend(part)
            b.need(bytes(ready) == approved and uid == 1000, "READY mismatch")
            jobpin, jobmgr, _ = peer(conn, b.JOB, start + 20, pid)
            subject = {"origin": start, "boot": boot(), "job": dict(jobpin, pid=pid)}
            for key, unit in (("parent", b.PARENT), ("control", b.CONTROL),
                              ("controller", b.SERVER), ("anchor", b.ANCHOR)):
                item, mgr = snapshot(unit, start + 20)
                if key == "controller":
                    b.need(int(mgr["MainPID"]) == os.getpid(), "controller main identity")
                    item["pid"] = os.getpid()
                subject[key] = item
            b.need(subject["control"]["path"].startswith(subject["parent"]["path"] + "/") and
                   subject["job"]["path"] == subject["parent"]["path"] + "/" + b.JOB,
                   "owned ancestry")
            limits = check_limits(subject["parent"]["path"], subject["control"]["path"],
                                  subject["job"]["path"])
            session.pin(subject)
            status(slotfd, session, limits)
            phase = "GO"
            send_gate(conn, subject, writefd, start + 20)
        finally:
            os.close(writefd)  # only trusted reaper owns writer; child closes its copy
            conn.close()
        phase = "RAW_RESULT_EOF"
        try:
            raw = b.read_fd(readfd, 2048, start + 22)
        finally:
            os.close(readfd)
        result = json.loads(raw)
        h.validate_result(result)
        phase = "HISTORICAL_MANAGER_EMPTY"
        for attempt in range(6):
            current = b.show(b.JOB, start + 22)
            if current["MainPID"] == "0" and current["ExecMainCode"] == "1":
                break
            time.sleep(min(.05, b.deadline(start + 22)))
        else:
            raise b.Unknown("manager did not reap main")
        observed, managers = observe(subject, start + 22)
        same(owned, inventory(basefd, cfd, jfd, True))
        identity = {"fixture": fixture_identity(jfd), "inventory": owned}
        metadata = {"boot_id": observed["boot"], "controller_invocation": subject["controller"]["invocation"],
                    "job_invocation": subject["job"]["invocation"], "parent_cgroup": subject["parent"]["path"],
                    "job_cgroup": subject["job"]["path"], "parent_inode": subject["parent"]["inode"][1],
                    "job_inode": subject["job"]["inode"][1], "parent_retained": True, "job_populated": 0,
                    "manager_main_code": int(managers["job"]["ExecMainCode"]),
                    "manager_main_status": int(managers["job"]["ExecMainStatus"]),
                    "manager_exec_main_pid": int(managers["job"]["ExecMainPID"]),
                    "start_monotonic": start, "observed_monotonic": time.monotonic(),
                    "ancestor_check": "EXACT_LIMITS_OBSERVED"}
        frame = session.seal(observed, result, h.read_fixture(os, jfd), metadata, identity, True)
        h.write_slot(os, slotfd, frame)
        status(slotfd, session, limits)
        phase = "FETCH"
        with accept(ctrl, start + 26) as client:
            peer(client, b.FETCH, start + 26)
            b.need(receive(client, 64, start + 26) == b"FETCH " + h.NONCE.encode() + b"\n", "FETCH request")
            send(client, frame, start + 26)  # UNIX EOF then client/SSH really exits
        phase = "ACK"
        with accept(ctrl, start + 29) as client:
            peer(client, b.ACK, start + 29)
            data = receive(client, 160, start + 29)
            observed, _ = observe(subject, start + 29)
            # Retained file re-read AND identity revalidated, not metadata counts.
            b.need(h.read_fixture(os, jfd) == h.FIXTURE, "retained content changed")
            verify_sources(expected, b.ROOT)
            session.ack(data, True, observed, {"fixture": fixture_identity(jfd),
                        "inventory": inventory(basefd, cfd, jfd, True)})
            status(slotfd, session, limits)
            phase = "OWNER_CLEANUP"
            cleanup(session, cfd, jfd, basefd, slotfd, ctrl, gate, start + 30)
            slotfd = None
            send(client, b.canonical({"origin": start, "nonce": b.N, "state": "CLEANED", "subject": subject}), start + 30)
    except Exception as error:
        session.stage = "UNKNOWN:" + phase + ":" + type(error).__name__ + ":" + str(error)[:120]
        if slotfd is not None:
            try:
                status(slotfd, session)
            except Exception:
                pass  # no status-writing success inferred
        # Return0 preserves active-exited hold; UNKNOWN is NOT child/pass evidence.
        # No unlink, retry, stop, kill, release or recovery on this path.


def exchange(mode, start, expected):
    b.COMMAND_LIMIT = 8
    b.need(mode in {"fetch", "ack"}, "exchange mode")
    verify_sources(expected, b.ROOT)
    # Both exchanges use the same original REMOTE clock, never client/reset time.
    b.need(type(start) is float and math.isfinite(start), "exchange remote origin")
    end = start + 26 if mode == "fetch" else start + 29
    with connect(b.ROOT + "/control.sock", end) as conn:
        observed, manager, pid = peer(conn, b.SERVER, end)
        b.need(pid == int(manager["MainPID"]), "server is not controller main")
        if mode == "fetch":
            send(conn, b"FETCH " + h.NONCE.encode() + b"\n", end)
            frame = receive(conn, 8192, end)
            h.verify_frame(frame, True)
            b.write_fd(1, frame, end)
        else:
            ack = b.read_fd(0, 160, end)  # authenticated SSH stdin actual EOF
            send(conn, ack, end)
            response = receive(conn, 4096, end)
            report = json.loads(response)
            b.need(set(report) == {"origin", "nonce", "state", "subject"} and report["nonce"] == b.N and
                   report["state"] == "CLEANED" and time.monotonic() < report["origin"] + 30,
                   "unknown cleanup response")
            b.write_fd(1, response, report["origin"] + 30)


def entry(role, start, expected):
    b.need(role in {"controller", "job"} and type(start) is float and math.isfinite(start), "role/origin")
    if role == "controller":
        controller(start, expected)
    else:
        job(start, expected)


if __name__ == "__main__":
    raise SystemExit("SOURCE ONLY: live entry refuses without separate narrow Home decision")
