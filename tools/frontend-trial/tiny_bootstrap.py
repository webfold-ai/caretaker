"""Fixed-purpose source candidate; no effects at import. NEVER run absent Home grant.
Only seed metadata work precedes charging; payload staging is inside control slice.
"""
import hashlib
import json
import math
import os
import re
import resource
import select
import shlex
import stat
import subprocess
import sys
import time

N = "c4a112e419c541f3a8b8469042e6d923"
P = "frontend112p" + N
PARENT, CONTROL = P + ".slice", P + "-control.slice"
ANCHOR, SERVER, JOB = P + "anchor.service", P + "controller.service", P + "job.service"
FETCH, ACK = P + "fetch.scope", P + "ack.scope"
BASE = "/run/user/1000/" + P
ROOT = BASE + "/control"
FILES = ("tiny_bootstrap.py", "tiny_adapter.py", "tiny_harness.py")
SYSTEMCTL, RUN, PYTHON = "/usr/bin/systemctl", "/usr/bin/systemd-run", "/usr/bin/python3"
SOURCE_MAX, STAGED_MAX = 65536, 86016
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "XDG_RUNTIME_DIR": "/run/user/1000"}
COMMAND_LIMIT, COMMAND_COUNT = 16, 0


def script(source, tail):
    return ("s=" + repr(source) + ";g={'__name__':'f112_reviewed','BOOT_SOURCE':s};"
            "exec(compile(s,'tiny_bootstrap.py','exec'),g);g['guarded'](" + repr(tail) + ",g)")


class Unknown(RuntimeError):
    pass


def need(ok, stage):
    if not ok:
        raise Unknown(stage)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def deadline(end):
    left = end - time.monotonic()
    need(math.isfinite(left) and left > 0, "deadline")
    return left


def read_fd(fd, cap, end):
    os.set_blocking(fd, False)
    data = bytearray()
    for _ in range(2048):
        select.select([fd], [], [], min(deadline(end), .05))
        try:
            chunk = os.read(fd, min(4096, cap + 1 - len(data)))
        except BlockingIOError:
            continue
        if not chunk:
            return bytes(data)  # actual read EOF, not asserted by a sender
        data.extend(chunk)
        need(len(data) <= cap, "overlong EOF stream")
    raise Unknown("read poll count")


def write_fd(fd, data, end):
    os.set_blocking(fd, False)
    offset = 0
    for _ in range(2048):
        if offset == len(data):
            return
        select.select([], [fd], [], min(deadline(end), .05))
        try:
            count = os.write(fd, data[offset:offset + 4096])
        except BlockingIOError:
            continue
        need(count > 0, "short write")
        offset += count
    raise Unknown("write poll count")


def command(argv, end, cap=2048, env=None):
    """Bounded direct child wait/output. NEVER timeout-kills a process."""
    deadline(end)  # never launch a manager action after its remote cutoff
    global COMMAND_COUNT
    COMMAND_COUNT += 1
    need(COMMAND_COUNT <= COMMAND_LIMIT, "manager call count")
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, close_fds=True, env=env or ENV)
    try:
        data = read_fd(proc.stdout.fileno(), cap, min(end, time.monotonic() + 1))
        for _ in range(101):
            code = proc.poll()
            if code is not None:
                need(code == 0, "manager exit:" + str(code))
                return data
            time.sleep(min(.01, deadline(min(end, time.monotonic() + .02))))
        raise Unknown("manager wait unknown")
    finally:
        proc.stdout.close()  # does not imply the manager child has exited


def show(unit, end):
    need(unit in {PARENT, CONTROL, ANCHOR, SERVER, JOB, FETCH, ACK}, "unit allowlist")
    props = "InvocationID,ControlGroup,ActiveState,SubState"
    if unit in {ANCHOR, SERVER, JOB}:
        props += ",MainPID,ExecMainPID,ExecMainCode,ExecMainStatus"
    raw = command([SYSTEMCTL, "--user", "show", unit, "--property=" + props], end)
    result = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        need(sep and key in props.split(",") and key not in result, "show shape")
        result[key] = value
    need(set(result) == set(props.split(",")), "missing manager fields")
    return result


def props(group):
    mem, tasks, cpu = {PARENT: (160, 24, 20), CONTROL: (96, 12, 10), JOB: (64, 12, 10)}[group]
    return ["CPUQuota=" + str(cpu) + "%", "CPUQuotaPeriodSec=100ms",
            "MemoryMax=" + str(mem * 1048576), "MemorySwapMax=0", "TasksMax=" + str(tasks)]


def service(unit, role, start, expected):
    need((unit, role) in {(SERVER, "controller"), (JOB, "job")}, "service allowlist")
    path = ROOT if role == "controller" else BASE + "/job"
    call = ("import os,sys;os.environ.clear();sys.path.insert(0," + repr(path) + ");import tiny_adapter as a;"
            "a.entry(" + repr(role) + "," + repr(start) + "," + repr(expected) + ")")
    values = ["Type=oneshot", "RemainAfterExit=yes", "Restart=no", "TimeoutStartSec=infinity",
              "RuntimeMaxSec=infinity", "KillMode=none", "SendSIGKILL=no", "LimitCORE=0",
              "LimitNOFILE=64", "StandardOutput=null", "StandardError=null", "UMask=0077"]
    if role == "job":
        values += props(JOB) + ["NoNewPrivileges=yes", "PrivateUsers=yes", "ProtectSystem=strict",
                   "ProtectHome=tmpfs", "ProtectControlGroups=yes", "PrivateNetwork=yes",
                   "RestrictAddressFamilies=AF_UNIX", "ReadOnlyPaths=/dev/shm",
                   "ReadWritePaths=" + BASE + "/job", "BindPaths=" + BASE + "/job"]
        # Trusted synthetic source, not a hostile-Bun sandbox. Only these inputs
        # are rebound readonly; never the control socket/slot/directory wholesale.
        values += ["BindReadOnlyPaths=" + " ".join(ROOT + "/" + f + ":" + path + "/" + f for f in FILES)]
    return [RUN, "--user", "--quiet", "--no-block", "--unit=" + unit,
            "--slice=" + (CONTROL if role == "controller" else PARENT)] + \
        ["--property=" + p for p in values] + [PYTHON, "-I", "-B", "-c", call]


def manifest_ok(expected):
    need(type(expected) is dict and set(expected) == set(FILES), "source list")
    for size, digest in expected.values():
        need(type(size) is int and 0 < size <= SOURCE_MAX and type(digest) is str and
             re.fullmatch(r"[a-f0-9]{64}", digest), "source identity")
    need(sum(x[0] for x in expected.values()) <= SOURCE_MAX, "source aggregate")


def checked_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    need(info.st_uid == 1000 and stat.S_IMODE(info.st_mode) == 0o700, "owned private directory")
    return fd


def runtime_mount(raw):
    need(type(raw) is str and len(raw) <= 32768, "mount metadata bound")
    matches = []
    for line in raw.splitlines():
        before, after = line.split(" - ", 1)
        fields = before.split()
        if fields[4] == "/run/user/1000" or "/run/user/1000".startswith(fields[4].rstrip("/") + "/"):
            matches.append((len(fields[4]), after.split()[0], fields[5]))
    need(matches, "runtime mount absent")
    longest = [m for m in matches if m[0] == max(x[0] for x in matches)]
    need(len(longest) == 1 and longest[0][1] == "tmpfs" and "noexec" not in longest[0][2].split(","),
         "unambiguous executable runtime tmpfs required BEFORE staging")


def guarded(tail, namespace):
    try:
        exec(tail, namespace)
    except Exception as error:
        os.write(2, ("UNKNOWN " + type(error).__name__ + "\n").encode()[:128])
        raise SystemExit(125)


def checkpoint(stage, start):
    fd = os.open(ROOT + "/receipt.slot", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw = canonical({"stage": stage, "origin": start})
        need(os.pwrite(fd, len(raw).to_bytes(4, "big") + raw, 8200) == len(raw) + 4,
             "checkpoint write")
    finally:
        os.close(fd)


def stage(expected, start):
    """Entry already charged in FETCH scope under CONTROL96 before reading byte1."""
    global COMMAND_LIMIT
    COMMAND_LIMIT = 8
    manifest_ok(expected)
    need(os.getuid() == 1000, "uid")
    # The controller verifies unified cgroup/ancestry before job admission; this
    # earlier check prevents accepting source in an ordinary SSH process.
    group = open("/proc/self/cgroup", encoding="ascii").read(4097).strip()
    need(len(group) <= 4096 and group.startswith("0::/") and
         group.endswith("/" + CONTROL + "/" + FETCH), "uncharged receiver")
    control_path = group[3:].rsplit("/", 1)[0]
    parent_path = control_path.rsplit("/", 1)[0]
    need(parent_path.endswith("/" + PARENT), "staging parent ancestry")
    for path, mem, tasks, cpu in ((parent_path, 160, 24, 20000), (control_path, 96, 12, 10000)):
        for name, value in (("memory.max", str(mem * 1048576)), ("memory.swap.max", "0"),
                            ("pids.max", str(tasks)), ("cpu.max", str(cpu) + " 100000")):
            need(open("/sys/fs/cgroup" + path + "/" + name, encoding="ascii").read(128).strip() == value,
                 "staging limits")
    runtime_mount(open("/proc/self/mountinfo", encoding="ascii").read(32769))
    runtime = checked_dir("/run/user/1000")
    os.close(runtime)
    free = os.statvfs("/run/user/1000")
    need(free.f_bavail * free.f_frsize >= 262144 and free.f_favail >= 13, "tiny tmpfs headroom")
    need(not os.path.lexists(BASE), "existing run directory")
    os.mkdir(BASE, 0o700)
    for name in ("control", "job"):
        os.mkdir(BASE + "/" + name, 0o700)
    cfd, jfd = checked_dir(ROOT), checked_dir(BASE + "/job")
    phase = "RECEIVE_SOURCE"
    slot = os.open("receipt.slot", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                   0o600, dir_fd=cfd)
    try:
        os.ftruncate(slot, 16384)
        need(os.pwrite(slot, b"\0" * 16384, 0) == 16384, "slot preallocation")
    finally:
        os.close(slot)
    try:
        checkpoint(phase, start)
        os.write(2, b"STAGING_READY " + N.encode() + b"\n")
        payload = read_fd(0, sum(x[0] for x in expected.values()), start + 12)
        need(len(payload) == sum(x[0] for x in expected.values()), "source EOF/length")
        offset = 0
        for name in FILES:
            size, digest = expected[name]
            body = payload[offset:offset + size]
            offset += size
            need(hashlib.sha256(body).hexdigest() == digest, "source digest")
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o400, dir_fd=cfd)
            try:
                write_fd(fd, body, start + 12)
            finally:
                os.close(fd)
            placeholder = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                  0o400, dir_fd=jfd)
            os.close(placeholder)
        phase = "START_CONTROLLER"
        checkpoint(phase, start)
        command(service(SERVER, "controller", start, expected), start + 12)
        sys.path.insert(0, ROOT)
        import tiny_adapter
        phase = "FETCH"
        tiny_adapter.exchange("fetch", start, expected)
    except Exception:
        checkpoint("UNKNOWN:" + phase, start)
        raise
    finally:
        os.close(cfd)
        os.close(jfd)


def remote_origin(mode, origin):
    need(mode in {"fetch", "ack"}, "mode")
    now = time.monotonic()
    if mode == "fetch":
        need(origin is None, "FETCH cannot import a client clock")
        return now
    need(type(origin) is float and math.isfinite(origin) and origin <= now < origin + 30,
         "ACK requires original REMOTE origin from verified FETCH")
    return origin


def seed(mode, expected, origin=None):
    """Literal SSH bootstrap: no payload/temp read until charged stage()."""
    global COMMAND_LIMIT
    start = remote_origin(mode, origin)
    COMMAND_LIMIT = 16 if mode == "fetch" else 24
    manifest_ok(expected)
    for kind, bound in ((resource.RLIMIT_AS, 128 * 1048576), (resource.RLIMIT_CORE, 0),
                        (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_FSIZE, STAGED_MAX)):
        resource.setrlimit(kind, (bound, bound))
    if mode == "fetch":
        need(os.getuid() == 1000 and not os.path.lexists(BASE), "fresh run")
        need(command(["/usr/bin/loginctl", "show-user", "1000", "--property=Linger", "--value"],
                     start + 2).strip() == b"yes", "existing manager lifetime not established")
        for listing in ("list-units", "list-unit-files"):
            old = command([SYSTEMCTL, "--user", listing, "--all", "--no-legend", "--plain", P + "*"],
                          start + 4)
            need(not old.strip(), "preexisting unit")
        for unit in (PARENT, CONTROL, ANCHOR, SERVER, JOB, FETCH, ACK):
            need(not os.path.lexists("/run/user/1000/systemd/transient/" + unit) and
                 not os.path.lexists("/run/user/1000/systemd/user.control/" + unit + ".d"),
                 "existing runtime definition")
        for unit in (PARENT, CONTROL):
            command([SYSTEMCTL, "--user", "set-property", "--runtime", unit] + props(unit), start + 5)
        # Active-exited finite hold BEFORE receiving any source. Never a daemon,
        # enabled service or new global policy. Keeps slice ancestry on failure.
        anchor = [RUN, "--user", "--quiet", "--no-block", "--unit=" + ANCHOR,
                  "--slice=" + CONTROL, "--property=Type=oneshot", "--property=RemainAfterExit=yes",
                  "--property=Restart=no", "--property=KillMode=none", "--property=LimitCORE=0",
                  "--property=StandardOutput=null", "--property=StandardError=null", "/usr/bin/true"]
        command(anchor, start + 6)
        for _ in range(4):
            state = show(ANCHOR, start + 6)
            if state["ActiveState"] == "active" and state["SubState"] == "exited":
                break
            time.sleep(.02)
        else:
            raise Unknown("hold not active")
    # ACK reuses verified FETCH's remote origin; no second job clock.
    body = "stage(" + repr(expected) + "," + repr(start) + ")" if mode == "fetch" else \
        ("sys.path.insert(0," + repr(ROOT) + ");import tiny_adapter;"
         "tiny_adapter.exchange('ack'," + repr(start) + "," + repr(expected) + ")")
    code = open(__file__, "rb").read(SOURCE_MAX) if "__file__" in globals() else BOOT_SOURCE
    child = [RUN, "--user", "--quiet", "--scope", "--unit=" + (FETCH if mode == "fetch" else ACK),
             "--slice=" + CONTROL, PYTHON, "-I", "-B", "-c", script(code, body)]
    # FETCH stdout is inherited so EOF occurs on actual scope/SSH completion.
    # ACK completion carries the ORIGINAL remote origin back to this seed.
    proc = subprocess.Popen(child, close_fds=True, env=ENV,
                            stdout=subprocess.PIPE if mode == "ack" else None)
    original = start
    if mode == "ack":
        try:
            result = read_fd(proc.stdout.fileno(), 4096, start + 30)
        finally:
            proc.stdout.close()
        report = json.loads(result)
        need(set(report) == {"origin", "nonce", "state", "subject"} and report["nonce"] == N and
             report["state"] == "CLEANED" and type(report["origin"]) in (int, float) and
             math.isfinite(report["origin"]) and report["origin"] == start and
             report["subject"]["origin"] == start, "cleanup response")
        original = report["origin"]
    for _ in range(601):
        deadline(original + 30)
        status = proc.poll()
        if status is not None:
            need(status == 0, "exchange client failed")
            break
        time.sleep(.05)
    else:
        raise Unknown("exchange client wait UNKNOWN")
    if mode == "ack":
        release(report["subject"], original + 30)


def release(subject, end):
    """Outside now-empty scopes, ONLY after ACK client verified CLEANED and exited0."""
    need(not os.path.lexists(BASE), "release before owned files removed")
    need(open("/proc/sys/kernel/random/boot_id", encoding="ascii").read(64).strip() == subject["boot"],
         "release boot identity")
    for _ in range(8):
        state = show(SERVER, end)
        need(state["InvocationID"] == subject["controller"]["invocation"], "release controller identity")
        if state["MainPID"] == "0":
            break
        time.sleep(min(.025, deadline(end)))
    else:
        raise Unknown("controller exit not observed")
    for key, unit in (("controller", SERVER), ("anchor", ANCHOR), ("control", CONTROL), ("parent", PARENT)):
        pin = subject[key]
        state = show(unit, end)
        need(state["InvocationID"] == pin["invocation"] and state["ControlGroup"] == pin["path"],
             "release invocation identity")
        info = os.stat("/sys/fs/cgroup" + pin["path"], follow_symlinks=False)
        need([info.st_dev, info.st_ino] == pin["inode"], "release cgroup inode")
        if key in {"controller", "anchor"}:
            need(state["MainPID"] == "0", "release live main")
        if key == "controller":
            need(int(state["ExecMainPID"]) == pin["pid"] and state["ExecMainCode"] == "1" and
                 state["ExecMainStatus"] == "0", "controller not reaped")
    # JOB was explicitly stopped empty by controller before removing bind sources.
    for unit in (SERVER, ANCHOR):
        command([SYSTEMCTL, "--user", "stop", unit], end)
    for unit in (CONTROL, PARENT):
        state = show(unit, end)
        if state["ControlGroup"]:
            path = "/sys/fs/cgroup" + state["ControlGroup"] + "/cgroup.events"
            need("populated 0" in open(path, encoding="ascii").read(1024), "release populated parent")
        command([SYSTEMCTL, "--user", "stop", unit], end)
        command([SYSTEMCTL, "--user", "revert", "--runtime", unit], end)
    os.write(1, b"RELEASED " + N.encode() + b"\n")


# Default remains refusing; literal seed calls exist only in a separately approved
# packet, generated from these exact bytes and trusted per-file hashes.
if __name__ == "__main__":
    raise SystemExit("SOURCE ONLY: narrow Home decision required")
