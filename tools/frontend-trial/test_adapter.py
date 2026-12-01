"""New adapter inputs only. NO real process, socket, file mutation or host contact."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import stat
import types
import unittest
from unittest.mock import patch

import tiny_adapter as a
import tiny_bootstrap as b
import tiny_harness as h
import tiny_launch as l


def result():
    return {"schema": "frontend112-exit23/1", "nonce": h.NONCE, "reaper_pid": 101,
            "reaper_parent_pid": 99, "child_pid": 102, "wait_pid": 102,
            "wait_status": 23 << 8, "raw_exit": 23, "raw_signal": None, "state": "WAIT_OBSERVED"}


def pin(unit):
    parent = "/user.slice/user-1000.slice/user@1000.service/" + b.PARENT
    path = parent if unit == b.PARENT else parent + "/" + b.CONTROL if unit == b.CONTROL else \
        parent + "/" + b.JOB if unit == b.JOB else parent + "/" + b.CONTROL + "/" + unit
    return {"unit": unit, "boot": "12345678-1234-1234-1234-123456789abc",
            "invocation": str([b.PARENT, b.CONTROL, b.JOB, b.SERVER, b.ANCHOR, b.FETCH, b.ACK].index(unit) + 1) * 32,
            "path": path, "inode": [7, len(path)]}


def subject():
    return {"origin": 100.0, "boot": pin(b.PARENT)["boot"], "parent": pin(b.PARENT),
            "control": pin(b.CONTROL), "controller": dict(pin(b.SERVER), pid=100),
            "job": dict(pin(b.JOB), pid=101), "anchor": pin(b.ANCHOR)}


def metadata():
    s = subject()
    return {"boot_id": s["boot"], "controller_invocation": s["controller"]["invocation"],
            "job_invocation": s["job"]["invocation"], "parent_cgroup": s["parent"]["path"],
            "job_cgroup": s["job"]["path"], "parent_inode": s["parent"]["inode"][1],
            "job_inode": s["job"]["inode"][1], "parent_retained": True, "job_populated": 0,
            "manager_main_code": 1, "manager_main_status": 0, "manager_exec_main_pid": 101,
            "start_monotonic": 100.0, "observed_monotonic": 105.0,
            "ancestor_check": "EXACT_LIMITS_OBSERVED"}


def sealed():
    session = a.Session(100.0)
    session.pin(subject())
    session.seal(subject(), result(), h.FIXTURE, metadata(), [1, 2, 4096], True)
    return session


class ContractTests(unittest.TestCase):
    def test_pin_precedes_seal_and_go(self):
        s = a.Session(100.0)
        with self.assertRaises(b.Unknown):
            s.seal(subject(), result(), h.FIXTURE, metadata(), [], True)
        s.pin(subject())
        self.assertEqual(s.stage, "PINNED_BEFORE_FORK")
        with self.assertRaises(b.Unknown):
            s.pin(subject())

    def test_expected_tuple_not_just_shape(self):
        for key, field in (("job", "invocation"), ("controller", "invocation"),
                           ("job", "inode"), ("parent", "inode"), ("control", "path")):
            s = a.Session(100.0)
            s.pin(subject())
            wrong = subject()
            wrong[key][field] = "wrong"
            with self.subTest(key=key, field=field), self.assertRaises(b.Unknown):
                s.seal(wrong, result(), h.FIXTURE, metadata(), [], True)

    def test_changed_boot_before_seal(self):
        s = a.Session(100.0)
        s.pin(subject())
        wrong = subject()
        wrong["boot"] = "different-boot"
        with self.assertRaises(b.Unknown):
            s.seal(wrong, result(), h.FIXTURE, metadata(), [], True)

    def test_raw_pipe_eof_required(self):
        s = a.Session(100.0)
        s.pin(subject())
        with self.assertRaises(b.Unknown):
            s.seal(subject(), result(), h.FIXTURE, metadata(), [], False)

    def test_raw23_does_not_equal_manager_main0(self):
        s = a.Session(100.0)
        s.pin(subject())
        wrong = result()
        wrong["raw_exit"], wrong["wait_status"] = 0, 0
        with self.assertRaises(h.ProbeBlocked):
            s.seal(subject(), wrong, h.FIXTURE, metadata(), [], True)

    def test_historical_reaper_pid_must_match_pinned_main(self):
        s = a.Session(100.0)
        s.pin(subject())
        wrong = metadata()
        wrong["manager_exec_main_pid"] = 999
        with self.assertRaises(b.Unknown):
            s.seal(subject(), result(), h.FIXTURE, wrong, [], True)

    def test_ack_binds_frame_eof_and_file_identity(self):
        s = sealed()
        s.ack(h.verify_frame(s.frame, True), True, subject(), [1, 2, 4096])
        self.assertEqual(s.stage, "ACKED")

    def test_no_retry_after_uncertain_ack(self):
        for value, eof in ((b"", True), (b"partial", True), (b"", False)):
            s = sealed()
            with self.subTest(value=value, eof=eof), self.assertRaises(b.Unknown):
                s.ack(value, eof, subject(), [1, 2, 4096])
            self.assertEqual(s.stage, "UNKNOWN_ACK")
            with self.assertRaises(b.Unknown):
                s.ack(h.verify_frame(s.frame, True), True, subject(), [1, 2, 4096])

    def test_replaced_fixture_inode_forbids_cleanup(self):
        s = sealed()
        with self.assertRaises(b.Unknown):
            s.ack(h.verify_frame(s.frame, True), True, subject(), [1, 999, 4096])


class FakeConn:
    def __init__(self, world, name):
        self.world, self.name = world, name

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self.world.events.append("close:" + self.name)

    def settimeout(self, value):
        pass

    def recv(self, size):
        return b.canonical({"ready": h.NONCE, "pid": 101})[:size]


class FakeOS:
    O_RDWR, O_NOFOLLOW, O_CLOEXEC, O_NONBLOCK = 1, 2, 4, 8

    def __init__(self, world):
        self.world = world

    def open(self, *args, **kwargs):
        self.world.events.append("open-slot")
        return 10

    def fstat(self, fd):
        return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000, st_nlink=1,
                                     st_size=4096 if fd == 50 else 16384)

    def read(self, fd, size):
        return h.FIXTURE

    def pipe2(self, flags):
        self.world.events.append("pipe")
        return 20, 21

    def pwrite(self, fd, data, offset):
        if offset == 0:
            self.world.frame = data[4:]
            self.world.events.append("sealed-slot")
        return len(data)

    def close(self, fd):
        self.world.events.append("close-fd:" + str(fd))

    def getpid(self):
        return 100

    def unlink(self, name, **kwargs):
        self.world.events.append("unlink:" + name)

    def rmdir(self, name, **kwargs):
        self.world.events.append("rmdir:" + name)


class World:
    """Real controller orchestration with all OS/manager/channel leaves replaced."""
    def __init__(self, failure=None):
        self.events, self.frame, self.failure = [], None, failure
        self.statuses = []
        self.stopped = False

    def manager(self, unit):
        values = {"MainPID": "0" if unit != b.SERVER else "100", "ExecMainPID": "101",
                  "ExecMainCode": "1", "ExecMainStatus": "0", "ActiveState": "active"}
        if self.failure == "manager-main-not-reaped" and unit == b.JOB:
            values["ExecMainCode"] = "0"
        if self.stopped:
            raise FileNotFoundError("fake GC AFTER owned synchronous stop")
        return values

    def snapshot(self, unit, end):
        item = pin(unit)
        if self.failure == "changed-invocation" and self.frame is None and "GO" in self.events and unit == b.JOB:
            item["invocation"] = "f" * 32
        return item, self.manager(unit)

    def command(self, argv, end):
        self.events.append("stop-job" if "stop" in argv else "launch-gated-job")
        if "stop" in argv:
            if self.failure == "stop-denied":
                raise b.Unknown("fake stop denied")
            self.stopped = True
        return b""

    def population(self, path):
        if self.failure == "missing-cgroup":
            raise FileNotFoundError("fake missing group")
        return 1 if self.failure == "populated" else 0

    def peer(self, conn, unit, end, expected_pid=None):
        self.events.append("authenticate:" + unit)
        return pin(unit), dict(self.manager(unit), MainPID="101"), 101

    def status(self, fd, session, extra=None):
        self.statuses.append(session.stage)
        self.events.append("status:" + session.stage)

    def gate(self, conn, sub, fd, end):
        assert "status:PINNED_BEFORE_FORK" in self.events
        self.events.append("GO")

    def receive(self, conn, cap, end):
        if cap == 64:
            return b"FETCH " + b.N.encode() + b"\n"
        self.events.append("ACK-EOF")
        return b"partial" if self.failure == "partial-ack" else h.verify_frame(self.frame, True)

    def accept(self, sock, end):
        name = "gate" if "GO" not in self.events else "exchange"
        return FakeConn(self, name)

    def read_result(self, fd, cap, end):
        self.events.append("raw-pipe-EOF")
        assert "close-fd:21" in self.events
        return b"" if self.failure == "missing-wait" else b.canonical(result())

    def execute(self):
        replacements = {"safe_root": lambda: None, "verify_sources": lambda *args: None,
            "listener": lambda *args: FakeConn(self, "listener"), "accept": self.accept,
            "credentials": lambda conn: (101, 1000, 1000), "snapshot": self.snapshot,
            "boot": lambda: subject()["boot"], "peer": self.peer,
            "check_limits": lambda *args: {}, "status": self.status,
            "inventory": lambda *args: {"owned": 1}, "send_gate": self.gate,
            "receive": self.receive, "send": lambda *args: self.events.append("send-frame-or-cleaned"),
            "fixture_identity": lambda fd: [1, 2, 4096], "populated": self.population}
        with patch.multiple(a, **replacements), patch.object(a, "os", FakeOS(self)), \
             patch.object(a.fcntl, "fcntl", return_value=4096), \
             patch.object(a.time, "monotonic", return_value=105.0), patch.object(a.time, "sleep"), \
             patch.object(b, "checked_dir", side_effect=[11, 12, 13]), \
             patch.object(b, "command", side_effect=self.command), \
             patch.object(b, "show", side_effect=lambda unit, end: self.manager(unit)), \
             patch.object(b, "read_fd", side_effect=self.read_result), \
             patch.object(h, "read_fixture", return_value=h.FIXTURE):
            a.controller(100.0, {})
        return self


class DriverTests(unittest.TestCase):
    def test_real_driver_pin_go_pipe_eof_ack_then_unlink(self):
        w = World().execute()
        self.assertNotIn(True, [s.startswith("UNKNOWN") for s in w.statuses], (w.statuses, w.events))
        order = ["open-slot", "pipe", "launch-gated-job", "status:PINNED_BEFORE_FORK", "GO",
                 "close-fd:21", "raw-pipe-EOF", "sealed-slot", "ACK-EOF", "status:ACKED",
                 "stop-job", "unlink:public.bin", "unlink:receipt.slot", "rmdir:" + b.BASE]
        positions = [w.events.index(x) for x in order]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(w.events.count("GO"), 1)
        self.assertFalse(any("release-parent" in x for x in w.events))

    def test_failure_paths_retain_never_unlink_or_stop(self):
        for error in ("changed-invocation", "missing-cgroup", "populated", "missing-wait",
                      "manager-main-not-reaped", "partial-ack"):
            w = World(error).execute()
            with self.subTest(error=error):
                expected = {"changed-invocation": "changed pinned subject", "missing-cgroup": "fake missing group",
                            "populated": "job not empty", "missing-wait": "JSONDecodeError",
                            "manager-main-not-reaped": "manager did not reap main", "partial-ack": "ACK digest/length/EOF"}
                self.assertTrue(w.statuses[-1].startswith("UNKNOWN:"), w.statuses)
                self.assertIn(expected[error], w.statuses[-1])
                self.assertFalse(any(x.startswith("unlink:") or x == "stop-job" for x in w.events))

    def test_synchronous_owned_stop_failure_retains_files(self):
        w = World("stop-denied").execute()
        self.assertIn("ACK-EOF", w.events)
        self.assertIn("fake stop denied", w.statuses[-1])
        self.assertFalse(any(x.startswith("unlink:") for x in w.events))

    def test_cleanup_before_ack_is_refused_even_with_fake_os(self):
        with self.assertRaises(b.Unknown):
            a.cleanup(a.Session(100), 0, 0, 0, 0, None, None, 130)

    def test_child_closes_result_writer_before_body(self):
        fake = types.SimpleNamespace(fork=lambda: 0, close=lambda fd: calls.append(fd))
        calls = []
        with patch.object(a, "os", fake):
            self.assertEqual(a.ChildAPI(7).fork(), 0)
        self.assertEqual(calls, [7])

    def test_peer_credentials_not_sender_claim(self):
        for uid, path in ((999, pin(b.SERVER)["path"]), (1000, "/unrelated")):
            with patch.object(a, "credentials", return_value=(100, uid, 1000)), \
                 patch.object(a, "snapshot", return_value=(pin(b.SERVER), {"MainPID": "100"})), \
                 patch.object(a, "cgroup_path", return_value=path), self.assertRaises(b.Unknown):
                a.peer(None, b.SERVER, 130, 100)


class PacketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected, cls.payload = l.sources()
        cls.boot_source = (l.ROOT / "tiny_bootstrap.py").read_bytes()

    def test_total_staged_source_fits_revised64k_ceiling(self):
        self.assertLessEqual(len(self.payload), 65536)
        self.assertEqual(sum(x[0] for x in self.expected.values()), len(self.payload))
        self.assertEqual(set(self.expected), set(b.FILES))

    def test_exact_managed_ssh_route_two_exchanges_and_no_pty(self):
        vectors = l.plan(self.expected, self.boot_source)
        self.assertEqual(set(vectors), {"fetch", "ack"})
        for argv in vectors.values():
            self.assertEqual(tuple(argv[:-1]), l.SSH)
            self.assertIn("IdentityAgent=/run/user/1000/gcr/ssh", argv)
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("-T", argv)
            self.assertEqual(argv[-2], "ctown-admin@10.0.63.10")
            self.assertLessEqual(len(argv[-1].encode()), 32768)

    def test_inline_programs_compile_without_executing(self):
        vectors = l.plan(self.expected, self.boot_source)
        for argv in vectors.values():
            program = b.shlex.split(argv[-1])[-1]
            ast.parse(program)
        for role, unit in (("controller", b.SERVER), ("job", b.JOB)):
            argv = b.service(unit, role, 100.0, self.expected)
            ast.parse(argv[-1])
            self.assertNotIn("--pipe", argv)
            self.assertNotIn("--wait", argv)
            self.assertIn("--property=KillMode=none", argv)
            self.assertIn("--property=StandardOutput=null", argv)
            if role == "job":
                bindings = [x for x in argv if x.startswith("--property=BindReadOnlyPaths=")]
                self.assertEqual(len(bindings), 1)
                self.assertEqual(len(bindings[0].split("=", 2)[2].split()), 3)

    def test_no_arbitrary_role_or_manifest(self):
        with self.assertRaises(b.Unknown):
            b.service(b.SERVER, "shell", 100.0, self.expected)
        for invalid in ({}, {"x.py": [1, "0" * 64]}, dict(self.expected, extra=[1, "0" * 64])):
            with self.assertRaises(b.Unknown):
                b.manifest_ok(invalid)

    def test_properties_parent160_control96_job64_zero_swap(self):
        for unit, mem, cpu, tasks in ((b.PARENT, 160, 20, 24), (b.CONTROL, 96, 10, 12), (b.JOB, 64, 10, 12)):
            props = b.props(unit)
            self.assertIn("MemoryMax=" + str(mem * 1048576), props)
            self.assertIn("MemorySwapMax=0", props)
            self.assertIn("CPUQuota=" + str(cpu) + "%", props)
            self.assertIn("TasksMax=" + str(tasks), props)

    def test_absent_or_expired_decision_refuses(self):
        for value in ({}, {"authorized": False}):
            with self.assertRaises(b.Unknown):
                l.decision(value, self.expected, 1000)
        value = {"task": l.TASK, "host": h.HOST, "nonce": h.NONCE, "source_hashes": self.expected,
                 "reviewed_head": "a" * 40, "home_record": "fake test only",
                 "not_before": 100, "not_after": 200, "authorized": True,
                 "launcher_sha256": hashlib.sha256((l.ROOT / "tiny_launch.py").read_bytes()).hexdigest()}
        with self.assertRaises(b.Unknown):
            l.decision(value, self.expected, 1000)
        l.decision(value, self.expected, 150)  # fake admission shape, NEVER execution

    def test_received_frame_frozen_before_ack_and_no_transport_retry(self):
        frame = h.make_frame(result(), h.FIXTURE, metadata())
        events = []

        def exchange(argv, payload, cap, end, **kwargs):
            if cap == 8192:
                events.append("FETCH")
                self.assertTrue(kwargs["wait_ready"])
                return frame
            self.assertIn("PERSIST_ACK", events)
            events.append("ACK")
            raise b.Unknown("simulated lost return")

        with patch.object(l, "decision"), patch.object(l, "exchange", side_effect=exchange):
            receipt = l.launch({}, lambda v: events.append("PERSIST_" + v["stage"]))
        self.assertEqual(events.count("FETCH"), 1)
        self.assertEqual(events.count("ACK"), 1)
        self.assertEqual(receipt["stage"], "ACK")
        self.assertEqual(receipt["state"], "UNKNOWN")
        self.assertEqual(bytes.fromhex(receipt["remote_frame"]), frame)

    def test_no_signalling_or_control_handle_paths(self):
        for name in ("tiny_bootstrap.py", "tiny_adapter.py", "tiny_launch.py"):
            source = (l.ROOT / name).read_text()
            tree = ast.parse(source)
            functions = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
            self.assertFalse(functions & {"kill", "killpg", "terminate", "pidfd_open"})
            self.assertNotIn("cgroup.kill", source)
            self.assertNotIn("cgroup.freeze", source)
            self.assertNotIn("cgroup.procs", source)

    def test_local_limits_are_one_cpu256m_no_core32k_file(self):
        calls = []
        fake = types.SimpleNamespace(sched_getaffinity=lambda pid: {2, 3},
                                      sched_setaffinity=lambda pid, cpus: calls.append(cpus))
        with patch.object(l, "os", fake), patch.object(b.resource, "setrlimit", side_effect=lambda k, v: calls.append((k, v))):
            l.local_limits()
        self.assertEqual(calls[0], {2})
        self.assertIn((b.resource.RLIMIT_AS, (256 * 1048576,) * 2), calls)
        self.assertIn((b.resource.RLIMIT_CORE, (0, 0)), calls)
        self.assertIn((b.resource.RLIMIT_FSIZE, (32768, 32768)), calls)

    def test_no_existing_manager_lifetime_no_mutation_or_source_acceptance(self):
        expected, _ = l.sources()
        calls = []
        fake = types.SimpleNamespace(getuid=lambda: 1000, path=types.SimpleNamespace(lexists=lambda p: False))
        with patch.object(b, "os", fake), patch.object(b.resource, "setrlimit"), \
             patch.object(b, "command", side_effect=lambda argv, end: (calls.append(argv) or b"no")):
            with self.assertRaises(b.Unknown):
                b.seed("fetch", expected)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0], ["/usr/bin/loginctl", "show-user", "1000", "--property=Linger", "--value"])

    def test_remote_origin_shared_never_reset_to_ack_client_clock(self):
        with patch.object(b.time, "monotonic", return_value=105.0):
            self.assertEqual(b.remote_origin("fetch", None), 105.0)
            self.assertEqual(b.remote_origin("ack", 100.0), 100.0)
            for wrong in (None, 100, 106.0, 70.0, float("nan")):
                with self.assertRaises(b.Unknown):
                    b.remote_origin("ack", wrong)
            vectors = l.plan(self.expected, self.boot_source, 100.0)
            self.assertIn("100.0", vectors["ack"][-1])

    def test_default_launch_entry_refuses_without_running(self):
        with patch.object(l.sys, "argv", ["tiny_launch.py"]), self.assertRaises(SystemExit):
            l.main()
