"""Changed-input controls only; every OS-shaped control below is an in-memory fake."""
import dataclasses
import hashlib
import json
import os
import unittest

import receipt_protocol as p
import supervisor as s
import tiny_harness as h
from test_supervisor import collect, finish, run


def artifact(data=b"", name="job.log", kind="log"):
    return p.Artifact(name, kind, len(data), hashlib.sha256(data).hexdigest())


def receiver_for(specs, receipt, data=(b"",)):
    r = p.Receiver(specs, receipt)
    for spec, content in zip(specs, data):
        r.push(spec.name, content)
        r.end(spec.name)
    r.push("receipt", receipt)
    r.end("receipt")
    return r


class ReceiverTests(unittest.TestCase):
    def test_success_requires_every_eof(self):
        r = receiver_for((artifact(b"abc"),), b"receipt", (b"abc",))
        self.assertFalse(r.verified)
        r.eof()
        self.assertTrue(r.matches((artifact(b"abc"),), b"receipt"))

    def test_count_and_digest_declarations_not_verification(self):
        r = p.Receiver((artifact(b"abc"),), b"receipt")
        with self.assertRaises(p.InvalidReturn):
            r.eof()
        self.assertFalse(r.verified)

    def test_short_corrupt_and_overlong_artifacts(self):
        for bad in (b"ab", b"abd", b"abcd"):
            r = p.Receiver((artifact(b"abc"),), b"receipt")
            with self.subTest(bad=bad), self.assertRaises(p.InvalidReturn):
                r.push("job.log", bad)
                r.end("job.log")
            self.assertTrue(r.failed)
            self.assertFalse(r.verified)

    def test_receipt_corruption_and_missing_eof(self):
        r = p.Receiver((artifact(),), b"receipt")
        r.end("job.log")
        r.push("receipt", b"receipX")
        with self.assertRaises(p.InvalidReturn):
            r.end("receipt")
        self.assertFalse(r.verified)

    def test_trailing_data_poisoned_even_after_eof(self):
        r = receiver_for((artifact(),), b"receipt")
        r.eof()
        with self.assertRaises(p.InvalidReturn):
            r.push("receipt", b"x")
        self.assertFalse(r.matches((artifact(),), b"receipt"))

    def test_source_length_and_digest_verified(self):
        specs = (artifact(), artifact(b"source", "source.tar", "source"))
        r = receiver_for(specs, b"receipt", (b"", b"source"))
        r.eof()
        self.assertTrue(r.matches(specs, b"receipt"))
        self.assertFalse(r.matches(specs, b"different"))

    def test_positive_names_count_order_and_caps(self):
        for specs in ((), (artifact(name="../foreign"),),
                      (artifact(b"a", "source.tar", "source"),),
                      (artifact(), artifact()),
                      (dataclasses.replace(artifact(), length=63 * p.MIB + 1),)):
            with self.subTest(specs=specs), self.assertRaises(p.InvalidReturn):
                p.Receiver(specs, b"receipt")


class ChangedKernelTests(unittest.TestCase):
    def test_actual125_is_phase_failure_not_output_limit(self):
        model, control = run()
        model.start_job(0)
        model.phase_start(1, "version")
        model.phase_wait(2, "version", s.RawWait(exit_code=125))
        self.assertEqual(model.phases["version"].exit_code, 125)
        self.assertEqual(model.reason, "phase_nonzero")
        self.assertEqual(model.state, "STOPPING")
        self.assertEqual(json.loads(model.receipt())["phase_states"]["install"], "NOT_ATTEMPTED")
        self.assertEqual(control.actions, ["TERM"])
        with self.assertRaises(s.Refused):
            model.phase_start(3, "install")

    def test_missing_stdout_eof_blocks_collection(self):
        model, control = run()
        control.populated, control.raw_wait = 0, s.RawWait(exit_code=0)
        model.tick(10)
        with self.assertRaises(s.Refused):
            model.prepare_collection(11, (artifact(),))
        self.assertTrue(control.parent_held)

    def test_receipt_hash_only_is_not_ack(self):
        model, control = run()
        finish(model, control)
        receipt = model.prepare_collection(11, (artifact(),))
        with self.assertRaises(s.Refused):
            model.acknowledge_collection(12, hashlib.sha256(receipt).hexdigest())
        self.assertFalse(json.loads(model.receipt())["receiver_verified"])
        self.assertTrue(control.job_scratch)

    def test_kernel_requires_real_receiver_eof(self):
        model, control = run()
        model.output(1, b"abc")
        finish(model, control)
        specs = (artifact(b"abc"),)
        receipt = model.prepare_collection(11, specs)
        r = receiver_for(specs, receipt, (b"abc",))
        with self.assertRaises(s.Refused):
            model.acknowledge_collection(12, r)
        r.eof()
        model.acknowledge_collection(13, r)
        self.assertTrue(model.receipt_collected)

    def test_log_and_source_origin_digest(self):
        model, control = run()
        model.output(1, b"abc")
        finish(model, control)
        with self.assertRaises(s.Refused):
            model.prepare_collection(11, (artifact(b"abd"),))
        model.source_output(11, b"source", eof=True)
        with self.assertRaises(s.Refused):
            model.prepare_collection(11, (artifact(b"abc"), artifact(b"wrong!", "source.tar", "source")))
        self.assertTrue(control.parent_held)

    def test_count_only_collection_rejected(self):
        model, control = run()
        finish(model, control)
        with self.assertRaises(s.Refused):
            model.prepare_collection(11, 0)


class FakeOS:
    O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW, O_CLOEXEC, O_RDWR = 1, 2, 4, 8, 16, 32
    WNOHANG = 1
    WIFEXITED, WEXITSTATUS = staticmethod(os.WIFEXITED), staticmethod(os.WEXITSTATUS)
    WIFSIGNALED, WTERMSIG = staticmethod(os.WIFSIGNALED), staticmethod(os.WTERMSIG)

    def __init__(self, status=23 << 8, wait=True):
        self.status, self.wait = status, wait
        self.actions = []
        self.data = bytearray()

    def open(self, name, flags, mode, dir_fd):
        self.actions.append(("open", name, flags, mode, dir_fd))
        return 7

    def write(self, fd, data):
        self.actions.append(("write", fd, len(data)))
        self.data.extend(data)
        return len(data)

    def close(self, fd):
        self.actions.append(("close", fd))

    def ftruncate(self, fd, length):
        self.data = bytearray(length)
        self.actions.append(("allocate", fd, length))

    def pwrite(self, fd, data, offset):
        self.data[offset:offset + len(data)] = data
        self.actions.append(("pwrite", fd, len(data), offset))
        return len(data)

    def getpid(self):
        return 100

    def getppid(self):
        return 99

    def fork(self):
        self.actions.append(("fake_fork",))
        return 101

    def waitpid(self, pid, flags):
        return (pid, self.status) if self.wait else (0, 0)


def metadata():
    parent = "/user.slice/user-1000.slice/user@1000.service/frontend112p" + h.NONCE + ".slice"
    return {"boot_id": "12345678-1234-1234-1234-123456789abc",
            "controller_invocation": "a" * 32, "job_invocation": "b" * 32,
            "parent_cgroup": parent, "job_cgroup": parent + "/frontend112p" + h.NONCE + "job.service",
            "parent_inode": 100, "job_inode": 101, "parent_retained": True,
            "job_populated": 0, "manager_main_code": 1, "manager_main_status": 0,
            "manager_exec_main_pid": 100,
            "start_monotonic": 100, "observed_monotonic": 105,
            "ancestor_check": "EXACT_LIMITS_OBSERVED"}


def fake_result():
    return h.job_reaper(FakeOS(), lambda: 100, lambda _: None, 5, 100)


class TinyHarnessTests(unittest.TestCase):
    def test_default_live_entry_refuses(self):
        with self.assertRaises(h.ProbeBlocked):
            h.live_launch()

    def test_synthetic_child_exact4096_exit23_fake_only(self):
        api = FakeOS()
        self.assertEqual(h.child_body(api, 5), 23)
        self.assertEqual(bytes(api.data), b"A" * 4096)
        self.assertEqual(api.actions[0][1], "public.bin")
        self.assertEqual(api.actions[-1], ("close", 7))

    def test_real_wait_semantics_with_fake_wait23(self):
        result = fake_result()
        h.validate_result(result)
        self.assertEqual(result["raw_exit"], 23)
        self.assertEqual(result["wait_pid"], result["child_pid"])
        self.assertNotEqual(result["reaper_pid"], result["child_pid"])

    def test_no_actual_wait_is_unknown(self):
        result = h.job_reaper(FakeOS(wait=False), lambda: 100, lambda _: None, 5, 100)
        self.assertEqual(result["state"], "UNKNOWN")
        self.assertIsNone(result["raw_exit"])
        with self.assertRaises(h.ProbeBlocked):
            h.validate_result(result)

    def test_manager0_does_not_invent_child23(self):
        result = h.job_reaper(FakeOS(status=0), lambda: 100, lambda _: None, 5, 100)
        with self.assertRaises(h.ProbeBlocked):
            h.validate_result(result)

    def test_fixture_and_frame_verified_after_eof(self):
        frame = h.make_frame(fake_result(), h.FIXTURE, metadata())
        with self.assertRaises(h.ProbeBlocked):
            h.verify_frame(frame, False)
        ack = h.verify_frame(frame, True)
        self.assertTrue(h.ack_matches(frame, ack, True))
        self.assertFalse(h.ack_matches(frame, ack, False))
        self.assertLessEqual(len(frame), h.FRAME_MAX)
        self.assertLessEqual(len(ack), 160)

    def test_corrupt_short_trailing_fixture_never_acked(self):
        frame = h.make_frame(fake_result(), h.FIXTURE, metadata())
        for bad in (frame[:-1], frame + b"x", frame[:-1] + b"B"):
            with self.subTest(length=len(bad)), self.assertRaises(h.ProbeBlocked):
                h.verify_frame(bad, True)

    def test_foreign_cgroup_and_changed_identity_fields(self):
        for field, value in (("job_cgroup", "/foreign"), ("parent_inode", 0),
                             ("boot_id", "invalid"), ("job_invocation", "x"),
                             ("job_populated", 1), ("observed_monotonic", 122),
                             ("manager_exec_main_pid", 999), ("manager_main_status", True)):
            with self.subTest(field=field), self.assertRaises(h.ProbeBlocked):
                h.make_frame(fake_result(), h.FIXTURE, dict(metadata(), **{field: value}))

    def test_preallocated_independent_slot_is_reused(self):
        api = FakeOS()
        fd = h.allocate_slot(api, 6)
        self.assertEqual(len(api.data), 16384)
        frame = h.make_frame(fake_result(), h.FIXTURE, metadata())
        h.write_slot(api, fd, frame)
        self.assertEqual(len(api.data), 16384)
        self.assertEqual(bytes(api.data[4:4 + len(frame)]), frame)
        self.assertEqual(len([a for a in api.actions if a[0] == "open"]), 1)

    def test_no_fixture_delete_before_ack(self):
        frame = h.make_frame(fake_result(), h.FIXTURE, metadata())
        hold = h.Retention(frame)
        with self.assertRaises(h.ProbeBlocked):
            hold.owner_cleanup_plan(True, 0)
        hold.acknowledge(h.verify_frame(frame, True), True)
        with self.assertRaises(h.ProbeBlocked):
            hold.owner_cleanup_plan(True, 1)
        plan = hold.owner_cleanup_plan(True, 0)
        self.assertEqual(plan[0], "unlink_owned_idle_public.bin")
        self.assertEqual(plan[-1], "release_owned_parent_last")

    def test_lost_ack_is_owner_only_no_automatic_recovery(self):
        frame = h.make_frame(fake_result(), h.FIXTURE, metadata())
        hold = h.Retention(frame)
        with self.assertRaises(h.ProbeBlocked):
            hold.acknowledge(b"", False)
        self.assertEqual(hold.state, "UNKNOWN")
        with self.assertRaises(h.ProbeBlocked):
            hold.acknowledge(h.verify_frame(frame, True), True)
        with self.assertRaises(h.ProbeBlocked):
            hold.owner_cleanup_plan(True, 0)
