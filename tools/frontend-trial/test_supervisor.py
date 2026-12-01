"""Stdlib, pure in-memory tests. Never import or execute the producer attachments."""
import dataclasses
import hashlib
import io
import json
from pathlib import Path
import tarfile
import unittest

import supervisor as s


def bundle(entries=(("web/public.txt", b"public"),), kind=tarfile.REGTYPE):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.size = len(data) if kind == tarfile.REGTYPE else 0
            member.mode = 0o644
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = "../foreign"
            archive.addfile(member, io.BytesIO(data) if member.size else None)
    return out.getvalue()


def approval(archive, paths=("web/public.txt",)):
    approved = s.ApprovedSource("a" * 40, hashlib.sha256(archive).hexdigest(), paths)
    header = json.dumps({"revision": approved.revision, "paths": list(paths),
                         "tar_sha256": approved.tar_sha256}).encode() + b"\n"
    return header, approved


def run(mode="gates", start=0):
    identity = s.Identity("a" * 32, "b" * 32, "c" * 32, 123)
    control = s.FakeControl(identity)
    return s.Supervisor(control, identity, start, mode), control


def finish(model, control, raw=s.RawWait(exit_code=0), now=10):
    control.populated, control.raw_wait = 0, raw
    model.tick(now)
    if model.state == "IDLE":
        model.output_eof(now)


def collect(model, now=11, logs=None, source=0):
    if logs is None:
        logs = model.log_bytes
    log_data = model.tail[-logs:] if logs else b""
    specs = [s.Artifact("job.log", "log", logs, hashlib.sha256(log_data).hexdigest())]
    chunk = b"x" * s.CHUNK_MAX
    if source:
        for offset in range(0, source, len(chunk)):
            model.source_output(now, chunk[:min(len(chunk), source - offset)])
        model.source_output(now, b"", eof=True)
        specs.append(s.Artifact("source.tar", "source", source, model.source_digest.hexdigest()))
    receipt = model.prepare_collection(now, tuple(specs))
    receiver = s.Receiver(tuple(specs), receipt)
    receiver.push("job.log", log_data)
    receiver.end("job.log")
    if source:
        for offset in range(0, source, len(chunk)):
            receiver.push("source.tar", chunk[:min(len(chunk), source - offset)])
        receiver.end("source.tar")
    receiver.push("receipt", receipt)
    receiver.end("receipt")
    receiver.eof()
    model.acknowledge_collection(now, receiver)


class TransferTests(unittest.TestCase):
    def test_regular_positive_manifest(self):
        archive = bundle()
        header, approved = approval(archive)
        files = s.validate_transfer(header, archive, approved)
        self.assertEqual([(x.name, x.data, x.executable) for x in files],
                         [("web/public.txt", b"public", False)])

    def test_header_bound(self):
        archive = bundle()
        _, approved = approval(archive)
        with self.assertRaises(s.Refused):
            s.validate_transfer(b"x" * (s.HEADER_MAX + 1), archive, approved)

    def test_header_frame_and_duplicate_keys(self):
        archive = bundle()
        header, approved = approval(archive)
        for bad in (header[:-1], header + b"\n", b'{"paths":[],"paths":[]}\n', b'[]\n',
                    b'{broken}\n', b'\xff\n'):
            with self.subTest(header=bad[:40]), self.assertRaises(s.Refused):
                s.validate_transfer(bad, archive, approved)

    def test_archive_bound(self):
        archive = bundle()
        header, approved = approval(archive)
        with self.assertRaises(s.Refused):
            s.validate_transfer(header, b"x" * (s.SOURCE_MAX + 1), approved)

    def test_digest(self):
        archive = bundle()
        header, approved = approval(archive)
        with self.assertRaises(s.Refused):
            s.validate_transfer(header, archive[:-1] + b"x", approved)

    def test_header_cannot_approve_itself(self):
        archive = bundle()
        header, approved = approval(archive)
        value = json.loads(header)
        for field, change in (("paths", ["foreign.txt"]), ("revision", "b" * 40),
                              ("tar_sha256", "0" * 64), ("extra", True)):
            changed = dict(value, **{field: change})
            with self.subTest(field=field), self.assertRaises(s.Refused):
                s.validate_transfer(json.dumps(changed).encode() + b"\n", archive, approved)

    def test_traversal_and_protected_classes(self):
        for name in ("../foreign", "/absolute", "a/../foreign", "a//b", "./a", ".",
                     "a\\b", "a/", "a\nlog", "a/.env.local", "a/private.pem.txt",
                     "a/token.key.old", "a/a.p12", "a/a.pfx", "credentials.txt",
                     "secrets/file", ".ssh/file", ".aws/file", ".gnupg/file",
                     ".git/index", ".claude/file", ".agents/file", ".config/opencode/file"):
            with self.subTest(name=name), self.assertRaises(s.Refused):
                s.safe_path(name)

    def test_path_length_and_depth(self):
        for name in ("a" * 241, "/".join(["a"] * 13)):
            with self.subTest(name=name), self.assertRaises(s.Refused):
                s.safe_path(name)

    def test_manifest_type_count_duplicates_prefix(self):
        for paths in ((), ("a",) * 701, ("a", "a"), ("a", "a/b"), (5,)):
            with self.subTest(paths=str(paths)[:30]), self.assertRaises(s.Refused):
                s.ApprovedSource("a" * 40, "0" * 64, paths).validate()

    def test_links_devices_fifo_directories_refused(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
                     tarfile.FIFOTYPE, tarfile.DIRTYPE):
            archive = bundle(kind=kind)
            header, approved = approval(archive)
            with self.subTest(kind=kind), self.assertRaises(s.Refused):
                s.validate_transfer(header, archive, approved)

    def test_duplicate_tar_member(self):
        archive = bundle((("web/public.txt", b"1"), ("web/public.txt", b"2")))
        header, approved = approval(archive)
        with self.assertRaises(s.Refused):
            s.validate_transfer(header, archive, approved)

    def test_missing_and_unlisted_files(self):
        archive = bundle()
        for paths in (("other",), ("web/public.txt", "missing")):
            header, approved = approval(archive, paths)
            with self.subTest(paths=paths), self.assertRaises(s.Refused):
                s.validate_transfer(header, archive, approved)

    def test_expansion_before_read(self):
        member = tarfile.TarInfo("web/public.txt")
        member.size = s.SOURCE_MAX + 1
        archive = member.tobuf(format=tarfile.USTAR_FORMAT) + b"\0" * 1024
        header, approved = approval(archive)
        with self.assertRaisesRegex(s.Refused, "expansion"):
            s.validate_transfer(header, archive, approved)

    def test_compressed_and_short_tar_rejected(self):
        for archive in (b"not a tar", b"\x1f\x8b" + b"x" * 1024):
            header, approved = approval(archive)
            with self.subTest(archive=archive[:10]), self.assertRaises(s.Refused):
                s.validate_transfer(header, archive, approved)

    def test_pax_metadata_rejected(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as archive:
            member = tarfile.TarInfo("web/public.txt")
            member.pax_headers = {"comment": "unapproved metadata"}
            archive.addfile(member, io.BytesIO())
        archive = out.getvalue()
        header, approved = approval(archive)
        with self.assertRaises(s.Refused):
            s.validate_transfer(header, archive, approved)


class SupervisorTests(unittest.TestCase):
    def test_candidate_exact_limits(self):
        self.assertEqual(s.PARENT.memory_mib, s.JOB.memory_mib + s.CONTROLLER.memory_mib)
        self.assertEqual(s.PARENT.cpu_quota, s.JOB.cpu_quota + s.CONTROLLER.cpu_quota)
        self.assertEqual(s.PARENT.tasks, s.JOB.tasks + s.CONTROLLER.tasks)
        self.assertTrue(all(x.swap == 0 for x in (s.PARENT, s.JOB, s.CONTROLLER)))

    def test_reject_other_controls(self):
        class PretendLive(s.FakeControl):
            pass
        model, control = run()
        with self.assertRaises(s.Refused):
            s.Supervisor(PretendLive(control.identity), model.identity)

    def test_live_always_blocked(self):
        with self.assertRaises(s.CapabilityBlocked):
            s.live_launch()

    def test_remaining_runtime_includes_staging(self):
        model, _ = run(start=100)
        self.assertEqual(model.start_job(140), 1100)
        self.assertEqual(model.deadline, 1300)

    def test_staging_stops_at_inclusive_1140(self):
        model, control = run()
        with self.assertRaises(s.Refused):
            model.start_job(1140)
        self.assertEqual(control.actions, ["TERM"])
        self.assertEqual(model.reason, "deadline")

    def test_phase_order_and_concurrency(self):
        model, _ = run()
        model.start_job(1)
        with self.assertRaises(s.Refused):
            model.phase_start(2, "test")
        model.phase_start(2, "version")
        with self.assertRaises(s.Refused):
            model.phase_start(3, "install")
        model.phase_wait(3, "version", s.RawWait(exit_code=0))
        with self.assertRaises(s.Refused):
            model.phase_wait(3, "version", s.RawWait(exit_code=0))
        model.phase_start(4, "install")

    def test_term_grace_and_kill_do_not_prove_exit(self):
        model, control = run()
        model.start_job(0)
        model.tick(1140)
        model.tick(1149)
        self.assertEqual(control.actions, ["TERM"])
        model.tick(1150)
        model.tick(1199)
        self.assertEqual(control.actions, ["TERM", "KILL"])
        self.assertEqual(control.populated, 1)
        model.tick(1200)
        self.assertEqual(model.state, "UNSETTLED")
        self.assertTrue(control.parent_held)

    def test_late_tick_does_not_extend_deadline_or_grace(self):
        model, control = run()
        model.tick(1190)
        self.assertEqual(control.actions, ["KILL"])
        self.assertEqual(model.kill_at, 1150)

    def test_early_failure_gets_ten_seconds(self):
        model, control = run()
        model.stop(3, "scratch_full")
        model.tick(12)
        self.assertEqual(control.actions, ["TERM"])
        model.tick(13)
        self.assertEqual(control.actions, ["TERM", "KILL"])

    def test_clock_regression_and_nan_refused(self):
        model, _ = run()
        model.tick(3)
        for bad in (2, float("nan"), float("inf")):
            with self.subTest(bad=bad), self.assertRaises(s.Refused):
                model.tick(bad)

    def test_identity_reuse_no_signal(self):
        for field, value in (("boot", "d" * 32), ("invocation", "e" * 32),
                             ("cgroup_inode", 987), ("run", "f" * 32)):
            model, control = run()
            control.identity = dataclasses.replace(control.identity, **{field: value})
            model.tick(1140)
            with self.subTest(field=field):
                self.assertEqual(model.state, "UNKNOWN")
                self.assertEqual(control.actions, [])
                self.assertEqual(control.foreign_sentinel, b"untouched foreign lane")

    def test_transport_silence_never_exit(self):
        model, control = run()
        control.known = False
        model.tick(5)
        control.known = True
        control.populated, control.raw_wait = 0, s.RawWait(exit_code=0)
        model.tick(10)
        self.assertEqual(model.state, "UNKNOWN")
        self.assertIsNone(model.raw_wait)
        with self.assertRaises(s.Refused):
            model.cleanup(11)
        self.assertTrue(control.parent_held)

    def test_host_loss_at_final_deadline_unknown(self):
        model, control = run()
        control.known = False
        model.tick(1200)
        self.assertEqual(model.state, "UNKNOWN")

    def test_changed_or_swap_enabled_limits(self):
        for field, limit in (("parent_limits", dataclasses.replace(s.PARENT, swap=1)),
                             ("job_limits", dataclasses.replace(s.JOB, memory_mib=7000)),
                             ("controller_limits", dataclasses.replace(s.CONTROLLER, tasks=99))):
            model, control = run()
            setattr(control, field, limit)
            model.tick(1)
            with self.subTest(field=field):
                self.assertEqual(model.state, "UNKNOWN")
                self.assertEqual(control.actions, [])

    def test_lost_parent_refuses_operations(self):
        model, control = run()
        control.parent_held = False
        model.tick(1)
        self.assertEqual(model.state, "UNKNOWN")
        self.assertEqual(control.actions, [])

    def test_oom_preserves_actual_wait_not_fabricated_137(self):
        model, control = run()
        model.stop(1, "oom")
        finish(model, control, s.RawWait(signal=9))
        receipt = json.loads(model.receipt())
        self.assertEqual(receipt["raw_job_wait"], {"exit_code": None, "signal": 9})
        self.assertEqual(receipt["controller_reason"], "oom")
        self.assertEqual(receipt["oom_events"], 1)
        self.assertFalse(receipt["mock_passed"])
        self.assertTrue(control.parent_held)

    def test_full_tmpfs_receipt_independent(self):
        model, control = run()
        model.stop(1, "scratch_full")
        finish(model, control, s.RawWait(exit_code=1))
        self.assertIn(b'scratch_full', model.receipt())
        self.assertLess(len(model.receipt()) + len(model.tail), s.CONTROL_MAX)
        collect(model)
        self.assertTrue(control.job_scratch)
        self.assertTrue(control.parent_held)

    def test_pids_failure_separate_from_raw_wait(self):
        model, control = run()
        model.stop(1, "pids_limit")
        finish(model, control, s.RawWait(exit_code=2))
        receipt = json.loads(model.receipt())
        self.assertEqual(receipt["controller_reason"], "pids_limit")
        self.assertEqual(receipt["raw_job_wait"]["exit_code"], 2)

    def test_output_aggregate_bound_tail_and_incomplete(self):
        model, control = run()
        chunk = b"x" * s.CHUNK_MAX
        for _ in range(s.LOG_MAX // len(chunk)):
            self.assertEqual(model.output(1, chunk), chunk)
        self.assertEqual(model.output(2, b"overflow"), b"")
        self.assertEqual(model.log_bytes, s.LOG_MAX)
        self.assertEqual(len(model.tail), s.TAIL_MAX)
        self.assertFalse(model.logs_complete)
        self.assertEqual(model.reason, "output_limit")
        self.assertEqual(control.actions, ["TERM"])

    def test_output_read_buffer_bound(self):
        model, _ = run()
        with self.assertRaises(s.Refused):
            model.output(1, b"x" * (s.CHUNK_MAX + 1))

    def test_empty_population_without_wait_is_unsettled(self):
        model, control = run()
        control.populated = 0
        model.tick(1)
        self.assertEqual(model.state, "UNSETTLED")
        self.assertIsNone(json.loads(model.receipt())["raw_job_wait"])

    def test_raw_wait_does_not_prove_empty_cgroup(self):
        model, control = run()
        control.raw_wait = s.RawWait(exit_code=0)
        model.tick(1)
        with self.assertRaises(s.Refused):
            model.prepare_collection(2, ())
        self.assertTrue(control.job_scratch)

    def test_partial_receipt_no_cleanup(self):
        model, control = run()
        finish(model, control)
        model.prepare_collection(11, (s.Artifact("job.log", "log", 0,
                                               hashlib.sha256(b"").hexdigest()),))
        for ack in (None, "", "0" * 64):
            with self.subTest(ack=ack), self.assertRaises(s.Refused):
                model.acknowledge_collection(11, ack)
        with self.assertRaises(s.Refused):
            model.cleanup(12)
        self.assertTrue(control.parent_held and control.job_scratch)

    def test_cleanup_order_foreign_sentinel_parent_retained(self):
        model, control = run()
        finish(model, control)
        self.assertTrue(control.parent_held)
        collect(model)
        self.assertTrue(control.parent_held)
        self.assertEqual(control.actions, [])
        model.cleanup(12)
        self.assertEqual(control.actions, ["unlink_owned_idle_job", "unlink_owned_control",
                                           "release_owned_parent"])
        self.assertEqual(control.foreign_sentinel, b"untouched foreign lane")
        self.assertEqual(model.state, "RELEASED")
        with self.assertRaises(s.Refused):
            model.start_job(13)

    def test_reuse_between_collection_and_cleanup(self):
        model, control = run()
        finish(model, control)
        collect(model)
        control.identity = dataclasses.replace(control.identity, invocation="f" * 32)
        with self.assertRaises(s.Refused):
            model.cleanup(12)
        self.assertEqual(model.state, "UNKNOWN")
        self.assertEqual(control.actions, [])
        self.assertTrue(control.job_scratch and control.parent_held)

    def test_busy_again_after_collection_no_delete(self):
        model, control = run()
        finish(model, control)
        collect(model)
        control.populated, control.raw_wait = 1, None
        with self.assertRaises(s.Refused):
            model.cleanup(12)
        self.assertEqual(control.actions, [])
        self.assertTrue(control.job_scratch)

    def test_collection_deadline_parent_retained(self):
        model, control = run()
        finish(model, control)
        with self.assertRaises(s.Refused):
            model.prepare_collection(1200, ())
        self.assertEqual(model.state, "UNSETTLED")
        self.assertTrue(control.parent_held)

    def test_return_source_bound_and_metadata_margin(self):
        model, control = run()
        finish(model, control)
        model.source_bytes = 17 * s.MIB  # boundary fixture, no large disk allocation
        with self.assertRaises(s.Refused):
            model.source_output(11, b"x")
        model.source_bytes = 0
        collect(model, source=17 * s.MIB)
        self.assertLessEqual(model.return_bytes, s.RETURN_MAX)

    def test_selected_logs_incomplete_never_pass(self):
        model, control = run()
        model.output(1, b"complete raw stream")
        finish(model, control)
        collect(model, logs=0)
        receipt = json.loads(model.receipt())
        self.assertFalse(receipt["logs_complete"])
        self.assertFalse(receipt["evidence_complete"])
        self.assertFalse(receipt["mock_passed"])

    def test_required_phases_and_raw_nonzero(self):
        for bad in (None, "lint"):
            model, control = run()
            model.start_job(0)
            for phase in model.phase_order:
                model.phase_start(1, phase)
                model.phase_wait(1, phase, s.RawWait(exit_code=1 if phase == bad else 0))
                if phase == bad:
                    with self.assertRaises(s.Refused):
                        model.phase_start(2, "build")
                    break
            finish(model, control)
            self.assertFalse(json.loads(model.receipt())["mock_passed"])
            collect(model)
            receipt = json.loads(model.receipt())
            with self.subTest(bad=bad):
                self.assertEqual(receipt["evidence_complete"], bad is None)
                self.assertEqual(receipt["mock_passed"], bad is None)
                self.assertEqual(receipt["evidence"], "MOCK_ONLY")

    def test_format_receipt_not_gates_acceptance(self):
        model, control = run(mode="format")
        model.start_job(0)
        for phase in model.phase_order:
            model.phase_start(1, phase)
            model.phase_wait(1, phase, s.RawWait(exit_code=0))
        finish(model, control)
        self.assertFalse(json.loads(model.receipt())["mock_passed"])
        collect(model, source=1)
        self.assertTrue(json.loads(model.receipt())["mock_passed"])
        self.assertNotIn("test", model.phases)

    def test_missing_phase_never_complete(self):
        model, control = run()
        finish(model, control)
        receipt = json.loads(model.receipt())
        self.assertFalse(receipt["evidence_complete"])
        self.assertFalse(receipt["mock_passed"])

    def test_raw_wait_validation(self):
        for wait in (s.RawWait(), s.RawWait(exit_code=0, signal=9),
                     s.RawWait(exit_code=-1), s.RawWait(exit_code=True), s.RawWait(signal=0)):
            with self.subTest(wait=wait), self.assertRaises(s.Refused):
                wait.validate()


class StaticTests(unittest.TestCase):
    def test_no_os_control_or_network_imports(self):
        import ast
        source = Path(__file__).with_name("supervisor.py").read_text()
        tree = ast.parse(source)
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(x.name.split(".")[0] for x in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add(node.module.split(".")[0])
        self.assertEqual(imports, {"dataclasses", "hashlib", "io", "json", "math",
                                   "pathlib", "re", "tarfile", "receipt_protocol"})
        self.assertNotIn("assert ", source)  # production guards survive python -O

    def test_frozen_manifest_metadata_only(self):
        manifest = json.loads(Path(__file__).with_name("source-manifest.json").read_text())
        self.assertEqual(manifest["operately_task"], s.TASK)
        self.assertEqual(len(manifest["inputs"]), 5)
        self.assertTrue(all(len(x["sha256"]) == 64 for x in manifest["inputs"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
