"""Run only the pure stdlib model tests, in-process under an existing Linux route.

No child process, real unit, cgroup, namespace, transfer, network or job signals.
Usage: python3 -I -B tools/frontend-trial/limited_tests.py RUN_ID [followup|adapter]
Receipts/logs are exclusive-created inside this subtree; existing files are refused.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parent
MIB = 1024**2


def main():
    if len(sys.argv) not in (2, 3) or not re.fullmatch(r"[a-z0-9-]{1,32}", sys.argv[1]):
        raise SystemExit("expected unique bounded RUN_ID [followup|adapter]")
    group = sys.argv[2] if len(sys.argv) == 3 else "original"
    if group not in {"original", "followup", "adapter", "adapter-remaining", "adapter-final", "adapter-packet", "adapter-bindings", "adapter-inventory", "adapter-release", "adapter-mount", "adapter-cleanup"}:
        raise SystemExit("unsupported test group")
    run_id = sys.argv[1]
    # One CPU, not a quota across several CPUs. No setup/server/cgroup process.
    available = os.sched_getaffinity(0)
    if not available:
        raise SystemExit("NOT RUN: no existing permitted affinity route")
    os.sched_setaffinity(0, {min(available)})
    for kind, bound in ((resource.RLIMIT_AS, 256 * MIB), (resource.RLIMIT_CPU, 50),
                        (resource.RLIMIT_NPROC, 32), (resource.RLIMIT_NOFILE, 32),
                        (resource.RLIMIT_FSIZE, 512 * 1024), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(kind, (bound, bound))
    signal.alarm(55)  # internal wall bound; also invoke with existing timeout 60s
    sys.dont_write_bytecode = True
    before = sum(p.stat().st_size for p in ROOT.iterdir() if p.is_file())
    if before + 2 * MIB > 32 * MIB:
        raise SystemExit("NOT RUN: own-tree disk headroom insufficient")
    output = ROOT / ("mock-" + run_id + ".log")
    receipt = ROOT / ("mock-" + run_id + ".json")
    if output.exists() or output.is_symlink() or receipt.exists() or receipt.is_symlink():
        raise SystemExit("NOT RUN: output identity already exists")

    def audit(event, args):
        if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn")) or event in {
                "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.kill", "os.killpg",
                "os.remove", "os.rmdir", "os.rename", "os.mkdir", "os.link", "os.symlink"}:
            raise RuntimeError("pure-test side effect refused: " + event)
        if event == "open":
            path, mode, flags = args
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if writing and (not isinstance(path, (str, bytes, os.PathLike)) or
                            Path(os.fsdecode(path)).absolute() not in {output, receipt}):
                raise RuntimeError("pure-test write refused")

    sys.addaudithook(audit)
    start = time.monotonic()
    with output.open("x", encoding="utf-8") as log, contextlib.redirect_stdout(log), \
            contextlib.redirect_stderr(log):
        if group == "adapter-cleanup":
            unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter.py")
            suite = unittest.defaultTestLoader.loadTestsFromName("test_adapter.DriverTests")
        elif group == "adapter-mount":
            suite = unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter_mount.py")
        elif group == "adapter-release":
            suite = unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter_release.py")
        elif group == "adapter-inventory":
            unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter_io.py")
            suite = unittest.defaultTestLoader.loadTestsFromName(
                "test_adapter_io.IOTests.test_inventory_directory_size_change_not_identity_change")
        elif group == "adapter-bindings":
            unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter.py")
            suite = unittest.defaultTestLoader.loadTestsFromName(
                "test_adapter.PacketTests.test_inline_programs_compile_without_executing")
        elif group == "adapter-packet":
            unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter.py")
            suite = unittest.defaultTestLoader.loadTestsFromName("test_adapter.PacketTests")
        elif group == "adapter-final":
            unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter.py")
            suite = unittest.defaultTestLoader.loadTestsFromNames([
                "test_adapter.DriverTests", "test_adapter.PacketTests"])
        elif group == "adapter-remaining":
            unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter*.py")
            suite = unittest.defaultTestLoader.loadTestsFromNames([
                "test_adapter.DriverTests", "test_adapter.PacketTests", "test_adapter_io"])
        elif group == "adapter":
            suite = unittest.defaultTestLoader.discover(str(ROOT), pattern="test_adapter.py")
        elif group == "followup":
            # Load path via stdlib discover, but do not rerun unchanged transfer tests.
            unittest.defaultTestLoader.discover(str(ROOT), pattern="test_followup.py")
            suite = unittest.defaultTestLoader.loadTestsFromNames([
                "test_supervisor.SupervisorTests",
                "test_supervisor.StaticTests.test_no_os_control_or_network_imports",
                "test_followup"])
        else:
            suite = unittest.defaultTestLoader.discover(str(ROOT), pattern="test_supervisor.py")
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    value = {"evidence": "MOCK_ONLY_NOT_SYSTEMD_PROOF", "run_id": run_id, "group": group,
             "task": "prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy",
             "tests_run": result.testsRun, "failures": len(result.failures),
             "errors": len(result.errors), "skipped": len(result.skipped),
             "success": result.wasSuccessful(), "wall_seconds": time.monotonic() - start,
             "max_rss_kib": usage.ru_maxrss, "cpu_seconds": usage.ru_utime + usage.ru_stime,
             "affinity_count": len(os.sched_getaffinity(0)), "memory_limit_bytes": 256 * MIB,
             "process_limit": 32, "new_disk_max_bytes": MIB,
             "actual_output_bytes": output.stat().st_size,
             "route": "single process affinity + Linux rlimits + alarm + audited no-write/no-network test code",
             "limitations": "RLIMIT_AS bounds address space, not cgroup charged memory; RLIMIT_NPROC is per real UID, not a cgroup; no children/threads are created; audit hook is a regression guard, not a hostile-code sandbox"}
    encoded = json.dumps(value, sort_keys=True, indent=2) + "\n"
    if len(encoded.encode()) > 16 * 1024:
        raise SystemExit("receipt size exceeded")
    with receipt.open("x", encoding="utf-8") as out:
        out.write(encoded)
    print(json.dumps(value, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
