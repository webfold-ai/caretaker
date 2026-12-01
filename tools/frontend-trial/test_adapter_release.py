"""Final owner release source, with every manager/fs/process leaf replaced."""
import io
import types
import unittest
from unittest.mock import patch

import tiny_bootstrap as b
from test_adapter import subject


class ReleaseTests(unittest.TestCase):
    def exercise(self, failure=None):
        sub, events = subject(), []
        boot = sub["boot"]
        if failure == "boot":
            boot = "changed"

        def show(unit, end):
            key = {b.SERVER: "controller", b.ANCHOR: "anchor", b.CONTROL: "control", b.PARENT: "parent"}[unit]
            value = sub[key]
            return {"InvocationID": "f" * 32 if failure == "invocation" else value["invocation"],
                    "ControlGroup": value["path"], "MainPID": "100" if failure == "not-reaped" else "0",
                    "ExecMainPID": "999" if failure == "historical-pid" else "100",
                    "ExecMainCode": "1", "ExecMainStatus": "0"}

        def stat(path, **kwargs):
            found = next(v for v in sub.values() if isinstance(v, dict) and
                         "/sys/fs/cgroup" + v["path"] == path)
            device, node = found["inode"]
            if failure == "inode":
                node += 1
            return types.SimpleNamespace(st_dev=device, st_ino=node)

        def opened(path, **kwargs):
            if "boot_id" in path:
                return io.StringIO(boot)
            is_parent = path == "/sys/fs/cgroup" + sub["parent"]["path"] + "/cgroup.events"
            return io.StringIO("populated 1" if failure == "parent-populated" and is_parent else "populated 0")

        fake_os = types.SimpleNamespace(path=types.SimpleNamespace(lexists=lambda p: failure == "files-remain"),
                                        stat=stat, write=lambda fd, data: events.append(("reply", data)))
        with patch.object(b, "os", fake_os), patch.object(b, "open", side_effect=opened, create=True), \
             patch.object(b, "show", side_effect=show), patch.object(b.time, "sleep"), \
             patch.object(b, "deadline", return_value=1), \
             patch.object(b, "command", side_effect=lambda argv, end: events.append(argv)):
            if failure:
                with self.assertRaises(b.Unknown):
                    b.release(sub, 130)
            else:
                b.release(sub, 130)
        return events

    def test_release_empty_parent_last_only_after_all_identities(self):
        events = self.exercise()
        units = [event[-1] for event in events[:-1]]
        self.assertEqual(units, [b.SERVER, b.ANCHOR, b.CONTROL, b.CONTROL, b.PARENT, b.PARENT])
        self.assertEqual(events[-1], ("reply", b"RELEASED " + b.N.encode() + b"\n"))

    def test_files_remaining_forbids_all_release(self):
        self.assertEqual(self.exercise("files-remain"), [])

    def test_changed_boot_forbids_all_release(self):
        self.assertEqual(self.exercise("boot"), [])

    def test_changed_invocation_forbids_all_release(self):
        self.assertEqual(self.exercise("invocation"), [])

    def test_changed_cgroup_inode_forbids_all_release(self):
        self.assertEqual(self.exercise("inode"), [])

    def test_missing_controller_wait_forbids_all_release(self):
        self.assertEqual(self.exercise("not-reaped"), [])

    def test_wrong_historical_controller_pid_forbids_all_release(self):
        self.assertEqual(self.exercise("historical-pid"), [])

    def test_parent_repopulation_never_stops_or_reverts_parent(self):
        events = self.exercise("parent-populated")
        self.assertTrue(events)
        self.assertFalse(any(event[-1] == b.PARENT for event in events))
