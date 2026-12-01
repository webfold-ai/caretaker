"""Only the new pre-staging mount predicate; no real mount/fs/host operation."""
import unittest
import tiny_bootstrap as b


class MountTests(unittest.TestCase):
    def test_longest_actual_runtime_mount_is_required_before_byte1(self):
        root = "1 0 0:1 / / rw - ext4 /dev/root rw\n"
        runtime = "2 1 0:2 / /run/user/1000 rw,nosuid,nodev - tmpfs tmpfs rw\n"
        b.runtime_mount(root + runtime)
        for bad in (root, root + runtime.replace("rw,nosuid", "rw,noexec,nosuid"),
                    root + runtime + "3 2 0:3 / /run/user/1000 rw - ext4 /dev/other rw\n",
                    "x" * 32769):
            with self.subTest(bad=bad[:40]), self.assertRaises(b.Unknown):
                b.runtime_mount(bad)
