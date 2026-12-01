"""New bounded I/O wiring tests; descriptors, sockets, SSH and clocks all fake."""
import array
import copy
import socket
import stat
import types
import unittest
from unittest.mock import patch

import tiny_adapter as a
import tiny_bootstrap as b
import tiny_launch as l


class IOTests(unittest.TestCase):
    def test_read_fd_requires_actual_read_eof(self):
        reads = iter([b"abc", b""])
        fake = types.SimpleNamespace(set_blocking=lambda *args: None, read=lambda *args: next(reads))
        with patch.object(b, "os", fake), patch.object(b.select, "select", return_value=([7], [], [])), \
             patch.object(b, "deadline", return_value=1):
            self.assertEqual(b.read_fd(7, 3, 100), b"abc")

    def test_read_fd_overlong_not_success(self):
        fake = types.SimpleNamespace(set_blocking=lambda *args: None, read=lambda *args: b"abcd")
        with patch.object(b, "os", fake), patch.object(b.select, "select", return_value=([7], [], [])), \
             patch.object(b, "deadline", return_value=1), self.assertRaises(b.Unknown):
            b.read_fd(7, 3, 100)

    def test_one_fd_rights_and_eof_required_for_go(self):
        parts = iter([(b'{"x":1}', [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                    array.array("i", [9]).tobytes())], 0, None),
                      (b"", [], 0, None)])
        flags = []

        def recv(*args):
            flags.append(args[-1])
            return next(parts)

        conn = types.SimpleNamespace(settimeout=lambda value: None, recvmsg=recv)
        with patch.object(b, "deadline", return_value=1):
            value, fd = a.recv_gate(conn, 100)
        self.assertEqual(value, {"x": 1})
        self.assertEqual(fd, 9)
        self.assertEqual(flags, [socket.MSG_CMSG_CLOEXEC] * 2)

    def test_duplicate_or_truncated_rights_fail_before_fork(self):
        for data, flags in ((array.array("i", [9, 10]).tobytes(), 0),
                            (array.array("i", [9]).tobytes(), socket.MSG_CTRUNC)):
            conn = types.SimpleNamespace(settimeout=lambda value: None,
                recvmsg=lambda *args: (b"{}", [(socket.SOL_SOCKET, socket.SCM_RIGHTS, data)], flags, None))
            with patch.object(b, "deadline", return_value=1), self.assertRaises(b.Unknown):
                a.recv_gate(conn, 100)

    def test_send_go_fd_once_then_shutdown_not_fake_eof(self):
        events = []
        conn = types.SimpleNamespace(settimeout=lambda value: None,
            sendmsg=lambda data, ancillary: (events.append((data, ancillary)) or len(data[0])),
            shutdown=lambda how: events.append(("shutdown", how)))
        with patch.object(b, "deadline", return_value=1):
            a.send_gate(conn, {"x": 1}, 7, 100)
        self.assertEqual(len(events), 2)
        self.assertEqual(list(events[0][1][0][2]), [7])
        self.assertEqual(events[-1], ("shutdown", socket.SHUT_WR))

    def test_inventory_directory_size_change_not_identity_change(self):
        names = {10: {"control", "job"}, 11: set(b.FILES) | {"receipt.slot", "control.sock"},
                 12: set(b.FILES) | {"gate.sock"}}
        extra = False

        def info(name, **kwargs):
            if name == b.BASE:
                return types.SimpleNamespace(st_dev=1, st_ino=10, st_mode=stat.S_IFDIR | 0o700)
            directory = name in {"control", "job"}
            return types.SimpleNamespace(st_dev=1, st_ino=len(name), st_uid=1000,
                st_mode=(stat.S_IFDIR | 0o700) if directory else (stat.S_IFREG | 0o400),
                st_nlink=2 if directory else 1, st_size=80 if extra and directory else 64)

        fake = types.SimpleNamespace(listdir=lambda fd: names[fd], stat=info,
            fstat=lambda fd: types.SimpleNamespace(st_dev=1, st_ino=fd, st_mode=stat.S_IFDIR | 0o700, st_uid=1000))
        with patch.object(a, "os", fake):
            before = a.inventory(10, 11, 12, False)
            extra = True
            names[12] = names[12] | {"public.bin"}
            after = a.inventory(10, 11, 12, True)
            self.assertEqual(before, after)
            names[12].add("unlisted")
            with self.assertRaises(b.Unknown):
                a.inventory(10, 11, 12, True)
            names[12].remove("unlisted")
            fake.fstat = lambda fd: types.SimpleNamespace(st_dev=1, st_ino=999, st_mode=stat.S_IFDIR | 0o700)
            with self.assertRaisesRegex(b.Unknown, "run root path replaced"):
                a.inventory(10, 11, 12, True)


class FakeStream:
    def __init__(self, number):
        self.number, self.closed = number, False

    def fileno(self):
        return self.number

    def close(self):
        self.closed = True


class SSHIOTests(unittest.TestCase):
    def simulate(self, status=0, marker=True):
        inputs, events = [], []
        proc = types.SimpleNamespace(stdin=FakeStream(10), stdout=FakeStream(11), stderr=FakeStream(12),
                                     poll=lambda: status if proc.stdin.closed else None)
        marker_bytes = b"STAGING_READY " + b.N.encode() + b"\n" if marker else b""
        data = {11: iter([b"frame", b""]), 12: iter([marker_bytes, b""])}
        turn = 0

        def select(readers, writers, errors, timeout):
            nonlocal turn
            turn += 1
            events.append(("select", list(writers)))
            if turn == 1:
                self.assertEqual(writers, [])
                return [12], [], []
            return list(readers), list(writers), []

        def write(fd, data):
            self.assertGreaterEqual(turn, 2)
            inputs.append(bytes(data))
            return len(data)

        fake = types.SimpleNamespace(set_blocking=lambda *args: None,
                                     read=lambda fd, size: next(data[fd]), write=write)
        with patch.object(l.subprocess, "Popen", return_value=proc), patch.object(l, "os", fake), \
             patch.object(l.select, "select", side_effect=select), \
             patch.object(b, "deadline", side_effect=lambda end: 1 if turn < 4 else b.need(False, "timeout")):
            output = l.exchange(["FAKE_SSH"], b"source", 8192, 100, wait_ready=True)
        return output, inputs, events

    def test_no_source_byte_before_charged_ready_then_actual_eof(self):
        output, inputs, events = self.simulate()
        self.assertEqual(output, b"frame")
        self.assertEqual(inputs, [b"source"])

    def test_nonzero_ssh_cannot_pass_even_at_eof(self):
        with self.assertRaises(b.Unknown):
            self.simulate(status=255)

    def test_no_ready_never_sends_source_or_infers_success(self):
        # Empty stderr is EOF, not an admission marker. No writes occur before it.
        with self.assertRaises(b.Unknown):
            self.simulate(marker=False)
