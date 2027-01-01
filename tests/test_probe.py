# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise the controller without a display, toolkit, or installed application."""

from io import BytesIO
from hashlib import sha256
import json
import mmap
import os
import socket
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from a2e import probe, reliquary


SERVER = reliquary.PROBE_OPS["server"]
DESKTOP = reliquary.PROBE_OPS["desktop"]


def request(number=1, code=1, text=b"/state", *, length=None, first=0, second=0):
    page = bytearray(4096)
    page[0] = 1
    probe.WIRE.pack_into(page, 4, number, code, len(text) if length is None else length, first, second)
    page[32:32 + len(text)] = text
    return page


class ProbeTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_sealed_page_commits_success_and_error_only_once(self):
        events = []
        with probe.StateGrant(self.root, "private") as state, probe.memory_file("test") as fd:
            with self.assertRaises(OSError):
                os.ftruncate(fd, 8192)
            with mmap.mmap(fd, 4096) as channel:
                self.assertEqual(channel[:], bytes(4096))
                channel[:] = request(code=3)
                probe.serve(channel, state, SERVER, events)
                self.assertEqual(channel[0], 2)
                self.assertEqual(probe.WIRE.unpack_from(channel, 4), (1, 3, 0, 1, 0))
                channel[:] = request(2, 4, b"/state/.server.lock")
                probe.serve(channel, state, SERVER, events)
                error = b"file.acquire_file_lock: cannot open lock file"
                self.assertEqual(channel[0], 3)
                self.assertEqual(probe.WIRE.unpack_from(channel, 4), (2, 4, len(error), 0, 0))
                self.assertEqual(channel[32:32 + len(error)], error)
                channel[:] = request(2, 4, b"/state/.server.lock", first=1)
                with self.assertRaisesRegex(ValueError, "sequence"):
                    probe.serve(channel, state, SERVER, events)
                self.assertFalse(state.locked)
                self.assertEqual(len(events), 2)

    def test_bad_sequence_opcode_role_size_or_utf8_never_dispatches(self):
        controller = Mock()
        for page, allowed, prior in (
            (request(0), SERVER, 0), (request(2), SERVER, 0), (request(17), SERVER, 16),
            (request(code=0), SERVER, 0), (request(code=9), DESKTOP, 0),
            (request(code=1), DESKTOP, 0), (request(code=5), SERVER, 0),
            (request(length=1025), SERVER, 0), (request(length=0xffffffff), SERVER, 0),
            (request(text=b"\xff"), SERVER, 0),
        ):
            events = [{}] * prior
            original = bytes(page)
            with self.subTest(header=page[:32], allowed=allowed):
                with self.assertRaises(ValueError):
                    probe.serve(page, controller, allowed, events)
                self.assertEqual(page, original)
                self.assertEqual(len(events), prior)
        controller.request.assert_not_called()

    def test_state_arguments_cannot_expand_the_grant(self):
        with probe.StateGrant(self.root, "fresh") as state:
            for bad in (request(code=2, first=1), request(code=2, second=1),
                        request(code=4, first=2), request(code=2, text=b"/state/../escape")):
                with self.assertRaises(ValueError):
                    probe.serve(bad, state, SERVER, [])
            self.assertEqual(list(self.root.iterdir()), [])

    def test_entropy_once_after_lock_and_watch_redacted_from_receipt(self):
        code = probe.OPERATIONS.index("random.hex")
        allowed = reliquary.STARTUP_OPS["server"]
        listener = SimpleNamespace(watching=True)
        events = []
        with probe.StateGrant(self.root, "startup") as state, patch.object(probe.os, "urandom") as draw:
            page = request(code=code, text=b"", first=24)
            with self.assertRaisesRegex(ValueError, "entropy"):
                probe.serve(page, state, allowed, events, listener=listener)
            state.request("file.create_private_directory", "/state")
            state.request("file.is_private_directory", "/state")
            state.request("file.acquire_file_lock", "/state/.server.lock", True)
            with self.assertRaisesRegex(ValueError, "denied"):
                probe.serve(page, state, reliquary.LOOPBACK_OPS["server"], events, listener=listener)
            for inactive in (None, SimpleNamespace(watching=False)):
                with self.assertRaisesRegex(ValueError, "entropy"):
                    probe.serve(page, state, allowed, events, listener=inactive)
            for size, text, second in ((0, b"", 0), (25, b"", 0), (24, b"x", 0), (24, b"", 1)):
                with self.assertRaisesRegex(ValueError, "entropy"):
                    probe.serve(request(1, code, text, first=size, second=second),
                                state, allowed, events, listener=listener)
            draw.assert_not_called()
            draw.return_value = bytes(range(24))
            probe.serve(page, state, allowed, events, listener=listener)
            self.assertEqual(page[32:80], draw.return_value.hex().encode())
            self.assertEqual(events, [{"operation": "random.hex", "bytes": 24, "error": ""}])
            with self.assertRaisesRegex(ValueError, "entropy"):
                probe.serve(request(2, code, b"", first=24), state, allowed, events, listener=listener)
            draw.assert_called_once_with(24)

    def test_catalog_wire_spans_and_identity(self):
        allowed = reliquary.STARTUP_OPS["server"]
        listener = SimpleNamespace(watching=True)
        events = []
        with probe.StateGrant(self.root, "startup") as state:
            state.request("file.create_private_directory", "/state")
            state.request("file.is_private_directory", "/state")
            state.request("file.acquire_file_lock", "/state/.server.lock", True)
            def call(op, text, first=0, second=0):
                page = request(1 + len(events), probe.OPERATIONS.index(op), text, first=first, second=second)
                probe.serve(page, state, allowed, events, listener=listener)
                _, _, length, prefix, _ = probe.WIRE.unpack_from(page, 4)
                return bytes(page[32:32+prefix]), bytes(page[32+prefix:32+length])
            with self.assertRaisesRegex(ValueError, "startup"):
                call("file.inspect_rooted_directory", b"/state")
            call("random.hex", b"", 24)
            root, identity = call("file.inspect_rooted_directory", b"/state")
            self.assertEqual(root, b"/state")
            self.assertRegex(identity, rb"^[0-9]+:[0-9]+$")
            payload = root + identity + b"model-downloads"
            for a, b in ((0, 1), (1, -1), (len(root), len(payload)), (2, 2), (6, len(identity)-1)):
                with self.assertRaises(ValueError):
                    call(probe.CATALOG[0], payload, a, b)
            self.assertEqual(call(probe.CATALOG[0], payload, 6, len(identity)), (b"", b"missing"))
            path, child = call(probe.CATALOG[1], payload, 6, len(identity))
            self.assertEqual(path, b"/state/model-downloads")
            info = (self.root / "state/model-downloads").stat()
            self.assertEqual(child, f"{info.st_dev}:{info.st_ino}".encode())
            self.assertNotEqual(child, identity)

    def test_directory_wire_is_bounded_by_encoded_bytes_and_valid_metadata(self):
        self.assertEqual(probe.pack_directory([]), ([], b""))
        rows, data = probe.pack_directory([("β", "file", 3, -1), ("archive", "directory", 0, 123)])
        self.assertEqual(rows, [{"name": "β", "kind": "file", "size": 3, "modified_ms": -1},
                                {"name": "archive", "kind": "directory", "size": 0, "modified_ms": 123}])
        self.assertEqual(data, struct.pack("<BBqq", 2, 0, 3, -1) + "β".encode()
                         + struct.pack("<BBqq", 7, 1, 0, 123) + b"archive")
        for bad in (("", "file", 0, 0), ("β" * 128, "file", 1, 0), ("x", "link", 0, 0),
                    ("x", "directory", 1, 0), ("x", "file", -1, 0), ("x", "file", 1 << 63, 0),
                    ("x", "file", 0, -(1 << 63) - 1), ("x", "file", 0, 1 << 63)):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "invalid catalog entry"):
                probe.pack_directory([bad])
        exact = [(f"{n}" + "x" * 237, "file", 0, 0) for n in range(4)]
        self.assertEqual(len(probe.pack_directory(exact)[1]), 1024)
        exact[-1] = ("x" * 239, "file", 0, 0)
        with self.assertRaisesRegex(ValueError, "excessive catalog reply"):
            probe.pack_directory(exact)

    def prepare_journal(self):
        state = self.enterContext(probe.StateGrant(self.root, "catalog-seeded"))
        events = []
        watch = SimpleNamespace(watching=True)

        def call(op, text=b"", first=0, second=0, third=0, *, listener=watch, allowed=reliquary.CATALOG_OPS["server"]):
            page = request(len(events) + 1, probe.OPERATIONS.index(op), text, first=first, second=second)
            struct.pack_into("<q", page, 1192, third)
            probe.serve(page, state, allowed, events, listener=listener)
            _, _, length, reply, reserved = probe.WIRE.unpack_from(page, 4)
            self.assertEqual(reserved, 0)
            return page[0], reply, bytes(page[32:32+length])

        call("file.create_private_directory", b"/state")
        call("file.is_private_directory", b"/state")
        call("file.acquire_file_lock", b"/state/.server.lock", 1)
        call("random.hex", first=24)
        _, offset, result = call("file.inspect_rooted_directory", b"/state")
        root, identity = result[:offset], result[offset:]

        def child(op, name, limit=0):
            return call(op, root + identity + name, len(root), len(identity), limit)

        child(probe.CATALOG[0], b"model-downloads")
        _, offset, result = child(probe.CATALOG[1], b"model-downloads")
        folder, key = result[:offset], result[offset:]
        with self.assertRaises(ValueError):
            call(probe.LIST, folder + key, len(folder), len(key), 4097)
        expected = (struct.pack("<BBqq", 7, 1, 0, 1_700_000_000_123) + b"archive"
                    + struct.pack("<BBqq", 10, 0, 4, 1_700_000_000_123) + b"marker.txt")
        self.assertEqual(call(probe.LIST, folder + key, len(folder), len(key), 4096), (2, 2, expected))
        self.assertEqual(events[-1]["path"], "/state/model-downloads")
        self.assertEqual(events[-1]["limit"], 4096)
        child(probe.CATALOG[0], b"pensieve")
        self.assertEqual(child(probe.INSPECT, b"pensieve")[0], 3)
        self.assertEqual(call("file.inspect_rooted_directory", b"/share/antimatter/vendor/pensieve")[0], 3)
        for name in (b"ny-tools.json", b"tasks.json"):
            self.assertEqual(child(probe.CATALOG[0], name), (2, 0, b"missing"))
        self.assertEqual(child(probe.SNAPSHOT, b"idle-compaction.json", 4096),
                         (3, 0, b"file.read_rooted_snapshot: cannot open singly linked regular file"))
        with self.assertRaisesRegex(ValueError, "journal"):
            call("random.bytes", first=16)
        call("file.exists", b"/state/impulse-schedule.json")
        return state, events, call, child

    def test_journal_entropy_is_binary_single_use_and_redacted(self):
        _, events, call, _ = self.prepare_journal()
        original = list(events)
        data = b"\x00\xff\x80\x7f" + bytes(range(12))
        with patch.object(probe.os, "urandom", return_value=data) as draw:
            with self.assertRaisesRegex(ValueError, "denied"):
                call("random.bytes", first=16, allowed=reliquary.STARTUP_OPS["server"])
            for listener in (None, SimpleNamespace(watching=False)):
                with self.assertRaisesRegex(ValueError, "journal"):
                    call("random.bytes", first=16, listener=listener)
            for args in ((b"", 0), (b"", 15), (b"", 17), (b"x", 16), (b"", 16, 1), (b"", 16, 0, 1)):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    call("random.bytes", *args)
            self.assertEqual(events, original)
            draw.assert_not_called()
            self.assertEqual(call("random.bytes", first=16), (2, 0, data))
            self.assertEqual(events[-1], {"operation": "random.bytes", "bytes": 16, "error": ""})
            self.assertNotIn(data.hex(), json.dumps(events))
            with self.assertRaisesRegex(ValueError, "journal"):
                call("random.bytes", first=16)
            draw.assert_called_once_with(16)

    def test_journal_receipt_alone_cannot_replace_profile_or_lock_checks(self):
        events = [{"operation": "file.exists", "path": "/state/impulse-schedule.json", "value": 0, "error": ""}]
        listener = SimpleNamespace(watching=True)
        page = request(2, probe.OPERATIONS.index("random.bytes"), b"", first=16)
        with probe.StateGrant(self.root, "catalog") as state, patch.object(probe.os, "urandom") as draw:
            for locked in (False, True):
                if locked:
                    state.request("file.create_private_directory", "/state")
                    state.request("file.is_private_directory", "/state")
                    state.request("file.acquire_file_lock", "/state/.server.lock", True)
                with self.subTest(locked=locked), self.assertRaisesRegex(ValueError, "journal"):
                    probe.serve(page, state, reliquary.CATALOG_OPS["server"], events, listener=listener)
            draw.assert_not_called()
            self.assertEqual(len(events), 1)
            self.assertEqual(page[0], 1)

    def test_short_journal_entropy_never_publishes_a_result(self):
        _, events, call, _ = self.prepare_journal()
        before = list(events)
        with patch.object(probe.os, "urandom", return_value=b"short"), self.assertRaisesRegex(ValueError, "incomplete"):
            call("random.bytes", first=16)
        self.assertEqual(events, before)

    def test_settings_checksum_requires_the_bound_lock_and_fixed_empty_store(self):
        state, events, call, child = self.prepare_journal()
        op = "checksum.sha256_hex"
        payload = b"ADKS1\0"
        with self.assertRaisesRegex(ValueError, "checksum"):
            call(op, payload)
        call("random.bytes", first=16)
        child(probe.CATALOG[0], b"dimension-settings")
        created = child(probe.CATALOG[1], b"dimension-settings")
        self.assertEqual(child(probe.INSPECT, b"dimension-settings"), created)
        call("file.is_private_directory", b"/state/dimension-settings")
        lock = b"/state/dimension-settings/settings.lock"
        self.assertEqual(call("file.acquire_file_lock", lock)[0], 3)
        with self.assertRaisesRegex(ValueError, "checksum"):
            call(op, payload)
        self.assertEqual(call("file.acquire_file_lock", lock, 1)[0], 2)
        self.assertTrue(state.settings_locked)
        original = list(events)
        actual = self.root / "state/dimension-settings/settings.lock"
        retired = actual.with_name("previous")
        actual.rename(retired)
        actual.touch(mode=0o600)
        with self.assertRaisesRegex(ValueError, "checksum"):
            call(op, payload)
        retired.replace(actual)
        with self.assertRaisesRegex(ValueError, "denied"):
            call(op, payload, allowed=reliquary.STARTUP_OPS["server"])
        for listener in (None, SimpleNamespace(watching=False)):
            with self.assertRaisesRegex(ValueError, "checksum"):
                call(op, payload, listener=listener)
        for args in ((b"",), (b"ADKS1",), (b"ADKS2\0",), (payload + b"x",), (payload, 1),
                     (payload, 0, 1), (payload, 0, 0, 1)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                call(op, *args)
        self.assertEqual(events, original)
        digest = sha256(payload).hexdigest()
        self.assertEqual(call(op, payload), (2, 0, digest.encode()))
        self.assertEqual(events[-1], {"operation": op, "bytes": len(payload), "value": digest, "error": ""})
        self.assertNotIn("ADKS1", json.dumps(events))
        with self.assertRaisesRegex(ValueError, "checksum"):
            call(op, payload)

    def test_relay_entropy_is_ordered_and_redacted(self):
        state = Mock(spec=probe.StateGrant, starting=True)
        events = [{"operation": "random.hex", "bytes": 24}, {"operation": "random.bytes", "bytes": 16},
                  {"operation": probe.HELD, "value": 1}]
        def draw(size=8):
            page = request(len(events) + 1, probe.OPERATIONS.index("random.hex"), b"", first=size)
            probe.serve(page, state, ["random.hex"], events, listener=SimpleNamespace(watching=True))
            return page

        with patch.object(probe.os, "urandom", return_value=bytes(range(8))) as entropy:
            with self.assertRaises(ValueError):
                draw(7)
            events[-1]["value"] = 0
            with self.assertRaises(ValueError):
                draw()
            events[-1]["value"] = 1
            page = draw()
            with self.assertRaises(ValueError):
                draw()
            entropy.assert_called_once_with(8)
            state.relay_ready.assert_called_once_with()
        self.assertEqual(page[32:48], b"0001020304050607")
        self.assertEqual(events[-1], {"operation": "random.hex", "bytes": 8, "error": ""})

    def test_pattern_wire_keeps_raw_text_out_of_receipts(self):
        state = Mock(spec=probe.StateGrant)
        raw = b"(.+)secret"
        page = request(1, probe.OPERATIONS.index(probe.SEARCH), raw, first=4)
        struct.pack_into("<q", page, 1192, 1)
        events = []
        words = [1, 0, 6, 0, 6]
        result = struct.pack("<5q", *words)
        watch = SimpleNamespace(watching=True)
        with patch.object(probe.subprocess, "run", return_value=SimpleNamespace(
                stdout=result, stderr=b"", returncode=0)) as execute:
            with self.assertRaises(ValueError):
                probe.serve(page, state, [probe.SEARCH], events, listener=watch)
            with self.assertRaises(ValueError):
                probe.serve(page, state, [], events, listener=watch, pattern_fd=50)
            execute.assert_not_called()
            probe.serve(page, state, [probe.SEARCH], events, listener=watch, pattern_fd=50)
            state.relay_search.assert_called_once_with()
            self.assertEqual(execute.call_args.kwargs["input"], struct.pack("<4q", 4, 6, 0, 1) + raw)
            self.assertEqual(execute.call_args.kwargs["pass_fds"], (50,))
        self.assertEqual(page[32:32+len(result)], result)
        self.assertEqual(events, [{"operation": "regex.search", "pattern_bytes": 4, "input_bytes": 6,
                                   "start": 0, "full": True, "result": words, "error": ""}])

    def test_invalid_pattern_requests_and_capture_replies(self):
        with patch.object(probe.subprocess, "run") as execute:
            for split, full in ((-1, 0), (3, 1), (1, 2)):
                with self.assertRaises(ValueError):
                    probe.pattern_search(50, b"ab", split, 0, full)
            execute.assert_not_called()
            for response in (b"", bytes(9), bytes(1032), *(struct.pack(f"<{len(row)}q", *row)
                    for row in ((-1,), (6,), (1,), (0, 0, 1), (1, -1, -1), (1, 1, 1),
                                (1, 0, 1, -1, 0), (1, 0, 1, 1, 2)))):
                execute.return_value = SimpleNamespace(stdout=response, stderr=b"", returncode=0)
                with self.assertRaises(ValueError):
                    probe.pattern_search(50, b"ab", 1, 0, 0)

    def test_settings_wire_keeps_binary_data_out_of_receipts(self):
        path = b"/state/dimension-settings/settings.bin"
        payload = b"\0\xff\x80"
        state = Mock(spec=probe.StateGrant, starting=True, settings_locked=True)
        state.write_settings.return_value = (1, "")
        state.read_settings.return_value = payload
        events = []
        allowed = reliquary.SETTINGS_OPS["server"]
        listener = SimpleNamespace(watching=True)
        page = request(1, probe.OPERATIONS.index(probe.WRITE), path + payload, first=len(path), second=1)
        probe.serve(page, state, allowed, events, listener=listener)
        state.write_settings.assert_called_once_with(path.decode(), payload, True)
        self.assertEqual(probe.WIRE.unpack_from(page, 4)[2:], (0, 1, 0))
        page = request(2, probe.OPERATIONS.index(probe.READ), path, first=262144)
        probe.serve(page, state, allowed, events, listener=listener)
        self.assertEqual(bytes(page[32:35]), payload)
        self.assertEqual(probe.WIRE.unpack_from(page, 4)[2:], (3, 0, 0))
        meta = {"path": path.decode(), "error": "", "bytes": 3, "sha256": sha256(payload).hexdigest()}
        self.assertEqual(events, [dict(meta, operation=probe.WRITE, value=1, replace=True),
                                  dict(meta, operation=probe.READ, limit=262144)])

    def test_engine_manifest_error_is_not_a_successful_zero_byte_read(self):
        path = b"/state/vendor/beholdd/manifest.json"
        message = "file.read_regular_bytes: cannot open a no-follow regular file"
        state = Mock(spec=probe.StateGrant, starting=True, settings_locked=True, engine_active=True)
        state.engine_manifest.return_value = 0, message
        watch = SimpleNamespace(watching=True)
        page = request(code=probe.OPERATIONS.index(probe.READ), text=path, first=65536)
        events = []
        for listener in (None, SimpleNamespace(watching=False)):
            with self.assertRaises(ValueError):
                probe.serve(page, state, [probe.READ], events, listener=listener)
        state.engine_manifest.assert_not_called()
        probe.serve(page, state, [probe.READ], events, listener=watch)
        state.read_settings.assert_not_called()
        state.engine_manifest.assert_called_once_with(path.decode(), 65536)
        self.assertEqual(page[0], 3)
        self.assertEqual(probe.WIRE.unpack_from(page, 4)[2:], (len(message), 0, 0))
        self.assertEqual(page[32:32+len(message)], message.encode())
        self.assertEqual(events, [{"operation": probe.READ, "path": path.decode(),
                                   "limit": 65536, "error": message}])

    def test_invalid_settings_arguments_fail_before_io(self):
        path = b"/state/dimension-settings/settings.bin"
        state = Mock(spec=probe.StateGrant, starting=True, settings_locked=True)
        watch = SimpleNamespace(watching=True)
        allowed = reliquary.SETTINGS_OPS["server"]
        for op, text, a, b in ((probe.WRITE, path, 0, 0), (probe.WRITE, path, len(path), 0),
                               (probe.WRITE, path + b"body", len(path), 2), (probe.REGULAR, path, 1, 0),
                               (probe.READ, path, 262144, 1), (probe.HELD, path, 1, 0),
                               (probe.HELD, b"", 1, 1)):
            with self.subTest(op=op, first=a, second=b), self.assertRaises(ValueError):
                probe.serve(request(1, probe.OPERATIONS.index(op), text, first=a, second=b),
                            state, allowed, [], listener=watch)
        for op in probe.SETTINGS_ONLY:
            with self.assertRaisesRegex(ValueError, "denied"):
                probe.serve(request(code=probe.OPERATIONS.index(op)), state,
                            reliquary.CATALOG_OPS["server"], [], listener=watch)
        state.settings_locked = False
        with self.assertRaisesRegex(ValueError, "locked startup"):
            probe.serve(request(code=probe.OPERATIONS.index(probe.WRITE), text=path+b"x", first=len(path)),
                        state, allowed, [], listener=watch)
        self.assertFalse(state.method_calls)

    def test_wall_time_needs_signed_request_and_locked_state(self):
        op = "std_time.now"
        allowed = reliquary.TIMED_OPS["server"]
        page = request(code=probe.OPERATIONS.index(op), text=b"")
        with probe.StateGrant(self.root, "private") as state:
            with self.assertRaisesRegex(ValueError, "locked"):
                probe.serve(page, state, allowed, [])
            state.request("file.is_private_directory", "/state")
            state.request("file.acquire_file_lock", "/state/.server.lock", True)
            with self.assertRaisesRegex(ValueError, "denied"):
                probe.serve(page, state, SERVER, [])
            for bad in (dict(text=b"nonempty"), dict(text=b"", first=1), dict(text=b"", second=1)):
                with self.assertRaises(ValueError):
                    probe.serve(request(code=probe.OPERATIONS.index(op), **bad), state, allowed, [])
            # Wall time can move backwards. Never clamp it to the previous sample.
            events = []
            with patch.object(probe.time, "time_ns", side_effect=[2000001, 1999999]):
                probe.serve(page, state, allowed, events)
                probe.serve(request(2, probe.OPERATIONS.index(op), b""), state, allowed, events)
            self.assertEqual([v["value"] for v in events], [2, 1])

    def test_occupied_probe_cannot_choose_a_network_endpoint(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            ip, port = reservation.getsockname()
            with patch.object(probe.socket, "socket") as create:
                for host, number, depth in (("localhost", port, 512), (ip, port+1, 512), (ip, port, 1)):
                    with self.assertRaises(ValueError):
                        probe.occupied_error(reservation, host, number, depth)
                with self.assertRaises(ValueError):
                    probe.occupied_error(None, ip, port, 512)
                create.assert_not_called()
            self.assertEqual(probe.occupied_error(reservation, ip, port, 512), (0, "net: Address already in use"))
            self.assertEqual(reservation.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 0)

    @patch.object(probe.select, "select", return_value=([1], [], []))
    def test_ready_handle_order_and_field_limits(self, _ready):
        io = SimpleNamespace(stdin=BytesIO(), stdout=BytesIO(b"ok 0\nok 1\nok 2\nok text:\nok 1\nok 1\n"))
        desktop = probe.Desktop(io)
        allowed = reliquary.TIMED_OPS["desktop"]
        desktop.request(DESKTOP[0], probe.PROVIDER, 0, 0)
        desktop.request(DESKTOP[1], "Antimatter", 1200, 800)
        self.assertEqual(desktop.request("webview.v1.poll", "", 1, 0), (2, ""))
        for name, field, handle in (("event_text", "detail", 1), ("event_text", "kind", 2),
                                    ("event_number", "detail", 2), ("release_event", "", 1)):
            with self.assertRaises(ValueError):
                desktop.request("webview.v1."+name, field, handle, 0)
        events = []
        page = request(code=probe.OPERATIONS.index("webview.v1.event_text"), text=b"detail", first=2)
        probe.serve(page, desktop, allowed, events)
        self.assertEqual((page[0], events[0]["value"], events[0]["field"]), (2, "", "detail"))
        desktop.request("webview.v1.release_event", "", 2, 0)
        with self.assertRaises(ValueError):
            desktop.request("webview.v1.event_text", "detail", 2, 0)
        page = request(2, probe.OPERATIONS.index("webview.v1.set_minimum_window_size"), b"", first=1, second=640)
        with self.assertRaises(ValueError):
            probe.serve(page, desktop, allowed, events)
        struct.pack_into("<q", page, 1192, 480)
        probe.serve(page, desktop, allowed, events)
        self.assertEqual(page[0], 2)

    @patch.object(probe.select, "select", return_value=([1], [], []))
    def test_smoke_pins_navigation_operation_and_script_before_dispatch(self, _select):
        address = "http://127.0.0.1:34567/"
        script = "return document.title"
        replies = b"ok 4\nok 3\nok 1\nok 1\nok 7\n"
        io = SimpleNamespace(stdin=BytesIO(), stdout=BytesIO(replies))
        smoke = dict(reliquary.SMOKE, script_sha256=reliquary.digest(script.encode()))
        desktop = probe.Desktop(io, address, smoke)
        desktop.window, desktop.phase = 1, "minimum"
        navigate, evaluate = "webview.v1.navigate", "webview.v1.evaluate_function"
        for url in (probe.ADDRESS, address + "assets/", address + "\nshow", "https://example.org/"):
            with self.assertRaises(ValueError):
                desktop.request(navigate, url, 1, 0)
        self.assertEqual(io.stdin.getvalue(), b"")
        self.assertEqual(desktop.request(navigate, address, 1, 0), (4, ""))
        for op, arg in ((navigate, address), (evaluate, script), ("webview.v1.show", "")):
            with self.assertRaises(ValueError):
                desktop.request(op, arg, 1, 0)
        desktop.request("webview.v1.poll", "", 1, 0)
        desktop.fields = {"kind": 3, "operation": 4, "window": 1, "payload_json": json.dumps(address)}
        desktop.request("webview.v1.release_event", "", 3, 0)
        desktop.request("webview.v1.show", "", 1, 0)
        for body in ("", script + "\n", "return 'ready'"):
            with self.assertRaises(ValueError):
                desktop.request(evaluate, body, 1, 0)
        self.assertEqual(desktop.request(evaluate, script, 1, 0), (7, ""))
        self.assertEqual(io.stdin.getvalue().decode().splitlines(), [
            f"navigate {address}", "poll", "release_event 3", "show", "evaluate_function " + script.encode().hex()])

    @patch.object(probe.select, "select", return_value=([1], [], []))
    def test_smoke_refuses_unmatched_navigation_and_unexpected_delay(self, _select):
        address = "http://127.0.0.1:34567/"
        for field, wrong in (("operation", 99), ("window", 2), ("payload_json", json.dumps(probe.ADDRESS))):
            io = SimpleNamespace(stdin=BytesIO(), stdout=BytesIO(b"ok 1\n"))
            desktop = probe.Desktop(io, address, reliquary.SMOKE)
            desktop.window, desktop.phase, desktop.pending, desktop.event = 1, "navigation", 4, 3
            desktop.fields = {"kind": 3, "operation": 4, "window": 1, "payload_json": json.dumps(address)}
            desktop.fields[field] = wrong
            with self.assertRaises(ValueError):
                desktop.request("webview.v1.release_event", "", 3, 0)
        with patch.object(probe.time, "sleep") as sleep:
            with self.assertRaises(ValueError):
                desktop.request("TIME_SLEEP", "", 25, 0)
            desktop.phase = "retry"
            for ms in (-1, 0, 24, 26, 1000):
                with self.assertRaises(ValueError):
                    desktop.request("TIME_SLEEP", "", ms, 0)
            desktop.request("TIME_SLEEP", "", 25, 0)
            with self.assertRaises(ValueError):
                desktop.request("TIME_SLEEP", "", 25, 0)
            sleep.assert_called_once_with(0.025)

    def test_namespace_failure_stops_before_listener_or_guest(self):
        report = {"linux_probe": {"schema": "a2e.linux.probe.v3", "operations": reliquary.LOOPBACK_OPS},
                  "roles": {"server": {"sha256": "a" * 64}}}
        with patch.object(probe, "private_loopback", side_effect=ValueError("isolation failed")), \
                patch.object(probe.socket, "socket") as socket_open, patch.object(probe.subprocess, "Popen") as start:
            with self.assertRaisesRegex(ValueError, "isolation failed"):
                probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                            "server", "listener", ["a2e-nil"], reliquary.snapshot)
            socket_open.assert_not_called()
            start.assert_not_called()

    def repeat_report(self, *, renderer_index=False, asset_members=None, renderer_session=False, live_fonts=None,
                      lambda_desktop=False, lambda_layout=False, lambda_edit=False, setup_completion=False,
                      conversation_restart=False, conversation_edit=False, renderer_checkpoint=False,
                      conversation_draft=False, clear_draft=False, stale_draft=False, preserve_clear=False,
                      message_bookmark=False, remove_bookmark=False, draft_revisions=False,
                      multiline_draft=False, unicode_escapes=False, thread_rename=False, stale_rename=False,
                      stale_selection=False, empty_selection=False, selection_fallback=False, selection_switch=False):
        adapter = "" if live_fonts is None else "f" * 64
        policy = reliquary.probe_policy(adapter, bytes(160), listener=bytes(160), startup=True,
                                        catalog=True, settings=True, relay=True,
                                        pattern=sha256(b"pattern").hexdigest(), engine=True,
                                        movie=True, health=True, wide=True, repeat=True,
                                        renderer_index=renderer_index, asset_members=asset_members,
                                        renderer_session=renderer_session, live_fonts=live_fonts,
                                        first_run_profile=lambda_desktop, lambda_desktop=lambda_desktop,
                                        lambda_layout=lambda_layout, lambda_edit=lambda_edit,
                                        setup_completion=setup_completion, conversation_restart=conversation_restart,
                                        conversation_edit=conversation_edit, renderer_checkpoint=renderer_checkpoint,
                                        conversation_draft=conversation_draft, clear_draft=clear_draft,
                                        stale_draft=stale_draft, preserve_clear=preserve_clear,
                                        message_bookmark=message_bookmark, remove_bookmark=remove_bookmark,
                                        draft_revisions=draft_revisions, multiline_draft=multiline_draft,
                                        unicode_escapes=unicode_escapes, thread_rename=thread_rename,
                                        stale_rename=stale_rename, stale_selection=stale_selection,
                                        empty_selection=empty_selection, selection_fallback=selection_fallback,
                                        selection_switch=selection_switch)
        return {"linux_probe": policy, "roles": {"server": {"sha256": "a" * 64}},
                "renderer": {"index.html": sha256(b"HTML").hexdigest()}}

    def test_repeat_requires_v12_and_exact_budget_before_namespace(self):
        for change in ({"clients": 1}, {"wait": reliquary.HEALTH_POLICY["wait"]},
                       {"clock_limit": 193}, {"local_limit": 256}, {"call_limit": 10241},
                       {"step_limit": 327681}, {"fixtures": []}, {"schema": "a2e.linux.probe.v11"}):
            report = self.repeat_report()
            policy = report["linux_probe"]
            if "schema" in change:
                policy.update(change)
            else:
                policy["repeat"] = dict(policy["repeat"], **change)
            for scenario in ("repeat", "repeat-reopen"):
                with self.subTest(change=change, scenario=scenario), \
                        patch.object(probe, "private_loopback") as isolate, \
                        patch.object(probe.subprocess, "Popen") as start:
                    with self.assertRaises(ValueError):
                        probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                                    "server", scenario, ["a2e-nil"], reliquary.snapshot)
                    isolate.assert_not_called()
                    start.assert_not_called()

    def test_v12_only_selects_repeat_switch_for_repeat(self):
        for scenario, switch in (("movie", "--wide-movie-probe-fd"), ("health", "--wide-health-probe-fd"),
                                 ("repeat", "--repeat-probe-fd"), ("repeat-reopen", "--repeat-probe-fd")):
            with self.subTest(scenario=scenario), TemporaryDirectory() as root, \
                    patch.object(probe, "private_loopback"), patch.object(probe, "StateGrant"), \
                    patch.object(probe.subprocess, "Popen", side_effect=RuntimeError("intercepted")) as start:
                with self.assertRaisesRegex(RuntimeError, "intercepted"):
                    probe._launch(self.root, Path(root), {"sha256": "c" * 64}, self.repeat_report(),
                                  "server", scenario, ["a2e-nil"], Mock(return_value=b"pattern"),
                                  None, state=probe.StateGrant())
                self.assertEqual(start.call_args.args[0][1], switch)

    def test_index_requires_the_exact_renderer_projection_and_signed_limits_before_namespace(self):
        page = {"index.html": b"HTML"}
        cases = [(None, {}), ({}, {}), ({"index.html": b""}, {}), ({"index.html": b"x" * 2049}, {}),
                 ({"other.html": b"HTML"}, {}), ({**page, "other.html": b"other"}, {})]
        cases += [(page, change) for change in ({"clients": 2}, {"wait": reliquary.REPEAT_POLICY["wait"]},
                  {"clock_limit": 193}, {"local_limit": 256}, {"call_limit": 10241}, {"step_limit": 327681},
                  {"fixtures": []}, {"schema": "a2e.linux.probe.v12"}, {"operations": []})]
        for files, change in cases:
            report = self.repeat_report(renderer_index=True)
            policy = report["linux_probe"]
            if "schema" in change:
                policy.update(change)
            elif "operations" in change:
                policy["operations"]["server"].remove("file.read_rooted_snapshot")
            else:
                policy["index"] = dict(policy["index"], **change)
            for scenario in ("index", "index-reopen"):
                with self.subTest(change=change, scenario=scenario, files=files), \
                        patch.object(probe, "private_loopback") as isolate, \
                        patch.object(probe.subprocess, "Popen") as start:
                    with self.assertRaises(ValueError):
                        probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                                    "server", scenario, ["a2e-nil"], reliquary.snapshot, files)
                    isolate.assert_not_called()
                    start.assert_not_called()

    def test_asset_requires_one_selected_projection_and_signed_limits(self):
        name = "assets/main-abcdefgh.js"
        good = {name: b"script"}
        cases = [(None, {}), ({}, {}), ({"index.html": b"x"}, {}), ({"assets/other-abcdefgh.js": b"x"}, {}),
                 ({**good, "index.html": b"x"}, {}), ({name: b"x" * 2097153}, {}), ({name: b""}, {}),
                 (good, {"text_limit": 6291457}), (good, {"step_limit": 327681}), (good, {"fixtures": []})]
        for files, change in cases:
            report = self.repeat_report(renderer_index=True, asset_members=[name])
            report["linux_probe"]["asset"].update(change)
            for scenario in ("asset", "asset-reopen"):
                with self.subTest(change=change, scenario=scenario), patch.object(probe, "private_loopback") as isolate:
                    with self.assertRaises(ValueError):
                        probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                                    "server", scenario, ["a2e-nil"], reliquary.snapshot, files)
                    isolate.assert_not_called()

    def test_session_requires_the_signed_order_projection_and_limits_before_namespace(self):
        names = ["assets/a-12345678.js", "assets/b-12345678.css"]
        page = {"index.html": b"HTML", names[0]: b"JS", names[1]: b"CSS"}
        cases = [(None, {}), ({"index.html": b"HTML"}, {}), ({**page, "other": b"x"}, {}),
                 ({**page, names[0]: b""}, {}), ({**page, "index.html": b"x" * 2049}, {}),
                 ({**page, names[0]: b"x" * (2 << 20), names[1]: b"x" * (2 << 20)}, {})]
        cases.extend((page, change) for change in (
            {"members": names[::-1]}, {"members": [names[0]] * 2}, {"members": []}, {"clients": 2},
            {"fixtures": []}, {"wait": reliquary.REPEAT_POLICY["wait"]}, {"clock_limit": 1921},
            {"service_limit": 1025}, {"text_limit": 9437185}, {"step_limit": 3276801},
            {"cell_limit": 32769}, {"call_limit": 51201}, {"total_bytes": 4194305}))
        for files, change in cases:
            report = self.repeat_report(renderer_index=True, asset_members=names, renderer_session=True)
            report["linux_probe"]["session"].update(change)
            for scenario in ("session", "session-reopen"):
                with self.subTest(change=change, scenario=scenario), patch.object(probe, "private_loopback") as isolate:
                    with self.assertRaises(ValueError):
                        probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                                    "server", scenario, ["a2e-nil"], reliquary.snapshot, files)
                    isolate.assert_not_called()

    def test_live_requires_signed_desktop_and_complete_projection_before_namespace(self):
        script, font = "assets/main-12345678.js", "assets/font-12345678.ttf"
        page = {"index.html": b"HTML", script: b"JS", font: b"TTF"}
        for change in ({"order": "any"}, {"ready": "done"}, {"bridge": ["desktop:get"]},
                       {"fixtures": []}, {"members": [script]}, {"members": [script, font]},
                       {"service_limit": 1025}, {"total_bytes": 4194305}, {"schema": "a2e.linux.probe.v15"},
                       {"role": "server"}, {"files": {"index.html": b"HTML", script: b"JS"}}):
            report = self.repeat_report(renderer_index=True, asset_members=[script], renderer_session=True,
                                        live_fonts=[font])
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if "schema" in change:
                policy.update(change)
            elif not change.keys() & {"role", "files"}:
                policy["live"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaises(ValueError):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, change.get("role", "desktop"),
                                "live", ["a2e-nil"], reliquary.snapshot, change.get("files", page))
                isolate.assert_not_called()

    def test_profile_version_and_pure_function_must_agree_before_launch(self):
        script = "assets/main-12345678.js"
        page = {"index.html": b"HTML", script: b"JS"}
        both = ["setup:get", "user:get"]
        for version, bridge, function in ((16, both, reliquary.PROFILE_FUNCTION),
                                          (17, ["setup:get"], reliquary.PROFILE_FUNCTION),
                                          (17, both, "main"), (17, both, None),
                                          (17, [*both, "user:save"], reliquary.PROFILE_FUNCTION)):
            report = self.repeat_report(renderer_index=True, asset_members=[script],
                                        renderer_session=True, live_fonts=[])
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            policy["schema"] = f"a2e.linux.probe.v{version}"
            policy["live"].update(bridge=bridge, profile_function=function)
            with self.subTest(version=version, bridge=bridge, function=function), \
                    patch.object(probe, "private_loopback") as isolate:
                with self.assertRaises(ValueError):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                                "desktop", "live", ["a2e-nil"], reliquary.snapshot, page)
                isolate.assert_not_called()

    def test_guest_posts_require_the_exact_lambda_profile_before_launch(self):
        script = "assets/main-12345678.js"
        page = {"index.html": b"HTML", script: b"JS"}
        for change in ({"method": "GET"}, {"path": "/"}, {"channels": ["surface:set"]},
                       {"max_bytes": 257}, {"response_limit": 1025}, {"missing": []}, None, "v17"):
            report = self.repeat_report(renderer_index=True, asset_members=[script],
                                        renderer_session=True, live_fonts=[], lambda_desktop=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if change == "v17":
                policy["schema"] = "a2e.linux.probe.v17"
            elif change is None:
                del policy["live"]["guest_bridge"]
            else:
                policy["live"]["guest_bridge"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "invalid live guest bridge"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                                "desktop", "live", ["a2e-nil"], reliquary.snapshot, page)
                isolate.assert_not_called()

    def test_layout_requires_signed_save_and_restart_before_isolation(self):
        name = "assets/main-12345678.js"
        for change in ("read", "create", "reopen", "response_limit", "expected_version", "channels"):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            live = policy["live"]
            if change == "read":
                policy["operations"]["server"].remove(probe.LAYOUT_READ)
            elif change == "create":
                policy["operations"]["server"].remove(probe.LAYOUT_CREATE)
            elif change == "reopen":
                del live["layout"]["reopen"]
            elif change == "response_limit":
                live["layout"]["reopen"]["response_limit"] += 1
            elif change == "expected_version":
                live["layout"]["expected_version"] = 1
            else:
                live["guest_bridge"]["channels"].reverse()
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "missing layout operation|invalid live guest bridge"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_layout_edit_requires_exact_limits_names_and_both_removal_operations(self):
        name = "assets/main-12345678.js"
        for change in (*probe.RETIRE, {"clients": 7}, {"waits": 10}, {"expected_version": True},
                       {"commits": 1}, {"member": "index.html"}, {"name": "Test"}, {"stale_name": "Plan"}):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, lambda_edit=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if isinstance(change, str):
                policy["operations"]["server"].remove(change)
            else:
                policy["live"]["edit"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "invalid live layout edit"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_history_requires_exact_limits_and_storage_operations_before_launch(self):
        name = "assets/main-12345678.js"
        for change in (probe.WRITE, probe.READ, probe.REGULAR, {"read_clients": 3.0}, {"drain_ms": 9000},
                       {"thread": {}}, {"save": ["conversations:save"]}, {"member": "index.html"}):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if isinstance(change, str):
                policy["operations"]["server"].remove(change)
            else:
                policy["live"]["history"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "invalid conversation restart"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_conversation_edit_refuses_modified_or_unversioned_requests_before_launch(self):
        name = "assets/main-12345678.js"
        for change in ({"base_revision": 2}, {"waits": 8.0}, {"stale_content": ""},
                       {"save": ["conversations:save"]}, {"message": {}}, None):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if change is None:
                policy["schema"] = "a2e.linux.probe.v22"
            else:
                policy["live"]["history_edit"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "conversation edit"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_interrupted_bookmark_reports_the_guest_operation_before_collecting_completion_evidence(self):
        listener = SimpleNamespace(complete=False)
        blocked = dict(interop="file.write_bytes_durable", function="save_note", line=611)
        error = r"history_bookmark stopped at file\.write_bytes_durable in save_note line 611"
        for complete in (False, True):
            listener.complete = complete
            with self.assertRaisesRegex(ValueError, error):
                probe._check_http_stop({"blocked": blocked}, listener, "history_bookmark")
            with self.assertRaisesRegex(ValueError, "incomplete HTTP exchange"):
                probe._check_http_stop({"status": "returned"}, listener, "history_bookmark")
        waiting = {"blocked": dict(blocked, interop="net.wait")}
        probe._check_http_stop(waiting, listener, "history_bookmark")
        listener.complete = False
        with self.assertRaisesRegex(ValueError, "incomplete HTTP exchange"):
            probe._check_http_stop(waiting, listener, "history_bookmark")

    def test_bookmark_requires_the_exact_pin_two_delayed_requests_and_reopened_save_before_launch(self):
        name = "assets/main-12345678.js"
        for change, error in (("bookmark", "message bookmark"), ("missing", "message bookmark"),
                              ("initial", "message bookmark"), ("delayed", "message bookmark"),
                              ("replay", "stale draft"), ("write", "stale draft"),
                              ("clear", "draft clear"), ("downgrade", "unsigned message bookmark"),
                              ("checkpoint", "renderer checkpoint")):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, message_bookmark=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            live = policy["live"]
            turn = live["history_bookmark"]
            if change == "bookmark":
                turn["bookmark"]["messageId"] = "note-2"
            elif change == "missing":
                del live["history_bookmark"]
            elif change == "initial":
                turn["body_sha256"] = turn["delayed_sha256"]
            elif change == "delayed":
                turn["delayed_sha256"] = turn["body_sha256"]
            elif change == "replay":
                live["history_stale"]["body_sha256"] = turn["body_sha256"]
            elif change == "write":
                live["history_stale"]["allow_replace"] = 0
            elif change == "clear":
                live["history_clear"] = turn
            elif change == "downgrade":
                policy["schema"] = "a2e.linux.probe.v28"
            else:
                live["checkpoint"]["body_sha256"] = turn["body_sha256"]
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, error):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_draft_revisions_validate_both_writes_before_launch(self):
        for multiline, escaped in ((False, False), (True, False), (True, True)):
            with self.subTest(multiline=multiline, escaped=escaped):
                self.check_revision_policy(multiline, escaped)

    def check_revision_policy(self, multiline, escaped):
        name = "assets/main-12345678.js"
        other_request = ("0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192" if multiline and not escaped else
                         "53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930")
        other_checkpoint = ("a23bdf98a853dacd06988356e5a7cba6e2e9458f6a11034f50a381b369b3b55f" if multiline else
                            "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354")
        for turn, field, value, error in (
                ("history_fresh", "body_sha256", other_request, "draft revision"),
                ("checkpoint", "body_sha256", other_checkpoint, "renderer checkpoint"),
                ("history_newer", "save", ["conversations:save", "conversations:load"], "draft revision"),
                ("history_newer", "delayed_sha256", "b" * 64, "draft revision"),
                ("history_stale", "allow_replace", True, "stale draft"),
                ("history_fresh", "base_revision", 3, "draft revision"),
                ("history_fresh", "draft", {"text": "Keep this draft.", "attachments": []}, "draft revision"),
                ("checkpoint", "body_sha256", "5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e",
                 "renderer checkpoint")):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, draft_revisions=True, multiline_draft=multiline,
                                        unicode_escapes=escaped)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            report["linux_probe"]["live"][turn][field] = value
            with self.subTest(turn=turn, field=field), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, error):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_rename_policy_is_bound_before_opening_the_loopback(self):
        name = "assets/main-12345678.js"
        for phase, field, value, error in (
                ("history_rename", "title", "A2E notebook", "thread rename"),
                ("history_rename", "base_revision", 5.0, "thread rename"),
                ("history_rename", "thread_revision", 3, "thread rename"),
                ("history_rename", "body_sha256", "a" * 64, "thread rename"),
                ("history_rename", "save", ["conversations:save"] * 2, "thread rename"),
                ("checkpoint", "revision", 5, "renderer checkpoint"),
                ("checkpoint", "reply_sha256", "b" * 64, "renderer checkpoint"),
                ("history_fresh", "body_sha256", "c" * 64, "draft revision"),
                ("schema", None, "a2e.linux.probe.v33", "unsigned thread rename")):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, draft_revisions=True, multiline_draft=True,
                                        unicode_escapes=True, thread_rename=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            if field is None:
                report["linux_probe"]["schema"] = value
            else:
                report["linux_probe"]["live"][phase][field] = value
            with self.subTest(phase=phase, field=field), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, error):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_empty_selection_cannot_use_populated_requests_before_opening_the_loopback(self):
        name = "assets/main-12345678.js"
        args = dict(renderer_index=True, asset_members=[name], renderer_session=True,
                    live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                    conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                    conversation_draft=True, draft_revisions=True, multiline_draft=True,
                    unicode_escapes=True, thread_rename=True, stale_rename=True, stale_selection=True)
        full = self.repeat_report(**args)["linux_probe"]["live"]
        for phase in ("history_select", "history_selection_ordered", "checkpoint"):
            report = self.repeat_report(**args, empty_selection=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            report["linux_probe"]["live"][phase] = full[phase]
            message = "renderer checkpoint" if phase == "checkpoint" else "selection test"
            with self.subTest(phase=phase), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, message):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_selection_switch_checks_the_signed_edit_replay_and_read_only_checkpoint_before_loopback(self):
        name = "assets/main-12345678.js"
        for phase, field, change in (
                ("history_switch", "base_revision", 5), ("history_switch", "active_thread_id", "desk-2"),
                ("history_switch", "allow_replace", 1), ("history_switch_replay", "current_revision", 7),
                ("history_switch_replay", "allow_replace", True), ("history_switch_replay", "body_sha256", "a" * 64),
                ("checkpoint", "allow_replace", True), ("checkpoint", "revision", 7)):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, draft_revisions=True, multiline_draft=True,
                                        unicode_escapes=True, thread_rename=True, stale_rename=True,
                                        stale_selection=True, selection_switch=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            report["linux_probe"]["live"][phase][field] = change
            with self.subTest(phase=phase, field=field), patch.object(probe, "private_loopback") as isolate:
                message = "renderer checkpoint" if phase == "checkpoint" else "selection switch"
                with self.assertRaisesRegex(ValueError, message):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_fallback_requires_exact_publication_before_opening_the_loopback(self):
        name = "assets/main-12345678.js"
        for phase, field, change in (
                ("history_select", "active_thread_id", "desk-2"), ("history_selection_only", "allow_replace", True),
                ("checkpoint", "allow_replace", 1), ("checkpoint", "active_thread_id", None),
                ("checkpoint", "result_revision", 7), ("checkpoint", "reply_sha256", "0" * 64)):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, draft_revisions=True, multiline_draft=True,
                                        unicode_escapes=True, thread_rename=True, stale_rename=True,
                                        stale_selection=True, selection_fallback=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            report["linux_probe"]["live"][phase][field] = change
            with self.subTest(phase=phase, field=field), patch.object(probe, "private_loopback") as isolate:
                message = "renderer checkpoint" if phase == "checkpoint" else "selection test"
                with self.assertRaisesRegex(ValueError, message):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_stale_selection_replays_are_bound_before_opening_the_loopback(self):
        name = "assets/main-12345678.js"
        for turn, field, value in (
                ("history_select", "allow_replace", False), ("history_select", "base_revision", 5),
                ("history_selection_replay", "allow_replace", True),
                ("history_selection_replay", "current_revision", 7.0),
                ("history_selection_omitted", "active_thread_id", "desk-1"),
                ("history_selection_only", "body_sha256", "a" * 64),
                ("history_selection_ordered", "save", ["conversations:save"] * 2),
                ("history_selection_ordered", "allow_replace", 0),
                ("history_selection_only", "missing", None), ("history_select", "schema", "a2e.linux.probe.v35")):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, draft_revisions=True, multiline_draft=True,
                                        unicode_escapes=True, thread_rename=True, stale_rename=True, stale_selection=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if field == "missing":
                del policy["live"][turn]
            elif field == "schema":
                policy["schema"] = value
            else:
                policy["live"][turn][field] = value
            with self.subTest(turn=turn, field=field), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "selection test"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_stale_rename_replay_is_bound_before_opening_the_loopback(self):
        name = "assets/main-12345678.js"
        for field, value in (("base_revision", 6), ("current_revision", 6.0), ("thread_revision", 3),
                             ("current_thread_revision", 2), ("save", ["conversations:save"] * 2),
                             ("body_sha256", "a" * 64), ("allow_replace", True), ("allow_replace", 0),
                             ("schema", "a2e.linux.probe.v34"), ("missing", None)):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, draft_revisions=True, multiline_draft=True,
                                        unicode_escapes=True, thread_rename=True, stale_rename=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if field == "missing":
                del policy["live"]["history_rename_replay"]
            elif field == "schema":
                policy["schema"] = value
            else:
                policy["live"]["history_rename_replay"][field] = value
            with self.subTest(field=field, value=value), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "stale rename"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_unpin_requires_the_pinned_checkpoint_and_a_read_only_replay_before_launch(self):
        name = "assets/main-12345678.js"
        for phase, field, value, error in (
                ("history_bookmark", "save", ["conversations:save"] * 2, "message bookmark"),
                ("history_bookmark", "delayed_sha256", "a" * 64, "message bookmark"),
                ("history_unpin", "pinned", [{}], "bookmark removal"),
                ("history_unpin", "base_revision", 3, "bookmark removal"),
                ("history_unpin", "delayed_sha256", "b" * 64, "bookmark removal"),
                ("history_stale", "current_revision", 4, "stale draft"),
                ("history_stale", "allow_replace", True, "stale draft"),
                ("checkpoint", "revision", 4, "renderer checkpoint")):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, message_bookmark=True, remove_bookmark=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            report["linux_probe"]["live"][phase][field] = value
            with self.subTest(phase=phase, field=field), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, error):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_preserve_clear_refuses_a_writable_or_downgraded_replay_before_launch(self):
        name = "assets/main-12345678.js"
        for change in (True, 0, "false", "downgrade", "checkpoint", None):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, clear_draft=True, stale_draft=True, preserve_clear=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            live = policy["live"]
            error = "stale draft"
            if change is None:
                del live["history_stale"]["allow_replace"]
            elif change == "downgrade":
                policy["schema"] = "a2e.linux.probe.v27"
            elif change == "checkpoint":
                live["checkpoint"]["revision"] = 5
                error = "renderer checkpoint"
            else:
                live["history_stale"]["allow_replace"] = change
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, error):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_stale_requires_the_exact_delayed_save_after_clear_before_launch(self):
        name = "assets/main-12345678.js"
        for change in ({"base_revision": 4}, {"current_revision": 4.0}, {"thread_revision": 3},
                       {"save": ["conversations:load", "conversations:save"]}, {"body_sha256": "a" * 64},
                       "swap", "downgrade", "no-clear", None):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, clear_draft=True, stale_draft=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            live = policy["live"]
            error = "stale draft"
            if change is None:
                del live["history_stale"]
            elif change == "swap":
                live["checkpoint"]["body_sha256"] = live["history_stale"]["body_sha256"]
                error = "renderer checkpoint"
            elif change == "downgrade":
                policy["schema"] = "a2e.linux.probe.v26"
            elif change == "no-clear":
                del live["history_clear"]
                error = "draft clear"
            else:
                live["history_stale"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, error):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_clear_requires_the_original_draft_and_two_identical_attempts_before_launch(self):
        name = "assets/main-12345678.js"
        for change in ({"base_revision": 3.0}, {"thread_revision": 4}, {"mode": "full"},
                       {"save": ["conversations:save"]}, {"body_sha256": "a" * 64},
                       {"drafts": {"desk-1": {"text": "", "attachments": []}}},
                       "swap", "downgrade", "no-draft", None):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True, clear_draft=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            live = policy["live"]
            error = "draft clear"
            if change is None:
                del live["history_clear"]
            elif change == "swap":
                live["checkpoint"]["body_sha256"] = live["history_clear"]["body_sha256"]
                error = "renderer checkpoint"
            elif change == "downgrade":
                policy["schema"] = "a2e.linux.probe.v25"
            elif change == "no-draft":
                del live["history_draft"]
                error = "conversation draft"
            else:
                live["history_clear"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, error):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_draft_requires_both_revisions_and_the_distinct_renderer_request_before_launch(self):
        name = "assets/main-12345678.js"
        for change in ({"base_revision": 2.0}, {"thread_revision": 3}, {"mode": "full"},
                       {"save": ["conversations:load", "conversations:save"]}, {"body_sha256": "a" * 64},
                       {"draft": {"text": "Keep this draft.", "attachments": [1]}}, "swap", "downgrade", None):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True,
                                        conversation_draft=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            live = policy["live"]
            if change is None:
                del live["history_draft"]
            elif change == "swap":
                live["checkpoint"]["body_sha256"] = live["history_draft"]["body_sha256"]
            elif change == "downgrade":
                policy["schema"] = "a2e.linux.probe.v24"
            else:
                live["history_draft"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "renderer checkpoint" if change == "swap" else "conversation draft"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_checkpoint_requires_exact_wire_digests_and_a_single_reopened_slot_before_launch(self):
        name = "assets/main-12345678.js"
        for change in ({"requests": 2}, {"requests": True}, {"revision": 1}, {"mode": "full"},
                       {"body_sha256": "a" * 64}, {"reply_sha256": "b" * 64}, {"request_limit": 1025},
                       {"channel": "conversations:load"}, {"extra": 1}, None):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True,
                                        conversation_restart=True, conversation_edit=True, renderer_checkpoint=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            live = report["linux_probe"]["live"]
            if change is None:
                del live["checkpoint"]
            else:
                live["checkpoint"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "invalid renderer checkpoint"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_setup_requires_its_own_operations_and_request_order_before_launch(self):
        name = "assets/main-12345678.js"
        for change in (*probe.VERSIONED, {"clients": 4.0}, {"waits": 10}, {"name": "Eve"},
                       {"read": ["setup:get", "user:get"]}, {"save": ["setup:complete"]}, {"member": "index.html"}):
            report = self.repeat_report(renderer_index=True, asset_members=[name], renderer_session=True,
                                        live_fonts=[], lambda_desktop=True, lambda_layout=True, setup_completion=True)
            report["roles"]["desktop"] = {"sha256": "b" * 64}
            policy = report["linux_probe"]
            if isinstance(change, str):
                policy["operations"]["server"].remove(change)
            else:
                policy["live"]["completion"].update(change)
            with self.subTest(change=change), patch.object(probe, "private_loopback") as isolate:
                with self.assertRaisesRegex(ValueError, "invalid setup completion"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report, "desktop", "live",
                                ["a2e-nil"], reliquary.snapshot, {"index.html": b"HTML", name: b"JS"})
                isolate.assert_not_called()

    def test_session_projects_fixed_slots_without_adding_server_arguments(self):
        names = ["assets/a-12345678.js", "assets/b-12345678.css"]
        files = {names[1]: b"CSS", names[0]: b"JS", "index.html": b"HTML"}
        report = self.repeat_report(renderer_index=True, asset_members=names, renderer_session=True)

        def check(command, *, pass_fds, **kwargs):
            fd, = pass_fds
            self.assertEqual(command, ["a2e-nil", "--session-probe-fd", str(fd)])
            self.assertEqual(os.fstat(fd).st_size, probe.ASSET_CHANNEL)
            self.assertEqual(os.pread(fd, 1, 2588), bytes([3]))
            for i, name in enumerate(["index.html", *names]):
                self.assertEqual(os.pread(fd, 69, 1208 + i * 69), name.encode().ljust(69, bytes(1)))
            raise RuntimeError("intercepted")

        for scenario in ("session", "session-reopen"):
            with self.subTest(scenario=scenario), TemporaryDirectory() as root, \
                    patch.object(probe, "private_loopback"), patch.object(probe, "StateGrant"), \
                    patch.object(probe, "guest_setup", return_value={"value": "{}"}), \
                    patch.object(probe.subprocess, "Popen", side_effect=check):
                with self.assertRaisesRegex(RuntimeError, "intercepted"):
                    probe._launch(self.root, Path(root), {"sha256": "c" * 64}, report, "server", scenario,
                                  ["a2e-nil"], Mock(return_value=b"pattern"), files, state=probe.StateGrant())
                controller = probe.StateGrant.return_value.__enter__.return_value
                controller.prepare_index.assert_called_once_with(b"{}\n", session=names)

    def test_v13_only_invokes_setup_and_selects_index_switch_for_index(self):
        for scenario, switch in (("health", "--wide-health-probe-fd"), ("repeat", "--repeat-probe-fd"),
                                 ("index", "--index-probe-fd"), ("index-reopen", "--index-probe-fd")):
            files = {"index.html": b"HTML"} if scenario.startswith("index") else None
            with self.subTest(scenario=scenario), TemporaryDirectory() as root, \
                    patch.object(probe, "private_loopback"), patch.object(probe, "StateGrant"), \
                    patch.object(probe, "guest_setup", return_value={"value": "{}"}) as setup, \
                    patch.object(probe.subprocess, "Popen", side_effect=RuntimeError("intercepted")) as start:
                with self.assertRaisesRegex(RuntimeError, "intercepted"):
                    probe._launch(self.root, Path(root), {"sha256": "c" * 64}, self.repeat_report(renderer_index=True),
                                  "server", scenario, ["a2e-nil"], Mock(return_value=b"pattern"),
                                  files, state=probe.StateGrant())
                self.assertEqual(start.call_args.args[0][1], switch)
                if files:
                    setup.assert_called_once()
                    self.assertIs(setup.call_args.kwargs["index"], True)
                    controller = probe.StateGrant.return_value.__enter__.return_value
                    controller.prepare_index.assert_called_once_with(b"{}\n", asset=None)
                else:
                    setup.assert_not_called()

    @patch.object(probe.select, "select", return_value=([1], [], []))
    def test_delayed_close_requires_history_and_a_released_ready_script(self, _select):
        io = SimpleNamespace(stdin=BytesIO(), stdout=BytesIO(b"ok 1\n"))
        desktop = probe.Desktop(io, probe.ADDRESS, reliquary.SMOKE, history=True)
        desktop.window = 1
        for phase, released, payload in (("shown", True, '"ready"'), ("retry", False, '"ready"'),
                                          ("retry", True, '"pending"')):
            desktop.phase, desktop.released, desktop.fields = phase, released, {"payload_json": payload}
            with self.assertRaisesRegex(ValueError, "ready WebView"):
                desktop.request(DESKTOP[-1], "", 1, 0)
        self.assertEqual(io.stdin.getvalue(), b"")
        desktop.fields["payload_json"] = '"ready"'
        self.assertEqual(desktop.request(DESKTOP[-1], "", 1, 0), (1, ""))
        self.assertEqual(io.stdin.getvalue(), b"close_after_history\n")

    def test_desktop_rejects_host_paths_wrong_order_and_stale_window(self):
        io = SimpleNamespace(stdin=BytesIO(), stdout=BytesIO(b"ok 12\nok 46\nok 1\n"))
        desktop = probe.Desktop(io)
        configure, window, show, close = DESKTOP
        with patch.object(probe.select, "select", return_value=([io.stdout], [], [])):
            with self.assertRaises(ValueError):
                desktop.request(configure, "/tmp/provider.so", 0, 0)
            with self.assertRaises(ValueError):
                desktop.request(window, "Antimatter", 1200, 800)
            self.assertEqual(desktop.request(configure, probe.PROVIDER, 0, 0), (12, ""))
            self.assertEqual(desktop.request(window, "Antimatter", 1200, 800), (46, ""))
            with self.assertRaises(ValueError):
                desktop.request(show, "", 47, 0)
            self.assertEqual(desktop.request(close, "", 46, 0), (1, ""))
            with self.assertRaises(ValueError):
                desktop.request(show, "", 46, 0)
        self.assertEqual(io.stdin.getvalue(), b"configure\nwindow 1200 800 Antimatter\nclose\n")

    def test_wrong_adapter_or_provider_identity_refused_before_process_start(self):
        provider = "lib/libnilwebview.so"
        adapter = "libexec/probe-webview"
        report = {"runtime": {provider: reliquary.digest(b"provider")},
                  "linux_probe": {"adapter_sha256": reliquary.digest(b"adapter")}}
        for name in (provider, adapter):
            (self.root / name).parent.mkdir()
        for changed in (adapter, provider):
            for name, data in ((adapter, b"adapter"), (provider, b"provider")):
                (self.root / name).write_bytes(data + (b"!" if name == changed else b""))
            with self.subTest(changed=changed), patch.object(probe.subprocess, "Popen") as start:
                with self.assertRaisesRegex(ValueError, "identity mismatch"):
                    with probe.webview(self.root, report, self.root, reliquary.snapshot):
                        self.fail("mismatched provider or adapter was launched")
                start.assert_not_called()

    def test_short_private_x11_socket_path_and_wayland_binding(self):
        report = {"runtime": {"lib/libnilwebview.so": reliquary.digest(b"p")},
                  "linux_probe": {"adapter_sha256": reliquary.digest(b"a")}}
        inherited = self.root / ("long-" * 22)
        inherited.mkdir()
        for display in ({"DISPLAY": ":99"}, {}, {"WAYLAND_DISPLAY": "wayland-1"}):
            env = dict(display, XDG_RUNTIME_DIR=str(inherited), TMPDIR=str(inherited))
            with self.subTest(display=display), patch.dict(os.environ, env, clear=True), \
                    patch.object(probe.subprocess, "Popen") as start:
                start.return_value.__enter__.return_value.wait.return_value = 0
                with probe.webview(self.root, report, self.root, Mock(side_effect=[b"p", b"a"])):
                    runtime = Path(start.call_args.kwargs["env"]["XDG_RUNTIME_DIR"])
                    if "WAYLAND_DISPLAY" in display:
                        self.assertEqual(runtime, inherited)
                    else:
                        self.assertLess(len(os.fsencode(runtime)), 40)
                        self.assertEqual(runtime.stat().st_mode & 0o777, 0o700)
                self.assertEqual(runtime.exists(), "WAYLAND_DISPLAY" in display)
                self.assertTrue(inherited.exists())

    def test_success_from_wrong_task_is_not_a_probe_result(self):
        report = {"linux_probe": {"operations": reliquary.PROBE_OPS},
                  "roles": {"server": {"sha256": "a" * 64}}}
        reply = {"role": "server", "function": "main", "execution": "anpg-native-nil",
                 "sha256": "a" * 64}
        for change in ({"role": "desktop"}, {"function": "helper"}, {"sha256": "b" * 64}):
            with self.subTest(change=change), patch.object(probe.subprocess, "Popen") as start:
                task = start.return_value.__enter__.return_value
                task.poll.return_value = task.returncode = 0
                task.communicate.return_value = json.dumps(dict(reply, **change)).encode(), b""
                with self.assertRaisesRegex(ValueError, "different edition"):
                    probe.probe(self.root, self.root, {"sha256": "c" * 64}, report,
                                "server", "fresh", ["a2e-nil"], reliquary.snapshot)
