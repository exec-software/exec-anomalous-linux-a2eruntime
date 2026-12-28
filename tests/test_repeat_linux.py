# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Linux HTTP control checks without a release or network access."""

from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_repeat
import repeat_linux as linux


class LinuxRendererTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "share/antimatter/renderer/index.html"
        self.source.parent.mkdir(parents=True)
        self.index = b"<html>" + b"x" * 1500 + b"</html>"
        self.source.write_bytes(self.index)
        self.socket = self.enterContext(patch.object(linux.socket, "create_connection"))
        self.client = self.socket.return_value.__enter__.return_value
        self.client.getsockname.return_value = (linux.HOST, 54321)
        self.head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(self.index)}\r\n\r\n".encode()

    def test_renderer_reads_exact_body_and_eof(self):
        self.client.recv.side_effect = [self.head, self.index[:1024], self.index[1024:], b""]
        result = linux._exchange(45678, index=self.index)
        self.client.sendall.assert_called_once_with(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:45678\r\nConnection: close\r\n\r\n")
        self.assertEqual(result["response_sha256"], sha256(self.head + self.index).hexdigest())
        self.assertEqual(result["body_sha256"], sha256(self.index).hexdigest())
        self.assertEqual(self.client.recv.call_count, 4)

    def test_renderer_rejects_changed_status_framing_body_and_oversize(self):
        for head, body in (
                (self.head.replace(b"200", b"404"), self.index),
                (self.head.replace(b"1513", b"1514"), self.index),
                (self.head[:-2] + b"Transfer-Encoding: chunked\r\n\r\n", self.index),
                (self.head, self.index[:-1] + b"!"),
                (self.head, b"x" * (2817 - len(self.head)))):
            self.client.recv.side_effect = [head + body, b""]
            with self.subTest(head=head, size=len(body)), self.assertRaises(ValueError):
                linux._exchange(45678, index=self.index)

    def test_health_keeps_original_size_limit(self):
        self.client.recv.side_effect = [b"x" * 1025]
        with self.assertRaisesRegex(ValueError, "1024"):
            linux._exchange(45678)
        self.client.sendall.assert_called_once_with(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:45678\r\nConnection: close\r\n\r\n")

    def test_fixed_mtime_only_on_private_copy_and_detect_replacement(self):
        source = linux._snapshot(self.source)
        (self.root / "state").mkdir()
        snapshots = linux._seed_renderer(self.root, self.root, b"{}\n")
        self.assertEqual(linux._snapshot(self.source), source)
        page = self.root / "renderer/index.html"
        self.assertEqual(page.stat().st_mtime_ns, 1_700_000_000_000_000_000)
        self.assertEqual(page.read_bytes(), self.index)
        seed = self.root / "state/setup.json"
        self.assertEqual(seed.stat().st_mode & 0o777, 0o600)
        replacement = seed.with_suffix(".new")
        replacement.touch(mode=0o600)
        replacement.write_bytes(seed.read_bytes())
        os.utime(replacement, ns=(0, seed.stat().st_mtime_ns))
        replacement.replace(seed)
        self.assertNotEqual(linux._snapshot(seed), snapshots[seed])

    def test_refuses_empty_or_oversize_index_before_launch(self):
        for body in (b"", b"x" * 2049):
            self.source.write_bytes(body)
            with self.subTest(size=len(body)), self.assertRaisesRegex(ValueError, "index size"):
                linux.check_linux(self.root, setup=b"{}\n")

    def test_snapshot_receipt_requires_one_read_after_the_same_setup_decision(self):
        policy = check_repeat.reliquary.INDEX_POLICY
        setup = b"{}\n"
        seed = dict(bytes=len(setup), sha256=sha256(setup).hexdigest())
        root = dict(operation="file.inspect_rooted_directory", path="/state", value="42:7", error="")
        decision = dict(operation="file.probe_verified_rooted_path", path="/state/setup.json", value="file", error="")
        snapshot = dict(operation="file.read_rooted_snapshot", path="/renderer/index.html", limit=2097152,
                        modified_ms=1700000000000, bytes=len(self.index), sha256=sha256(self.index).hexdigest(), error="")
        clock = dict(operation="std_time.now")
        events = [root, dict(operation="net.next_ready"), clock, root, decision, snapshot, clock,
                  dict(operation="net.send_some")]

        def verify(rows):
            return check_repeat.check_snapshot(dict(setup=seed, services=rows), policy, self.index, setup)

        self.assertEqual(verify(events), "42:7")
        for changed in ([dict(root, value="42:8"), *events[1:]], events + [decision], events + [snapshot],
                        [*events[:4], snapshot, decision, *events[6:]],
                        [*events[:5], dict(snapshot, sha256="0" * 64), *events[6:]],
                        [*events[:5], dict(snapshot, modified_ms=0), *events[6:]]):
            with self.subTest(events=changed), self.assertRaises(ValueError):
                verify(changed)

        # A valid digest or another admitted name cannot substitute for the
        # member selected for this particular guest and Linux comparison.
        member, other = "assets/main-abcdefgh.js", "assets/other-ABCDEFGH.js"
        asset = dict(check_repeat.reliquary.ASSET_POLICY, members=[member, other])
        selected = [*events[:5], dict(snapshot, path="/renderer/" + member), *events[6:]]
        run = dict(setup=seed, services=selected, asset=member, text_limit=asset["text_limit"])
        self.assertEqual(check_repeat.check_snapshot(run, asset, self.index, setup, asset=member), "42:7")
        for altered in (dict(run, services=events), dict(run, asset=other), dict(run, text_limit=6291457)):
            with self.assertRaises(ValueError):
                check_repeat.check_snapshot(altered, asset, self.index, setup, asset=member)

    def asset_response(self, data, kind=b"javascript"):
        return (b"HTTP/1.1 200 OK\r\nContent-Type: text/" + kind + b"; charset=utf-8\r\n"
                b"Last-Modified: Tue, 14 Nov 2023 22:13:20 GMT\r\n"
                b'ETag: "' + sha256(data).hexdigest().encode() + b'"\r\n'
                b"Content-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data)

    def test_asset_complete_response_across_many_reads_and_eof(self):
        for asset, kind, size in (("assets/main-Cj48O-Qw.js", b"javascript", linux.ASSET_LIMIT),
                                  ("assets/terminal-CFbL2ovg.css", b"css", 4635)):
            data = b"x" * size
            message = self.asset_response(data, kind)
            parts = [message[i:i+65536] for i in range(0, len(message), 65536)]
            self.client.reset_mock()
            self.client.recv.side_effect = [*parts, b""]
            with self.subTest(asset=asset):
                result = linux._exchange(45678, index=data, asset=asset)
                request = f"GET /{asset} HTTP/1.1\r\nHost: 127.0.0.1:45678\r\nConnection: close\r\n\r\n"
                self.client.sendall.assert_called_once_with(request.encode())
                self.assertEqual(self.client.recv.call_count, len(parts) + 1)
                self.assertEqual(result["body_bytes"], size)
                self.assertEqual(result["body_sha256"], sha256(data).hexdigest())
                self.assertEqual(result["response_sha256"], sha256(message).hexdigest())
                self.assertTrue(result["client_eof"])

    def test_asset_metadata_framing_and_body_are_mandatory(self):
        data = b"test"
        asset = "assets/main-Cj48O-Qw.js"
        msg = self.asset_response(data)
        for changed in (msg.replace(b"javascript", b"css"),
                        msg.replace(b"2023", b"2022"),
                        msg.replace(b'ETag: "', b'ETag: W/"'),
                        msg.replace(b"Content-Length", b"Content-Length: 4\r\nContent-Length"),
                        msg.replace(b"Content-Length:", b"Content-Length :"),
                        msg.replace(b"Content-Length", b"Transfer-Encoding: chunked\r\nContent-Length"),
                        msg[:-1], msg + b"!"):
            self.client.recv.side_effect = [changed, b""]
            with self.subTest(message=changed), self.assertRaises(ValueError):
                linux._exchange(45678, index=data, asset=asset)
        self.client.recv.side_effect = [b"x" * 65536] * 32 + [b"x" * 1025]
        with self.assertRaisesRegex(ValueError, "exceeded"):
            linux._exchange(45678, index=data, asset=asset)

    def test_asset_name_and_setup_checked_before_staging_or_sending(self):
        asset = "assets/avatar--HEBUIUL.js"
        longest = "assets/" + "a" * 49 + "-abcdefgh.js"
        self.assertEqual(len(longest), 68)
        self.assertEqual(linux._member(longest), longest)
        for bad in ("", True, Path(asset), "/" + asset, asset + "?raw", asset + "\r\n", "assets/../" + asset,
                    "assets/other/file-abcdefgh.js", "assets/a%2fb-abcdefgh.js", "assets/name.js",
                    "assets/name-abcdefgh.svg", longest.replace("a-", "aa-")):
            with self.subTest(asset=bad), self.assertRaises(ValueError):
                linux.check_linux(self.root, setup=b"{}\n", asset=bad)
        for setup in (None, b"", "{}", b"x" * 32769):
            with self.assertRaises(ValueError):
                linux.check_linux(self.root, setup=setup, asset=asset)
        self.socket.assert_not_called()

    def test_asset_staging_only_copies_the_named_regular_file(self):
        name = "assets/avatar--HEBUIUL.js"
        asset = self.source.parent / name
        asset.parent.mkdir()
        asset.write_bytes(b"javascript")
        before = linux._snapshot(asset)
        (self.root / "state").mkdir()
        linux._seed_renderer(self.root, self.root, b"{}\n", asset=name)
        self.assertEqual(before, linux._snapshot(asset))
        directory = self.root / "renderer"
        self.assertEqual([p for p in directory.rglob("*") if p.is_file()], [directory / name])
        self.assertEqual((directory / name).read_bytes(), b"javascript")
        self.assertEqual((directory / name).stat().st_mtime_ns, linux.INDEX_MTIME_NS)
        for data in (b"", b"x" * (linux.ASSET_LIMIT + 1)):
            asset.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "asset size"):
                linux.check_linux(self.root, setup=b"{}\n", asset=name)
        asset.unlink()
        asset.symlink_to(self.source)
        with self.assertRaises(OSError):
            linux.check_linux(self.root, setup=b"{}\n", asset=name)
        asset.unlink()
        asset.parent.rmdir()
        asset.parent.symlink_to(directory / "assets", target_is_directory=True)
        with self.assertRaises(OSError):
            linux.check_linux(self.root, setup=b"{}\n", asset=name)
