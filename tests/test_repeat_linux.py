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

    def test_first_run_posts_are_same_origin_and_read_only(self):
        body = b'{"ok":true,"result":{"name":"","pronouns":"","about":"","updatedAt":0}}'
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                b"Content-Length: 71\r\n\r\n")
        for channel in ("user:set", "setup:complete", "user:get ", "other"):
            with self.assertRaises(ValueError):
                linux._bridge(45678, channel)
        self.socket.assert_not_called()
        self.client.recv.side_effect = [head, body, b""]
        result = linux._bridge(45678, "user:get")
        self.assertEqual(result["body_sha256"], sha256(body).hexdigest())
        self.assertEqual(result["value"], dict(name="", pronouns="", about="", updatedAt=0))
        payload = b'{"channel":"user:get","args":[]}'
        self.client.sendall.assert_called_once_with(
            b"POST /api/bridge HTTP/1.1\r\nHost: 127.0.0.1:45678\r\nOrigin: http://127.0.0.1:45678\r\n"
            b"Content-Type: application/json\r\nContent-Length: " + str(len(payload)).encode()
            + b"\r\nConnection: close\r\n\r\n" + payload)
        for invalid in (head.replace(b"200", b"403") + body, head.replace(b"71", b"72") + body,
                        head.replace(b"application/json", b"text/plain") + body,
                        head + body.replace(b"true", b"null"), head + body.replace(b"true", b"1   "),
                        head + body.replace(b"result", b"wrong!"), head + body + b" "):
            self.client.recv.side_effect = [invalid, b""]
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                linux._bridge(45678, "user:get")

    def test_surface_posts_have_canonical_http_and_complete_response_digests(self):
        for channel, body in (("surface:get", b'{"ok":true,"result":"lambda"}'),
                              ("surface:open-layout", b'{"ok":true,"result":{"version":0,"values":{}}}')):
            request = ('{"channel":"' + channel + '","args":[]}').encode()
            head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode() + b"\r\n\r\n")
            self.client.recv.side_effect = [head, body[:12], body[12:], b""]
            result = linux._surface_exchange(45678, channel)
            self.assertEqual(result["channel"], channel)
            self.assertEqual(result["response_sha256"], sha256(head + body).hexdigest())
            self.assertEqual(result["body_sha256"], sha256(body).hexdigest())
            self.assertEqual(self.client.sendall.call_args.args[0],
                             b"POST /api/bridge HTTP/1.1\r\nHost: 127.0.0.1:45678\r\nOrigin: http://127.0.0.1:45678\r\n"
                             b"Content-Type: application/json\r\nContent-Length: " + str(len(request)).encode()
                             + b"\r\nConnection: close\r\n\r\n" + request)
            for invalid in (head + body.replace(b"true", b"null"), head.replace(b"200", b"403") + body,
                            head.replace(b"application/json", b"text/plain") + body, head + body + b" ",
                            head + body[:-1], b"x" * 1025):
                self.client.recv.side_effect = [invalid, b""]
                with self.subTest(channel=channel, invalid=invalid[:80]), self.assertRaises(ValueError):
                    linux._surface_exchange(45678, channel)
        with self.assertRaises(ValueError):
            linux._surface_exchange(45678, "surface:set")
        with self.assertRaises(ValueError):
            linux._bridge(45678, "surface:get")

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


class RendererSessionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "state").mkdir()
        self.source = self.root / "share/antimatter/renderer"
        (self.source / "assets").mkdir(parents=True)
        self.assets = {"assets/alpha-ABCDEFGH.js": b"script", "assets/beta-12345678.css": b"style"}
        self.members = list(self.assets)
        self.index = b"<html></html>"
        self.setup = b"{}\n"
        for name, body in {"index.html": self.index, **self.assets}.items():
            (self.source / name).write_bytes(body)

    def test_first_run_creates_its_own_setup_and_never_publishes_user_json(self):
        with patch.object(linux.subprocess, "Popen") as launch:
            process = launch.return_value
            process.returncode = 0
            process.communicate.return_value = (b'{"pid":1}', b"")

            def worker(command, *, cwd, **kwargs):
                self.assertIn("--profile-worker", command)
                state = cwd / "state"
                self.assertEqual(list(state.iterdir()), [])
                settings = state / "dimension-settings/settings.bin"
                settings.parent.mkdir()
                settings.write_bytes(b"initial")
                (state / "setup.json").write_bytes(setup)
                if profile == "file":
                    (state / "user.json").write_bytes(b"{}")
                elif profile == "link":
                    (state / "user.json").symlink_to(state / "missing")
                return process

            launch.side_effect = worker
            options = dict(setup=self.setup, members=self.members, first_run_profile=True)
            with self.assertRaises(ValueError):
                linux.check_linux(self.root, **options)
            launch.assert_not_called()
            setup, profile = self.setup, None
            result, = linux.check_linux(self.root, live=True, **options)
            self.assertIs(result["user_json_absent"], True)
            for setup, profile in ((b"changed", None), (self.setup, "file"), (self.setup, "link")):
                with self.subTest(setup=setup, profile=profile), self.assertRaises(ValueError):
                    linux.check_linux(self.root, live=True, **options)

    def test_lambda_worker_stages_only_files_and_rejects_changed_state(self):
        order = [self.members[0], "surface:get", self.members[1], "surface:open-layout"]
        options = dict(setup=self.setup, members=order, live=True, first_run_profile=True, lambda_desktop=True)
        with patch.object(linux.subprocess, "Popen") as launch:
            for change in (dict(lambda_desktop=False), dict(first_run_profile=False), dict(members=order[::-1]),
                           dict(members=order + ["surface:get"]), dict(members=order[:-1]), dict(members=["surface:get"]),
                           dict(members=order + ["surface:set"]), dict(members=order + [None])):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    linux.check_linux(self.root, **(options | change))
            launch.assert_not_called()

            def worker(command, *, cwd, **kwargs):
                self.assertIn("--lambda-worker", command)
                self.assertEqual(command[-len(order):], order)
                self.assertEqual({str(p.relative_to(cwd / "renderer")) for p in (cwd / "renderer").rglob("*")
                                  if p.is_file()}, {"index.html", *self.members})
                state = cwd / "state"
                settings = state / "dimension-settings/settings.bin"
                settings.parent.mkdir()
                settings.write_bytes(b"initial")
                (state / "setup.json").write_bytes(self.setup)
                if created:
                    (state / created).symlink_to(state / "missing")
                return launch.return_value

            launch.side_effect = worker
            launch.return_value.returncode = 0
            launch.return_value.communicate.return_value = (b'{"pid":1}', b"")
            created = None
            result, = linux.check_linux(self.root, **options)
            self.assertEqual(result["surface_files_absent"], ["/state/desktop-surface.json", "/state/lambda-layout.json"])
            for created in ("desktop-surface.json", "lambda-layout.json"):
                with self.subTest(created=created), self.assertRaises(ValueError):
                    linux.check_linux(self.root, **options)

    def test_lambda_reads_replace_only_their_own_snapshot_and_hold_the_settings_lock(self):
        paths = {"surface:get": "/state/desktop-surface.json", "surface:open-layout": "/state/lambda-layout.json"}
        order = ["index.html", "surface:get", *self.members, "surface:open-layout"]
        acquire = dict(operation="file.acquire_file_lock", path="/state/dimension-settings/settings.lock",
                       error="", value=12)
        held = dict(operation="file.file_lock_is_held", handle=12, error="", value=1)
        clock = dict(operation="std_time.now", error="", value=1234)
        events = [acquire]

        def net(names):
            events.extend(dict(operation="net." + name) for name in names.split())

        for name in order:
            net("wait next_ready accept set_blocking set_no_delay")
            events.append(clock)
            net("peer_address watch accept next_ready")
            events.extend([clock] * 6)
            net("wait next_ready receive received")
            events.append(clock)
            net("next_ready")
            events.append(clock)
            if name == "index.html":
                events.extend([dict(operation="file.inspect_rooted_directory"),
                               dict(operation="file.probe_verified_rooted_path")])
            if name in paths:
                events.extend([held, dict(operation="file.exists", path=paths[name], error="", value=0)])
            else:
                events.append(dict(operation="file.read_rooted_snapshot"))
            events.append(clock)
            net("send_some")
            events.append(clock)
            net("unwatch close")
            events.extend([clock] * 5)

        check_repeat.check_lambda_services(events, order)
        i = events.index(held)
        for at, changed in ((0, dict(acquire, value=13)), (i, dict(held, handle=13)), (i, dict(held, value=True)),
                            (i+1, dict(events[i+1], value=1)), (i+1, dict(events[i+1], path=paths[order[-1]])),
                            (i+1, dict(operation="file.read_rooted_snapshot")), (i-1, dict(clock, value=False)),
                            (i+2, dict(clock, error="unavailable")), (i+2, dict(clock, error=False))):
            with self.subTest(at=at, changed=changed), self.assertRaises(ValueError):
                check_repeat.check_lambda_services([*events[:at], changed, *events[at+1:]], order)
        for invalid in (events[:-1], [*events, clock], [*events[:i], *events[i+1:]], [events[i+1], *events]):
            with self.assertRaises(ValueError):
                check_repeat.check_lambda_services(invalid, order)
        with self.assertRaises(ValueError):
            check_repeat.check_lambda_services(events, ["index.html", *self.members, *paths])

    def test_linux_session_stages_only_these_members_and_serves_them_on_one_process(self):
        (self.source / "assets/other-abcdefgh.js").write_bytes(b"extra")
        before = {p: linux._snapshot(p) for p in self.source.rglob("*") if p.is_file()}
        staged = linux._seed_renderer(self.root, self.root, self.setup, members=self.members)
        self.assertEqual(set(staged), {self.root / "state/setup.json", self.root / "renderer/index.html",
                                      *(self.root / "renderer" / name for name in self.members)})
        for path in staged:
            if path.name != "setup.json":
                self.assertEqual(path.stat().st_mtime_ns, linux.INDEX_MTIME_NS)
        self.assertEqual(before, {p: linux._snapshot(p) for p in before})

        self.enterContext(patch("a2e.probe.private_loopback"))
        self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        self.enterContext(patch.dict(os.environ, {"HOME": str(self.root / "home"),
                                                "ANTIMATTER_STATE_DIR": str(self.root / "state")}, clear=True))
        self.enterContext(patch.object(Path, "read_text", return_value="header\n0: 0100007F:1234 0 0A"))
        launch = self.enterContext(patch.object(linux.subprocess, "Popen"))
        launch.return_value.poll.return_value = None
        exchange = self.enterContext(patch.object(linux, "_exchange"))
        exchange.side_effect = [dict(client_port=50100+i, response_sha256=str(i)) for i in range(3)]
        result = linux._run(self.root, 0x1234, renderer=True, members=self.members)
        launch.assert_called_once()
        launch.return_value.kill.assert_called_once()
        self.assertEqual(result["pid"], launch.return_value.pid)
        self.assertEqual([(call.args, call.kwargs) for call in exchange.call_args_list],
                         [((0x1234,), dict(index=body, asset=name))
                          for name, body in [(None, self.index), *self.assets.items()]])

    def test_linux_session_rejects_unordered_invalid_or_excess_inputs_before_launch(self):
        too_many = [f"assets/asset{i:02d}-12345678.js" for i in range(20)]
        with patch.object(linux.subprocess, "Popen") as launch:
            for names in ([], too_many, self.members[::-1], self.members * 2, [None], ["index.html"],
                          [self.members[0], "assets/b-12345678.js/extra"]):
                with self.subTest(names=names), self.assertRaises(ValueError):
                    linux.check_linux(self.root, setup=self.setup, members=names)
            with self.assertRaises(ValueError):
                linux.check_linux(self.root, members=self.members)
            with self.assertRaises(ValueError):
                linux.check_linux(self.root, setup=self.setup, members=self.members, asset=self.members[0])
            for name in self.members:
                (self.source / name).write_bytes(b"x" * linux.ASSET_LIMIT)
            with self.assertRaisesRegex(ValueError, "4 MiB"):
                linux.check_linux(self.root, setup=self.setup, members=self.members)
            launch.assert_not_called()

    def test_one_setup_decision_then_one_ordered_snapshot_per_response(self):
        policy = dict(check_repeat.reliquary.SESSION_POLICY, members=self.members, clients=3)
        root = dict(operation="file.inspect_rooted_directory", path="/state", value="42:7", error="")
        decision = dict(operation="file.probe_verified_rooted_path", path="/state/setup.json", value="file", error="")
        ready = dict(operation="net.next_ready")
        clock = dict(operation="std_time.now")
        send = dict(operation="net.send_some")
        seed = dict(bytes=len(self.setup), sha256=sha256(self.setup).hexdigest())
        events = [root]
        for name, body in {"index.html": self.index, **self.assets}.items():
            events.extend([ready, clock])
            if name == "index.html":
                events.extend([root, decision])
            events.extend([dict(operation="file.read_rooted_snapshot", path="/renderer/" + name, limit=2097152,
                                modified_ms=1700000000000, bytes=len(body), sha256=sha256(body).hexdigest(), error=""),
                           clock, send])

        def verify(rows):
            run = dict(setup=seed, services=rows)
            return check_repeat.check_snapshot(run, policy, self.index, self.setup, assets=self.assets)

        self.assertEqual(verify(events), "42:7")
        for altered in (events[:-5], events + events[-5:], events[:8] + events[-5:] + events[8:-5],
                        [*events[:-3], root, decision, *events[-3:]],
                        [*events[:-3], dict(events[-3], sha256="0"*64), *events[-2:]],
                        [*events[:-3], dict(events[-3], path=events[-8]["path"]), *events[-2:]],
                        [*events[:-3], send, clock, events[-3]]):
            with self.subTest(events=altered), self.assertRaises(ValueError):
                verify(altered)

    def test_session_usage_is_bound_to_the_signed_limits(self):
        policy = dict(check_repeat.reliquary.SESSION_POLICY, members=self.members, clients=3)
        report = dict(linux_probe=dict(session=policy, settings={}), roles=dict(server=dict(sha256="role")))
        receipt = dict(sha256="image")
        run = dict(status="blocked", scenario="session", role="server", execution="anpg-native-nil",
                   network="private-loopback", sha256="role", reliquary_sha256="image", members=self.members,
                   anpg=dict(grants=["edition_read", "clock_read"], monotonic_ms=[1, 2, 3, 4]),
                   blocked=dict(interop="net.wait", function="nil__std__net__wait", line=369),
                   steps=1, calls=1, text_bytes=policy["text_limit"], cells_used=policy["cell_limit"],
                   services=[dict(operation="net.wait")] * (3 + 17 * 3))
        run.update({key: value for key, value in policy.items() if key.endswith("_limit")})
        self.enterContext(patch.object(check_repeat, "check_settings"))
        check_repeat.check_launch(run, "session", receipt, report)
        for key in ("cells_used", "text_bytes"):
            for usage in (True, 0, run[key]+1):
                with self.subTest(key=key, usage=usage), self.assertRaises(ValueError):
                    check_repeat.check_launch(dict(run, **{key: usage}), "session", receipt, report)
        for change in (dict(asset=self.members[0]), dict(members=self.members[::-1]), dict(service_limit=9999),
                       dict(text_limit=policy["text_limit"]+1), dict(cell_limit=policy["cell_limit"]+1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_repeat.check_launch(dict(run, **change), "session", receipt, report)
