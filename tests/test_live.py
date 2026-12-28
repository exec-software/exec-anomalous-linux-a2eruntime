# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Offline tests of the independent live WebView and Linux HTTP verifier."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_live as live
import repeat_linux as linux


FONT = "assets/stencil-ABcd34_x.ttf"
SCRIPT = "assets/main-9s5300I9.js"
CSS = "assets/sheet-39102a0g.css"
FILES = {"index.html": b"<html>", FONT: b"\x00\xff\x00\x01", SCRIPT: b"script",
         CSS: f"@font-face{{src:url(/{FONT})}}".encode()}
SETUP = b'{"showOnStartup":true}\n'
PORT = 40000
ADDRESS = f"http://127.0.0.1:{PORT}/"


class LiveLinuxTests(unittest.TestCase):
    def test_relocated_guest_excludes_hosted_launcher_and_interpreter(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source, guest = root / "bundle", root / "guest"
        excluded = ("libexec/launch", "libexec/probe_hosted.py", "bin/nilinterpreter", "bin/nilbuild",
                    "share/antimatter/renderer/index.html")
        for name in (*live.GUEST_FILES, *excluded):
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            (source / name).write_text(name)
        live.stage_guest(source, guest)
        self.assertEqual(sorted(p.read_text() for p in guest.rglob("*") if p.is_file()), sorted(live.GUEST_FILES))
        self.assertTrue(all(not (guest / name).exists() for name in excluded))
        with self.assertRaises(FileExistsError):
            live.stage_guest(source, guest)
        (source / "a2e").unlink()
        (source / "a2e").symlink_to(source / "libexec/launch")
        with self.assertRaises(ValueError):
            live.stage_guest(source, root / "bad")

    def test_fresh_only_and_in_browser_order(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory = root / "share/antimatter/renderer"
        (directory / "assets").mkdir(parents=True)
        for name, data in FILES.items():
            (directory / name).write_bytes(data)
        names = [CSS, SCRIPT, FONT]

        def worker(command, *, cwd, **kwargs):
            self.assertEqual(command[-6:], ["--live-worker", root, str(PORT), *names])
            self.assertEqual((cwd / "renderer" / FONT).read_bytes(), FILES[FONT])
            settings = cwd / "state/dimension-settings/settings.bin"
            settings.parent.mkdir()
            settings.write_bytes(b"initial")
            self.assertEqual((cwd / "state/setup.json").read_bytes(), SETUP)
            return process

        with patch.object(linux.subprocess, "Popen") as launch:
            process = launch.return_value
            process.returncode = 0
            process.communicate.return_value = (b'{"pid":1}', b"")
            launch.side_effect = worker
            result, = linux.check_linux(root, setup=SETUP, ports=[PORT], live=True, members=names)
            launch.assert_called_once()
            self.assertEqual(result["phase"], "fresh")
            self.assertEqual(result["settings_sha256"], sha256(b"initial").hexdigest())

    def test_no_font_extension_to_earlier_modes_or_unbounded_live_selection(self):
        with patch.object(linux.subprocess, "Popen") as launch:
            for options in (dict(asset=FONT), dict(members=[FONT]), dict(live=True),
                            dict(live=True, members=[FONT], asset=SCRIPT),
                            dict(live=True, members=[FONT], ports=[PORT, PORT]),
                            dict(live=True, members=[FONT, FONT]), dict(live=True, members=[FONT + "?bare"]),
                            dict(live=True, members=["assets/../" + FONT]), dict(live=True, members=["font.ttf"])):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    linux.check_linux(Path.cwd(), setup=SETUP, **options)
            launch.assert_not_called()

    def test_binary_font_requires_exact_mime_framing_metadata_and_eof(self):
        body = FILES[FONT]
        message = (b"HTTP/1.1 200 OK\r\nContent-Type: font/ttf\r\nContent-Length: 4\r\n"
                   b"Last-Modified: Tue, 14 Nov 2023 22:13:20 GMT\r\n"
                   b'ETag: "' + sha256(body).hexdigest().encode() + b'"\r\n\r\n' + body)
        with patch.object(linux.socket, "create_connection") as connect:
            client = connect.return_value.__enter__.return_value
            client.getsockname.return_value = (linux.HOST, 54321)
            client.recv.side_effect = [message[:-3], message[-3:], b""]
            result = linux._exchange(PORT, index=body, asset=FONT, live=True)
            self.assertEqual(result["response_sha256"], sha256(message).hexdigest())
            self.assertEqual(client.recv.call_count, 3)
            for invalid in (message.replace(b"font/ttf", b"font/ttf; charset=utf-8"),
                            message.replace(b"font/ttf", b"text/css"), message.replace(b"2023", b"2022"),
                            message.replace(b"ETag:", b"Unknown:"), message[:-1], message + b"\x00"):
                client.recv.side_effect = [invalid, b""]
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    linux._exchange(PORT, index=body, asset=FONT, live=True)


def window():
    rows = []

    def add(operation, value, **fields):
        rows.append(dict(operation="webview.v1." + operation, error="", value=value, **fields))

    def event(handle, kind, operation, payload):
        add("poll", handle)
        for field, value in dict(window=1, kind=kind, sequence=handle, operation=operation, value_kind=int(kind != 1),
                                 source_kind=0, frame_kind=0, failure_kind=0).items():
            add("event_number", value, field=field)
        for field in ("payload_json", "source_url", "source_origin", "detail"):
            add("event_text", payload if field == "payload_json" else "", field=field)
        add("release_event", 1)

    add("configure", 0)
    add("window", 1)
    event(2, 1, 0, "")
    add("set_minimum_window_size", 1)
    add("navigate", 4, address=ADDRESS)
    event(3, 3, 4, json.dumps(ADDRESS))
    add("show", 1)
    for handle, operation, result in ((4, 7, "Setup request pending"), (5, 10, "ready")):
        add("evaluate_function", operation, script_sha256=live.reliquary.SMOKE["script_sha256"])
        event(handle, 5, operation, json.dumps(result))
        if handle == 4:
            rows.append(dict(operation="TIME_SLEEP", ms=25, value=0, error=""))
    add("close", 1)
    return rows


class LiveWebViewTests(unittest.TestCase):
    def setUp(self):
        self.order = ["index.html", CSS, SCRIPT, FONT]
        self.policy = dict(live.reliquary.SESSION_POLICY, members=sorted(self.order[1:]), clients=4,
                           order="index-then-browser", fixtures=["live"], bridge=["setup:get"], ready="ready")
        self.report = dict(linux_probe=dict(live=self.policy, smoke=live.reliquary.SMOKE),
                           roles=dict(desktop=dict(sha256="desktop"), server=dict(sha256="server")))
        setup = dict(event="nil.executed", role="server", function=self.policy["setup"]["function"],
                     sha256="server", execution="anpg-native-nil", value=SETUP.decode().rstrip(), calls=1,
                     reads=1, steps=1)
        renderer = dict(order=self.order, address=ADDRESS, setup_requests=1, rejected=2, requests=7,
                        bytes=sum(map(len, FILES.values())) + len(b'{"ok":true,"result":{"showOnStartup":true}}'),
                        files={name: sha256(data).hexdigest() for name, data in FILES.items()})
        self.guest = dict(event="linux.probe", scenario="live", role="desktop", network="private-loopback",
                          execution="anpg-native-nil", sha256="desktop", reliquary_sha256="image",
                          status="returned", value=0, calls=1, steps=1, globals=1, patterns=1,
                          stdout="Antimatter WebView loaded the renderer and read application setup.\n",
                          setup=setup, renderer=renderer, services=window(),
                          live_server=dict(anpg=dict(monotonic_ms=[1, 2, 3, 32])),
                          anpg=dict(grants=["edition_read", "clock_read"], monotonic_ms=[10, 11, 12, 37]))

    def verify(self, guest, port=PORT):
        return live.check_desktop(guest, dict(sha256="image"), self.report, FILES, SETUP, port)

    def test_order_is_a_permutation_after_index_and_counts_each_delivery_once(self):
        self.assertEqual(list(self.verify(self.guest)), self.order[1:])
        renderer = self.guest["renderer"]
        for change in (dict(order=self.order[::-1]), dict(order=self.order[:-1]),
                       dict(order=[*self.order[:-1], SCRIPT]), dict(files={**renderer["files"], FONT: "incorrect"}),
                       dict(bytes=renderer["bytes"] + 1), dict(requests=8), dict(rejected=True), dict(setup_requests=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(dict(self.guest, renderer=renderer | change))
        with self.assertRaises(ValueError):
            self.verify(self.guest, PORT + 1)

    def test_desktop_identity_and_guest_setup_required(self):
        for change in (dict(scenario="smoke"), dict(paired_server={}), dict(role="server"),
                       dict(reliquary_sha256="other"), dict(sha256="other"), dict(status="blocked"),
                       dict(value=False), dict(stdout=""), dict(network="none"),
                       dict(live_server=dict(anpg=dict(monotonic_ms=[1, 2, 3, 4]))),
                       dict(live_server=dict(anpg=dict(monotonic_ms=[11, 12, 13, 14]))),
                       dict(setup=dict(self.guest["setup"], value="{}")), dict(setup=dict(self.guest["setup"], reads=0)),
                       dict(anpg=dict(self.guest["anpg"], monotonic_ms=[10, 11, 12, 36]))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(self.guest | change)

    def test_each_event_is_required_and_bound_to_the_correct_window(self):
        services = self.guest["services"]
        for i, row in enumerate(services):
            with self.subTest(index=i, operation=row["operation"]), self.assertRaises(ValueError):
                self.verify(dict(self.guest, services=services[:i] + services[i+1:]))
        for key, value in (("window", 42), ("operation", 42), ("payload_json", '"Setup request pending"'),
                           ("sequence", 1), ("failure_kind", 1), ("detail", "error")):
            guest = deepcopy(self.guest)
            next(row for row in reversed(guest["services"]) if row.get("field") == key)["value"] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(guest)
        for op, change in (("navigate", dict(address="http://127.0.0.1:80/")),
                           ("evaluate_function", dict(script_sha256="other")), ("close", dict(value=0))):
            guest = deepcopy(self.guest)
            next(row for row in guest["services"] if row["operation"] == "webview.v1." + op).update(change)
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.verify(guest)

    def test_guest_snapshots_must_follow_browser_order_even_for_the_same_signed_set(self):
        assets = self.verify(self.guest)
        root = dict(operation="file.inspect_rooted_directory", path="/state", error="", value="42:7")
        clock = dict(operation="std_time.now")
        events = [root]
        for name in self.order:
            events.extend([dict(operation="net.next_ready"), clock])
            if name == "index.html":
                events.extend([root, dict(operation="file.probe_verified_rooted_path", path="/state/setup.json",
                                          value="file", error="")])
            events.extend([dict(operation="file.read_rooted_snapshot", path="/renderer/" + name, error="",
                                modified_ms=1700000000000, limit=2097152, bytes=len(FILES[name]),
                                sha256=sha256(FILES[name]).hexdigest()), clock, dict(operation="net.send_some")])
        server = dict(services=events, setup=dict(bytes=len(SETUP), sha256=sha256(SETUP).hexdigest()))
        self.assertEqual(live.check_snapshot(server, self.policy, FILES["index.html"], SETUP, assets=assets), "42:7")
        with self.assertRaises(ValueError):
            live.check_snapshot(server, self.policy, FILES["index.html"], SETUP, assets=dict(sorted(assets.items())))
