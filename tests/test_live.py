# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Offline tests of the independent live WebView and Linux HTTP verifier."""

from copy import deepcopy
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_live as live
import check_repeat as repeat
import repeat_linux as linux


FONT = "assets/stencil-ABcd34_x.ttf"
SCRIPT = "assets/main-9s5300I9.js"
CSS = "assets/sheet-39102a0g.css"
FILES = {"index.html": b"<html>", FONT: b"\x00\xff\x00\x01", SCRIPT: b"script",
         CSS: f"@font-face{{src:url(/{FONT})}}".encode()}
SETUP = b'{"showOnStartup":true}\n'
PROFILE = b'{"name":"","pronouns":"","about":"","updatedAt":0}\n'
PROFILE_FUNCTION = "antimatter__preferences__default_profile"
PORT = 40000
ADDRESS = f"http://127.0.0.1:{PORT}/"


class LiveLinuxTests(unittest.TestCase):
    def test_opposite_stale_save_outcomes_are_not_interchangeable(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for version, flag in ((27, "preserve_clear"), (28, "stale_draft"), (27, "message_bookmark"),
                              (28, "message_bookmark"), (29, "clear_draft"), (29, "stale_draft"),
                              (29, "preserve_clear"), (29, "remove_bookmark"), (30, "message_bookmark"),
                              (30, "stale_draft"), (30, "preserve_clear"), (30, "clear_draft"),
                              (27, "draft_revisions"), (28, "draft_revisions"), (29, "draft_revisions"),
                              (30, "draft_revisions"), (31, "stale_draft"), (31, "preserve_clear"),
                              (31, "clear_draft"), (31, "message_bookmark"), (31, "remove_bookmark"),
                              (31, "multiline_draft"), (32, "draft_revisions"), (32, "clear_draft"),
                              (32, "message_bookmark"), (32, "remove_bookmark"), (32, "unicode_escapes"),
                              (33, "draft_revisions"), (33, "multiline_draft"), (33, "clear_draft"),
                              (33, "message_bookmark"), (33, "remove_bookmark"), (33, "thread_rename"),
                              (34, "unicode_escapes"), (34, "multiline_draft"), (34, "draft_revisions"),
                              (34, "message_bookmark"), (34, "clear_draft"), (34, "stale_rename"),
                              (35, "thread_rename"), (35, "unicode_escapes"), (35, "multiline_draft"),
                              (35, "draft_revisions"), (35, "stale_draft"), (35, "message_bookmark"),
                              (35, "stale_selection"), (36, "stale_rename"), (36, "thread_rename"),
                              (36, "unicode_escapes"), (36, "stale_draft"), (36, "message_bookmark"),
                              (36, "empty_selection"), (37, "stale_selection"), (37, "stale_rename"),
                              (37, "thread_rename"), (37, "clear_draft"), (37, "message_bookmark"),
                              (36, "selection_fallback"), (37, "selection_fallback"),
                              (38, "empty_selection"), (38, "stale_selection"), (38, "stale_rename"),
                              (38, "thread_rename"), (38, "clear_draft"), (38, "message_bookmark"),
                              (36, "selection_switch"), (37, "selection_switch"), (38, "selection_switch"),
                              (39, "stale_selection"), (39, "empty_selection"), (39, "selection_fallback"),
                              (39, "thread_rename"), (39, "stale_rename"), (39, "clear_draft")):
            report = {"linux_probe": {"schema": f"a2e.linux.probe.v{version}"}}
            with self.subTest(version=version, flag=flag), patch.object(live.reliquary, "snapshot", return_value=b""), \
                    patch.object(live.reliquary, "admit", return_value=({}, report, {})), \
                    self.assertRaisesRegex(ValueError, "package with --" + flag.replace("_", "-")):
                live.check(root, **{flag: True})

    def test_repeat_checker_recognizes_reviewed_schemas_without_guessing_future_versions(self):
        pair = Path(self.enterContext(tempfile.TemporaryDirectory()))
        bundle = pair / "anomalous"
        (bundle / "libexec").mkdir(parents=True)
        (bundle / "antimatter-next.re").touch()
        (bundle / "libexec/reliquary.pub").touch()
        for version in ("11", "12", "28", "29", "029", "30", "030", "31", "031", "32", "032", "33", "033",
                        "34", "034", "35", "035", "36", "036", "37", "037", "38", "038", "39", "039", "40"):
            report = {"linux_probe": {"schema": f"a2e.linux.probe.v{version}"}}
            # A recognized schema must proceed to the independent session policy check.
            recognized = version in ("12", "28", "29", "30", "31", "32", "33", "34", "35", "36", "37", "38", "39")
            message = "renderer-session" if recognized else "repeat-health"
            with self.subTest(version=version), patch.object(repeat.reliquary, "admit", return_value=({}, report, {})), \
                    self.assertRaisesRegex(ValueError, "package with --" + message):
                repeat.check(pair, renderer_session=True)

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

    def verify(self, guest, port=PORT, *, profile=None):
        return live.check_desktop(guest, dict(sha256="image"), self.report, FILES, SETUP, port, profile=profile)

    def first_run(self):
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v17"
        self.policy.update(bridge=["setup:get", "user:get"], profile_function=PROFILE_FUNCTION)
        guest = deepcopy(self.guest)
        guest["live_server"]["user_json_absent"] = True
        guest["profile"] = dict(guest["setup"], function=PROFILE_FUNCTION, value=PROFILE.decode().rstrip())
        renderer = guest["renderer"]
        renderer.update(profile_requests=2, requests=renderer["requests"] + 2, bytes=renderer["bytes"] + 2 * 71)
        renderer["bridge_sha256"] = {
            channel: sha256(b'{"ok":true,"result":' + body.rstrip() + b'}').hexdigest()
            for channel, body in (("setup:get", SETUP), ("user:get", PROFILE))
        }
        return guest

    def lambda_guest(self):
        guest = self.first_run()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v18"
        self.policy.update(clients=6, guest_bridge={
            "channels": ["surface:get", "surface:open-layout"], "method": "POST", "path": "/api/bridge",
            "max_bytes": 256, "response_limit": 1024,
            "missing": ["/state/desktop-surface.json", "/state/lambda-layout.json"],
        })
        guest["live_server"]["surface_files_absent"] = self.policy["guest_bridge"]["missing"].copy()
        renderer = guest["renderer"]
        renderer["order"] = ["index.html", CSS, "surface:get", SCRIPT, "surface:open-layout", FONT]
        renderer["requests"] += 2
        renderer["bytes"] += 29 + 46
        return guest

    def test_v19_commits_once_then_opens_the_same_layout_in_a_new_browser_order(self):
        first = self.lambda_guest()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v19"
        self.policy.update(clients=7, layout=dict(expected_version=0, max_bytes=3072, commits=1,
                           reopen=dict(clients=6, waits=12, response_limit=4096, read_limit=921600)))
        self.policy["guest_bridge"]["channels"].append("surface:commit-layout")
        self.policy["guest_bridge"]["max_bytes"] = 4096
        again = deepcopy(first)
        data = b'{"antimatter.lambda.views":"{}"}'
        first["renderer"]["order"].insert(5, "surface:commit-layout")
        first["renderer"]["bytes"] += 22
        first["renderer"]["requests"] += 1
        again["renderer"]["order"] = ["index.html", FONT, SCRIPT, "surface:get", CSS, "surface:open-layout"]
        again["renderer"]["bytes"] += len(data) - 2

        def verify(guest, reopen):
            return live.check_desktop(guest, dict(sha256="image"), self.report, FILES, SETUP,
                                      PORT, profile=PROFILE, layout=data, reopen=reopen)

        self.assertEqual(verify(first, False)["surface:commit-layout"], b'{"ok":true,"result":1}')
        restored = verify(again, True)
        self.assertEqual(restored["surface:open-layout"], b'{"ok":true,"result":{"version":1,"values":' + data + b'}}')
        self.assertNotIn("surface:commit-layout", restored)
        for guest, reopen in ((first, True), (again, False)):
            with self.assertRaises(ValueError):
                verify(guest, reopen)
        for guest, reopen in ((first, False), (again, True)):
            renderer = guest["renderer"]
            for change in (dict(bytes=renderer["bytes"]-1), dict(requests=renderer["requests"]+1),
                           dict(order=renderer["order"][:-1]),
                           dict(files=renderer["files"] | {"surface:commit-layout": "bad"})):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    verify(dict(guest, renderer=renderer | change), reopen)
        signed = self.policy["layout"]
        for change in (dict(commits=True), dict(max_bytes=3073), dict(expected_version=False),
                       dict(reopen=signed["reopen"] | {"clients": 7}), dict(reopen={}), dict(extra=True)):
            self.policy["layout"] = signed | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify(first, False)

    def test_v20_requires_the_reviewed_server_edit_and_version_two_on_the_final_desktop(self):
        again = self.lambda_guest()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v20"
        edit = dict(clients=6, waits=12, expected_version=1, commits=2, member=SCRIPT, name="Plan", stale_name="Old!")
        self.policy.update(clients=7, edit=edit, layout=dict(expected_version=0, max_bytes=3072, commits=1,
                           reopen=dict(clients=6, waits=12, response_limit=4096, read_limit=921600)))
        self.policy["guest_bridge"]["channels"].append(linux.COMMIT)
        self.policy["guest_bridge"]["max_bytes"] = 4096
        data = b'{"antimatter.lambda.views":"Plan"}'
        again["renderer"]["bytes"] += len(data) - 2

        def verify():
            return live.check_desktop(again, dict(sha256="image"), self.report, FILES, SETUP,
                                      PORT, profile=PROFILE, layout=data, reopen=True)

        self.assertEqual(verify()[linux.OPEN_LAYOUT], b'{"ok":true,"result":{"version":2,"values":' + data + b'}}')
        for change in (dict(commits=1), dict(member=CSS), dict(expected_version=True), dict(name="Desk"),
                       dict(stale_name="Plan"), dict(clients=7), dict(waits=14), dict(extra=True)):
            self.policy["edit"] = edit | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        del self.policy["edit"]
        with self.assertRaises(ValueError):
            verify()

    def completed_desktop(self):
        again = self.lambda_guest()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v21"
        scope = dict(clients=4, waits=8, member=SCRIPT, name="Ada", save=["user:set", "setup:complete"],
                     read=["user:get", "setup:get"], read_limit=32768, max_bytes=768,
                     request_limit=256, response_limit=1024)
        self.policy.update(clients=7, completion=scope, layout=dict(expected_version=0, max_bytes=3072, commits=1,
                           reopen=dict(clients=6, waits=12, response_limit=4096, read_limit=921600)))
        self.policy["guest_bridge"].update(max_bytes=4096)
        self.policy["guest_bridge"]["channels"].append(linux.COMMIT)
        layout = b'{"antimatter.lambda.views":"{}"}'
        values = {"user": dict(about="", name="Ada", pronouns="", updatedAt=100),
                  "setup": dict(completedAt=200, showOnStartup=False)}
        records = {}
        for name, value in values.items():
            data = linux.preference_bytes(value) + (b"\n" if name == "setup" else b"")
            records[name] = dict(bytes=len(data), mode=0o600, modified_ms=203, value=value,
                                 sha256=sha256(data).hexdigest())
        again["live_server"].update(preferences=records, user_json_absent=False)
        setup, user = (linux.preference_body(values[k]) for k in ("setup", "user"))
        renderer = again["renderer"]
        renderer["bytes"] += len(layout) - 2 + len(setup) - len(live.bridge_body(json.loads(SETUP))) - 2 * 71
        renderer.update(profile_requests=0, requests=renderer["requests"] - 2,
                        bridge_sha256={"setup:get": sha256(setup).hexdigest()})

        def verify():
            return live.check_desktop(again, dict(sha256="image"), self.report, FILES, SETUP,
                                      PORT, profile=PROFILE, layout=layout, reopen=True)

        return again, verify, user, layout

    def test_completed_desktop_must_deliver_both_verified_readback_bodies(self):
        again, verify, user, layout = self.completed_desktop()
        scope = self.policy["completion"]
        renderer = again["renderer"]
        records = again["live_server"]["preferences"]
        values = {k: v["value"] for k, v in records.items()}
        with self.assertRaises(ValueError):
            verify()
        renderer["bridge_sha256"]["user:get"] = sha256(user).hexdigest()
        with self.assertRaises(ValueError):
            verify()
        renderer.update(profile_requests=1, requests=renderer["requests"] + 1, bytes=renderer["bytes"] + len(user))
        self.assertEqual(verify()[linux.OPEN_LAYOUT], linux.reopened_body(layout))
        for change in (dict(clients=5), dict(member=CSS), dict(waits=9), dict(name="Eve"), dict(max_bytes=769),
                       dict(save=scope["save"][::-1]), dict(read=scope["save"]), dict(request_limit=4096)):
            self.policy["completion"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["completion"] = scope
        for change in (dict(name="Eve"), dict(updatedAt=True), dict(about="x")):
            records["user"]["value"] = values["user"] | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        records["user"]["value"] = values["user"]
        renderer["bridge_sha256"]["setup:get"] = sha256(live.bridge_body(json.loads(SETUP))).hexdigest()
        with self.assertRaises(ValueError):
            verify()

    def conversation_desktop(self):
        again, verify, user, _ = self.completed_desktop()
        renderer = again["renderer"]
        renderer["bridge_sha256"]["user:get"] = sha256(user).hexdigest()
        renderer.update(profile_requests=1, requests=renderer["requests"] + 1, bytes=renderer["bytes"] + len(user))
        verify()
        scope = dict(member=SCRIPT, save=["conversations:load", "conversations:save"], read=["conversations:load"],
                     save_clients=4, read_clients=3, save_waits=8, read_waits=6, request_limit=1024,
                     response_limit=1024, max_bytes=768, read_limit=32505856, drain_ms=10000,
                     thread=dict(id="desk-1", title="A2E notebook", messages=[], createdAt=1700000000000,
                                 pinnedAt=1700000000001))
        self.policy["history"] = scope
        with self.assertRaises(ValueError):
            verify()  # v21 cannot opt into conversations.
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v22"
        with self.assertRaises(ValueError):
            verify()
        data = linux.preference_bytes(linux.SAVED_HISTORY)
        body = linux.preference_body(linux.SAVED_HISTORY)
        again["live_server"]["history"] = dict(bytes=205, mode=0o600, modified_ms=204, value=linux.SAVED_HISTORY,
                                                 sha256=sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            verify()
        renderer.update(history_requests=1, requests=renderer["requests"] + 1, bytes=renderer["bytes"] + len(body))
        with self.assertRaises(ValueError):
            verify()
        renderer["bridge_sha256"]["conversations:load"] = sha256(body).hexdigest()
        verify()
        return again, verify

    def test_conversation_restart_requires_the_exact_checkpoint_and_browser_delivery(self):
        again, verify = self.conversation_desktop()
        renderer = again["renderer"]
        scope = self.policy["history"]
        data = linux.preference_bytes(linux.SAVED_HISTORY)
        for change in (dict(member=CSS), dict(save=scope["save"][::-1]), dict(read=scope["save"]),
                       dict(save_clients=3), dict(read_waits=8), dict(read_limit=768), dict(request_limit=256),
                       dict(response_limit=4096), dict(max_bytes=769), dict(drain_ms=10001),
                       dict(thread=scope["thread"] | dict(pinnedAt=None))):
            self.policy["history"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["history"] = scope
        for count in (True, 0, -1, 2, None):
            renderer["history_requests"] = count
            with self.subTest(count=count), self.assertRaises(ValueError):
                verify()
        renderer["history_requests"] = 1
        renderer["bridge_sha256"]["conversations:load"] = sha256(data).hexdigest()
        with self.assertRaises(ValueError):
            verify()

    def edited_desktop(self):
        again, verify = self.conversation_desktop()
        renderer = again["renderer"]
        scope = dict(member=SCRIPT, clients=4, waits=8, base_revision=1, request_limit=1024, response_limit=1024,
                     save=["conversations:save", "conversations:save"],
                     message=dict(id="note-1", role="user", content="Keep this note after restart."),
                     stale_content="Replace this with a stale note.")
        self.policy["history_edit"] = scope
        with self.assertRaises(ValueError):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v23"
        with self.assertRaises(ValueError):
            verify()
        data = linux.preference_bytes(linux.EDITED_HISTORY)
        again["live_server"]["history"] = dict(bytes=276, mode=0o600, modified_ms=205,
                                                 value=linux.EDITED_HISTORY, sha256=sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            verify()
        body = linux.preference_body(linux.EDITED_HISTORY)
        renderer["bridge_sha256"]["conversations:load"] = sha256(body).hexdigest()
        renderer["bytes"] += len(body) - len(linux.preference_body(linux.SAVED_HISTORY))
        verify()
        return again, verify

    def test_conversation_edit_requires_the_exact_note_and_revision_two_browser_reply(self):
        _, verify = self.edited_desktop()
        scope = self.policy["history_edit"]
        for change in (dict(member=CSS), dict(clients=3), dict(waits=9), dict(base_revision=True),
                       dict(request_limit=512), dict(response_limit=2048), dict(save=scope["save"][:1]),
                       dict(message=scope["message"] | dict(role="assistant")),
                       dict(stale_content=scope["message"]["content"]), dict(extra=True)):
            self.policy["history_edit"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        del self.policy["history_edit"]
        with self.assertRaises(ValueError):
            verify()

    def checkpoint_desktop(self):
        again, verify = self.edited_desktop()
        renderer = again["renderer"]
        scope = dict(channel="conversations:save", mode="receipt", revision=2, requests=1,
                     request_limit=1024, response_limit=1024,
                     body_sha256="912fc2e069e007523be7ad263010ba04f13c15e4ca69ec4eff53171d517eb231",
                     reply_sha256="5def99c07e990a054c68bd2da389a3c0beea65c443bdf20a0385d1c9919afdda")
        self.policy["checkpoint"] = scope
        with self.assertRaises(ValueError):
            verify()  # Under v23 the renderer cannot self-authorize the checkpoint.
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v24"
        self.policy["layout"]["reopen"].update(clients=7, waits=14)
        with self.assertRaises(ValueError):
            verify()
        order = renderer["order"]
        renderer.update(checkpoint_requests=1, bytes=renderer["bytes"] + 99, requests=renderer["requests"] + 1)
        renderer["bridge_sha256"][linux.CHECKPOINT] = scope["reply_sha256"]
        for position in range(len(order) + 1):
            renderer["order"] = [*order[:position], linux.CHECKPOINT, *order[position:]]
            if position <= order.index(linux.OPEN_LAYOUT):
                with self.subTest(position=position), self.assertRaises(ValueError):
                    verify()
            else:
                self.assertEqual(verify()[linux.CHECKPOINT], linux.CHECKPOINT_REPLY)
        return again, verify

    def test_renderer_checkpoint_is_one_signed_post_after_open_layout(self):
        again, verify = self.checkpoint_desktop()
        scope = self.policy["checkpoint"]
        renderer = again["renderer"]
        for change in (dict(requests=True), dict(revision=1), dict(mode="write"), dict(request_limit=2048),
                       dict(response_limit=100), dict(body_sha256="bad"), dict(reply_sha256="bad"), dict(extra=0)):
            self.policy["checkpoint"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["checkpoint"] = scope
        for change in (dict(checkpoint_requests=True), dict(checkpoint_requests=0), dict(checkpoint_requests=2),
                       dict(order=renderer["order"] + [linux.CHECKPOINT]), dict(bytes=renderer["bytes"] - 99),
                       dict(bridge_sha256=renderer["bridge_sha256"] | {linux.CHECKPOINT: scope["body_sha256"]})):
            again["renderer"] = renderer | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        again["renderer"] = renderer
        self.policy["layout"]["reopen"].update(clients=6, waits=12)
        with self.assertRaises(ValueError):
            verify()

    def draft_desktop(self):
        again, verify = self.checkpoint_desktop()
        renderer = again["renderer"]
        scope = dict(member=SCRIPT, save=["conversations:save", "conversations:load"], clients=4, waits=8,
                     base_revision=2, thread_revision=2, request_limit=1024, response_limit=1024, mode="receipt",
                     draft=dict(text="Keep this draft.", attachments=[]),
                     body_sha256="0a21facf16f14157f0fc369bb95ee5e0384792fb8750740f0bcb6bc4abfb517c")
        self.policy["history_draft"] = scope
        with self.assertRaises(ValueError):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v25"
        checkpoint = self.policy["checkpoint"] | dict(
            revision=3, body_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
            reply_sha256="d4bda96f2055da1109941c01926d9821b5fc738c99245e4bff4fb02547320858")
        self.policy["checkpoint"] = checkpoint
        with self.assertRaises(ValueError):
            verify()
        data = linux.preference_bytes(linux.DRAFT_HISTORY)
        again["live_server"]["history"] = dict(bytes=329, mode=0o600, modified_ms=206,
                                                 value=linux.DRAFT_HISTORY, sha256=sha256(data).hexdigest())
        renderer["bridge_sha256"]["conversations:load"] = sha256(linux.preference_body(linux.DRAFT_HISTORY)).hexdigest()
        renderer["bytes"] += 329 - 276
        with self.assertRaises(ValueError):
            verify()
        renderer["bridge_sha256"][linux.CHECKPOINT] = checkpoint["reply_sha256"]
        self.assertEqual(verify()[linux.CHECKPOINT], linux.DRAFT_REPLY)
        return again, verify

    def test_draft_changes_only_store_revision_and_binds_both_distinct_save_requests(self):
        _, verify = self.draft_desktop()
        scope, checkpoint = self.policy["history_draft"], self.policy["checkpoint"]
        for change in (dict(base_revision=3), dict(thread_revision=3), dict(clients=5), dict(save=scope["save"][::-1]),
                       dict(mode="full"), dict(body_sha256=checkpoint["body_sha256"]),
                       dict(draft=dict(text="Keep this draft.", attachments=["extra"]))):
            self.policy["history_draft"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["history_draft"] = scope
        self.policy["checkpoint"] = checkpoint | dict(body_sha256=scope["body_sha256"])
        with self.assertRaises(ValueError):
            verify()

    def clear_desktop(self):
        again, verify = self.draft_desktop()
        renderer = again["renderer"]
        scope = dict(member=SCRIPT, clients=4, waits=8, request_limit=1024, response_limit=1024,
                     save=["conversations:save"] * 2, base_revision=3, thread_revision=2, mode="receipt", drafts={},
                     body_sha256="433af46d5b81463779464de9d4c9f82762a1d347ff3089b9e2c831ba04336a9f")
        self.policy["history_clear"] = scope
        with self.assertRaises(ValueError):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v26"
        checkpoint = self.policy["checkpoint"] | dict(
            revision=4, body_sha256="b0ad2fea077d6c3167a859e617bab92048e63ff1cca96027768815874232a665",
            reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f")
        self.policy["checkpoint"] = checkpoint
        with self.assertRaises(ValueError):
            verify()
        data = linux.preference_bytes(linux.CLEARED_HISTORY)
        again["live_server"]["history"] = dict(bytes=276, mode=0o600, modified_ms=207, value=linux.CLEARED_HISTORY,
                                                 sha256=sha256(data).hexdigest())
        renderer["bytes"] -= 329 - 276
        renderer["bridge_sha256"]["conversations:load"] = sha256(linux.preference_body(linux.CLEARED_HISTORY)).hexdigest()
        with self.assertRaises(ValueError):
            verify()
        renderer["bridge_sha256"][linux.CHECKPOINT] = checkpoint["reply_sha256"]
        self.assertEqual(verify()[linux.CHECKPOINT], linux.CLEAR_REPLY)
        return again, verify

    def test_clear_requires_duplicate_revision_three_save_then_one_revision_four_checkpoint(self):
        _, verify = self.clear_desktop()
        scope, checkpoint = self.policy["history_clear"], self.policy["checkpoint"]
        for change in (dict(base_revision=4), dict(thread_revision=4), dict(clients=3), dict(save=scope["save"][:1]),
                       dict(drafts={"desk-1": linux.DRAFT}), dict(body_sha256=checkpoint["body_sha256"])):
            self.policy["history_clear"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["history_clear"] = scope
        self.policy["checkpoint"] = checkpoint | dict(body_sha256=scope["body_sha256"])
        with self.assertRaises(ValueError):
            verify()

    def test_known_stale_draft_bug_requires_replay_against_clear_and_a_revision_five_checkpoint(self):
        again, verify = self.clear_desktop()
        renderer = again["renderer"]
        scope = dict(member=SCRIPT, clients=4, waits=8, request_limit=1024, response_limit=1024,
                     save=["conversations:save", "conversations:load"], base_revision=3, current_revision=4,
                     thread_revision=2, mode="receipt",
                     body_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3")
        self.policy["history_stale"] = scope
        with self.assertRaises(ValueError):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v27"
        checkpoint = self.policy["checkpoint"] | dict(
            revision=5, body_sha256="5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e",
            reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c")
        self.policy["checkpoint"] = checkpoint
        with self.assertRaises(ValueError):
            verify()
        data = linux.preference_bytes(linux.STALE_HISTORY)
        again["live_server"]["history"] = dict(bytes=329, mode=0o600, modified_ms=208, value=linux.STALE_HISTORY,
                                                 sha256=sha256(data).hexdigest())
        renderer["bytes"] += 329 - 276
        renderer["bridge_sha256"]["conversations:load"] = sha256(linux.preference_body(linux.STALE_HISTORY)).hexdigest()
        with self.assertRaises(ValueError):
            verify()
        renderer["bridge_sha256"][linux.CHECKPOINT] = checkpoint["reply_sha256"]
        self.assertEqual(verify()[linux.CHECKPOINT], linux.STALE_REPLY)
        for change in (dict(base_revision=4), dict(current_revision=3), dict(thread_revision=5), dict(clients=3),
                       dict(mode="full"), dict(save=scope["save"][::-1]), dict(body_sha256=checkpoint["body_sha256"]),
                       dict(drafts={}), dict(request_limit=2048), dict(allow_replace=False)):
            self.policy["history_stale"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["history_stale"] = scope
        self.policy["checkpoint"] = checkpoint | dict(body_sha256=scope["body_sha256"])
        with self.assertRaises(ValueError):
            verify()

    def test_preserve_clear_requires_signed_no_replacement_and_the_original_clear_checkpoint(self):
        again, verify = self.clear_desktop()
        scope = dict(member=SCRIPT, clients=4, waits=8, request_limit=1024, response_limit=1024,
                     save=["conversations:save", "conversations:load"], base_revision=3, current_revision=4,
                     thread_revision=2, mode="receipt", allow_replace=False,
                     body_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3")
        self.policy["history_stale"] = scope
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v28"
        self.assertEqual(verify()[linux.CHECKPOINT], linux.CLEAR_REPLY)
        for change in (dict(allow_replace=True), dict(allow_replace=0), dict(allow_replace=None),
                       dict(base_revision=4), dict(current_revision=5), dict(thread_revision=3),
                       dict(body_sha256=self.policy["checkpoint"]["body_sha256"])):
            self.policy["history_stale"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["history_stale"] = {k: v for k, v in scope.items() if k != "allow_replace"}
        with self.assertRaises(ValueError):
            verify()
        self.policy["history_stale"] = scope
        checkpoint = self.policy["checkpoint"]
        for change in (dict(revision=5), dict(body_sha256=sha256(linux.STALE_CHECKPOINT_PAYLOAD).hexdigest()),
                       dict(reply_sha256=sha256(linux.STALE_REPLY).hexdigest())):
            self.policy["checkpoint"] = checkpoint | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["checkpoint"] = checkpoint
        again["live_server"]["history"]["value"] = linux.STALE_HISTORY
        with self.assertRaises(ValueError):
            verify()

    def test_bookmark_requires_two_distinct_saves_and_a_pinned_revision_four_checkpoint(self):
        again, verify = self.draft_desktop()
        renderer = again["renderer"]
        scope = dict(member=SCRIPT, clients=4, waits=8, request_limit=1024, response_limit=1024,
                     save=["conversations:save"] * 2, base_revision=3, thread_revision=2, mode="receipt",
                     bookmark=dict(linux.BOOKMARK),
                     body_sha256="9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6",
                     delayed_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3")
        replay = dict(member=SCRIPT, clients=4, waits=8, request_limit=1024, response_limit=1024,
                      save=["conversations:save", "conversations:load"], base_revision=3, current_revision=4,
                      thread_revision=2, mode="receipt", body_sha256=scope["delayed_sha256"], allow_replace=False)
        checkpoint = self.policy["checkpoint"] | dict(
            revision=4, body_sha256="dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191",
            reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f")
        self.policy["history_bookmark"] = scope
        with self.assertRaises(ValueError):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v29"
        self.policy.update(history_stale=replay, checkpoint=checkpoint)
        with self.assertRaises(ValueError):
            verify()
        data = linux.preference_bytes(linux.BOOKMARK_HISTORY)
        again["live_server"]["history"] = dict(bytes=476, mode=0o600, modified_ms=207,
                                                 value=linux.BOOKMARK_HISTORY, sha256=sha256(data).hexdigest())
        renderer["bytes"] += 476 - 329
        renderer["bridge_sha256"]["conversations:load"] = sha256(linux.preference_body(linux.BOOKMARK_HISTORY)).hexdigest()
        renderer["bridge_sha256"][linux.CHECKPOINT] = checkpoint["reply_sha256"]
        self.assertEqual(verify()[linux.CHECKPOINT], linux.CLEAR_REPLY)
        for change in (dict(base_revision=4), dict(thread_revision=3), dict(save=scope["save"][:1]),
                       dict(bookmark=dict(linux.BOOKMARK, messageId="note-2")), dict(drafts={}),
                       dict(body_sha256=scope["delayed_sha256"]), dict(delayed_sha256=scope["body_sha256"]),
                       dict(body_sha256=checkpoint["body_sha256"])):
            self.policy["history_bookmark"] = scope | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["history_bookmark"] = scope
        for change in (dict(allow_replace=True), dict(allow_replace=0), dict(body_sha256=scope["body_sha256"])):
            self.policy["history_stale"] = replay | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify()
        self.policy["history_stale"] = replay
        self.policy["history_clear"] = {}
        with self.assertRaises(ValueError):
            verify()
        del self.policy["history_clear"]
        for body in (linux.CLEAR_CHECKPOINT_PAYLOAD, linux.BOOKMARK_PAYLOAD, linux.STALE_PAYLOAD):
            self.policy["checkpoint"] = checkpoint | dict(body_sha256=sha256(body).hexdigest())
            with self.assertRaises(ValueError):
                verify()
        self.policy["checkpoint"] = checkpoint
        renderer["bridge_sha256"]["conversations:load"] = sha256(linux.preference_body(linux.DRAFT_HISTORY)).hexdigest()
        with self.assertRaises(ValueError):
            verify()

    def test_removal_binds_pinned_readback_unpin_and_two_identical_delayed_saves(self):
        again, verify = self.draft_desktop()
        shared = dict(member=SCRIPT, clients=4, waits=8, request_limit=1024, response_limit=1024,
                      thread_revision=2, mode="receipt", save=["conversations:save", "conversations:load"])
        pin = dict(shared, base_revision=3, bookmark=dict(linux.BOOKMARK),
                   body_sha256="9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6")
        remove = dict(shared, base_revision=4, pinned=[], save=["conversations:save"] * 2,
                      body_sha256="0f6380f18550dfe150631d9fa81bbbef3503bc2b35b8a7b576b2c9a809cd5b57",
                      delayed_sha256="dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191")
        replay = dict(shared, base_revision=4, current_revision=5, allow_replace=False,
                      body_sha256=remove["delayed_sha256"])
        checkpoint = self.policy["checkpoint"] | dict(
            revision=5, body_sha256="5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e",
            reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c")
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v30"
        self.policy.update(history_bookmark=pin, history_unpin=remove, history_stale=replay, checkpoint=checkpoint)
        data = linux.preference_bytes(linux.UNPIN_HISTORY)
        again["live_server"]["history"] = dict(bytes=329, mode=0o600, modified_ms=208,
                                                 value=linux.UNPIN_HISTORY, sha256=sha256(data).hexdigest())
        bridge = again["renderer"]["bridge_sha256"]
        bridge["conversations:load"] = sha256(linux.preference_body(linux.UNPIN_HISTORY)).hexdigest()
        bridge[linux.CHECKPOINT] = checkpoint["reply_sha256"]
        self.assertEqual(verify()[linux.CHECKPOINT], linux.UNPIN_REPLY)
        for key, changes in (
            ("history_bookmark", (dict(save=remove["save"]), dict(delayed_sha256=remove["delayed_sha256"]),
                                  dict(bookmark=dict(linux.BOOKMARK, messageId="other")))),
            ("history_unpin", (dict(save=pin["save"]), dict(base_revision=3), dict(pinned=[linux.BOOKMARK]),
                               dict(body_sha256=checkpoint["body_sha256"]), dict(delayed_sha256=pin["body_sha256"]))),
            ("history_stale", (dict(base_revision=3), dict(current_revision=4), dict(allow_replace=True),
                               dict(allow_replace=0), dict(body_sha256=remove["body_sha256"]))),
            ("checkpoint", (dict(revision=4), dict(body_sha256=remove["body_sha256"]))),
        ):
            scope = self.policy.pop(key)
            with self.subTest(missing=key), self.assertRaises(ValueError):
                verify()
            for change in changes:
                self.policy[key] = scope | change
                with self.subTest(key=key, change=change), self.assertRaises(ValueError):
                    verify()
            self.policy[key] = scope
        for version in (27, 29):
            self.report["linux_probe"]["schema"] = f"a2e.linux.probe.v{version}"
            with self.subTest(version=version), self.assertRaises(ValueError):
                verify()

    def draft_revision_desktop(self):
        again, verify = self.draft_desktop()
        shared = dict(member=SCRIPT, clients=4, waits=8, request_limit=1024, response_limit=1024,
                      thread_revision=2, mode="receipt", save=["conversations:save", "conversations:load"])
        newer = dict(shared, base_revision=3, save=["conversations:save"] * 2,
                     draft=dict(text="This is a newer unsent message.", attachments=[]),
                     body_sha256="cf849d576929d09309b22b10a4efe81ccfabddf1e8bc4bb16bab978374e21047",
                     delayed_sha256=self.policy["checkpoint"]["body_sha256"])
        replay = dict(shared, base_revision=3, current_revision=4, allow_replace=False,
                      body_sha256=newer["delayed_sha256"])
        fresh = dict(shared, base_revision=4, draft=dict(text="Fresh edit after restart.", attachments=[]),
                     body_sha256="f43646c792466eadf0976ac76a37be9091497fbccb276d5426d0f7b024b729ea")
        checkpoint = self.policy["checkpoint"] | dict(
            revision=5, body_sha256="a23bdf98a853dacd06988356e5a7cba6e2e9458f6a11034f50a381b369b3b55f",
            reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c")
        for key, value in (("history_newer", newer), ("history_fresh", fresh)):
            self.policy[key] = value
            with self.subTest(unexpected=key), self.assertRaises(ValueError):
                verify()
            del self.policy[key]
        self.policy.update(history_newer=newer, history_stale=replay, history_fresh=fresh, checkpoint=checkpoint)
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v31"
        again["live_server"]["history"] = dict(
            bytes=338, mode=0o600, modified_ms=208, value=linux.FRESH_HISTORY,
            sha256="8b719e0573075997ca2f3867e67efadc54f660a8808675e21b428720b75e27ba")
        renderer = again["renderer"]
        renderer["bytes"] += 338 - 329
        bridge = renderer["bridge_sha256"]
        bridge["conversations:load"] = sha256(linux.preference_body(linux.FRESH_HISTORY)).hexdigest()
        bridge[linux.CHECKPOINT] = checkpoint["reply_sha256"]
        self.assertEqual(verify()[linux.CHECKPOINT], linux.UNPIN_REPLY)
        return again, verify

    def test_draft_revisions_bind_both_edits_the_delayed_save_and_the_fresh_checkpoint(self):
        again, verify = self.draft_revision_desktop()
        bridge = again["renderer"]["bridge_sha256"]
        newer, replay, fresh, checkpoint = (self.policy[key] for key in
                                            ("history_newer", "history_stale", "history_fresh", "checkpoint"))
        for key, changes in (
            ("history_newer", (dict(save=fresh["save"]), dict(draft=fresh["draft"]), dict(base_revision=4),
                               dict(body_sha256=fresh["body_sha256"]), dict(delayed_sha256=newer["body_sha256"]))),
            ("history_stale", (dict(current_revision=5), dict(allow_replace=True), dict(allow_replace=0),
                               dict(body_sha256=newer["body_sha256"]))),
            ("history_fresh", (dict(save=newer["save"]), dict(base_revision=3), dict(draft=newer["draft"]),
                               dict(body_sha256=checkpoint["body_sha256"]), dict(delayed_sha256=replay["body_sha256"]))),
            ("checkpoint", (dict(revision=4), dict(body_sha256=fresh["body_sha256"]),
                            dict(body_sha256=sha256(linux.UNPIN_CHECKPOINT_PAYLOAD).hexdigest()))),
        ):
            scope = self.policy.pop(key)
            with self.subTest(missing=key), self.assertRaises(ValueError):
                verify()
            for change in changes:
                self.policy[key] = scope | change
                with self.subTest(key=key, change=change), self.assertRaises(ValueError):
                    verify()
            self.policy[key] = scope
        for key in ("history_clear", "history_bookmark", "history_unpin"):
            self.policy[key] = {}
            with self.subTest(unexpected=key), self.assertRaises(ValueError):
                verify()
            del self.policy[key]
        for value in (linux.NEWER_HISTORY, linux.UNPIN_HISTORY):
            bridge["conversations:load"] = sha256(linux.preference_body(value)).hexdigest()
            with self.subTest(load=value), self.assertRaises(ValueError):
                verify()

    def multiline_desktop(self):
        again, verify = self.draft_revision_desktop()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v32"
        with self.assertRaisesRegex(ValueError, "wrong signed history_fresh"):
            verify()
        text = 'Café 東京 📝\nSave "cafe\u0301" in C:\\notes'
        fresh = self.policy["history_fresh"]
        checkpoint = self.policy["checkpoint"]
        fresh.update(draft=dict(text=text, attachments=[]),
                     body_sha256="53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930")
        checkpoint.update(body_sha256="115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354")
        history = again["live_server"]["history"]
        history.update(bytes=364, value=linux.MULTILINE_HISTORY,
                       sha256="98e6109f1559f14e313a2068015061beb1a5069f95188fae1d944a04612f65df")
        renderer = again["renderer"]
        renderer["bytes"] += 364 - 338
        bridge = renderer["bridge_sha256"]
        bridge["conversations:load"] = "0353c87b760a514e248a800eabce5b18064cd393ec0d0b34e09a49035d3528ca"
        self.assertEqual(verify()[linux.CHECKPOINT], linux.UNPIN_REPLY)
        return again, verify

    def test_multiline_desktop_binds_utf8_requests_and_the_exact_saved_newline_encoding(self):
        again, verify = self.multiline_desktop()
        fresh, checkpoint = self.policy["history_fresh"], self.policy["checkpoint"]
        text = fresh["draft"]["text"]
        history, renderer = again["live_server"]["history"], again["renderer"]
        # The renderer sends a short LF escape. NIL stores a lowercase
        # Unicode escape. Equivalent JSON spellings are not interchangeable.
        wire = linux.MULTILINE_CHECKPOINT_PAYLOAD
        self.assertEqual((len(wire), len(wire.decode())), (400, 391))
        for replacement in (wire.replace(rb"\n", rb"\u000a"), wire.replace(b"e\xcc\x81", b"\xc3\xa9"),
                            json.dumps(json.loads(wire), separators=(",", ":")).encode(), linux.MULTILINE_PAYLOAD):
            with self.subTest(wire=replacement), patch.dict(checkpoint, body_sha256=sha256(replacement).hexdigest()), \
                    self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
                verify()
        for wrong in (text.replace("e\u0301", "é"), text.replace("é", "e\u0301"), text.replace("\n", "\\n"),
                      text.replace("\\notes", "\notes"), text.replace('"', ''), text.replace("📝", "📄")):
            with self.subTest(text=wrong), patch.dict(fresh, draft=dict(text=wrong, attachments=[])), \
                    self.assertRaisesRegex(ValueError, "wrong signed history_fresh"):
                verify()
        data = linux.preference_bytes(linux.MULTILINE_HISTORY)
        for changed in (data.replace(rb"\u000a", rb"\n"), data.replace(rb"\u000a", rb"\u000A")):
            self.assertEqual(json.loads(changed), history["value"])
            record = dict(bytes=len(changed), sha256=sha256(changed).hexdigest())
            with self.subTest(changed=changed), patch.dict(history, record), \
                    self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
                verify()
        with patch.dict(renderer, bytes=renderer["bytes"] - 9), self.assertRaisesRegex(ValueError, "transfer counts"):
            verify()
        with patch.dict(self.report["linux_probe"], schema="a2e.linux.probe.v31"), self.assertRaises(ValueError):
            verify()

    def test_unicode_escape_profile_only_changes_the_scripted_fresh_save_encoding(self):
        again, verify = self.multiline_desktop()
        fresh, checkpoint = self.policy["history_fresh"], self.policy["checkpoint"]
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v33"
        with self.assertRaisesRegex(ValueError, "wrong signed history_fresh"):
            verify()
        wire = linux.UNICODE_ESCAPES_PAYLOAD
        self.assertTrue(wire.isascii())
        self.assertEqual(len(wire), 422)
        self.assertEqual(wire, json.dumps(json.loads(linux.MULTILINE_PAYLOAD), ensure_ascii=True,
                                          separators=(",", ":")).encode())
        self.assertIn(rb'Caf\u00e9 \u6771\u4eac \ud83d\udcdd\nSave \"cafe\u0301\" in C:\\notes', wire)
        fresh["body_sha256"] = "0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192"
        self.assertEqual(verify()[linux.CHECKPOINT], linux.UNPIN_REPLY)
        with patch.dict(self.report["linux_probe"], schema="a2e.linux.probe.v32"), \
                self.assertRaisesRegex(ValueError, "wrong signed history_fresh"):
            verify()
        for wrong in (wire.replace(rb"\u00e9", rb"\u00E9"), wire.replace(rb"\ud83d\udcdd", "📝".encode()),
                      wire.replace(rb"\udcdd", b""), wire.replace(rb"e\u0301", rb"\u00e9"),
                      wire.replace(rb"\nSave", rb"\u000aSave"), linux.MULTILINE_CHECKPOINT_PAYLOAD):
            with self.subTest(wrong=wrong), patch.dict(fresh, body_sha256=sha256(wrong).hexdigest()), \
                    self.assertRaisesRegex(ValueError, "wrong signed history_fresh"):
                verify()
        encoded_checkpoint = wire.replace(b'"revision":4', b'"revision":5', 1)
        self.assertEqual(json.loads(encoded_checkpoint), json.loads(linux.MULTILINE_CHECKPOINT_PAYLOAD))
        with patch.dict(checkpoint, body_sha256=sha256(encoded_checkpoint).hexdigest()), \
                self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
            verify()
        history = again["live_server"]["history"]
        encoded_store = json.dumps(history["value"], separators=(",", ":"), sort_keys=True).encode()
        with patch.dict(history, bytes=len(encoded_store), sha256=sha256(encoded_store).hexdigest()), \
                self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
            verify()

    def renamed_desktop(self):
        again, verify = self.multiline_desktop()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v34"
        fresh, checkpoint = self.policy["history_fresh"], self.policy["checkpoint"]
        fresh["body_sha256"] = "0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192"
        with self.assertRaisesRegex(ValueError, "wrong signed thread rename"):
            verify()
        rename = self.policy["history_rename"] = dict(
            fresh, title="Café 東京 📝", base_revision=5,
            body_sha256="5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212")
        del rename["draft"]
        with self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
            verify()
        old_checkpoint = checkpoint.copy()
        checkpoint.update(revision=6,
                          body_sha256="e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f",
                          reply_sha256="782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1")
        history, renderer = again["live_server"]["history"], again["renderer"]
        with self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
            verify()
        history.update(bytes=369, value=linux.RENAMED_HISTORY,
                       sha256="e9c3eb5e0f6916e754e75386728cfd66cd69c4c338d155a5eaaf7a2755451e6b")
        renderer["bridge_sha256"].update({
            "conversations:load": "138e536d56b0d992878998561be26b4870e89799598cc91f6755b7ec90f30d01",
            linux.CHECKPOINT: checkpoint["reply_sha256"]})
        renderer["bytes"] += (390 - 385) + (104 - 99)
        self.assertEqual(verify()[linux.CHECKPOINT], linux.RENAME_REPLY)
        return again, verify, old_checkpoint

    def test_rename_binds_the_title_edit_and_both_revisions_to_the_restored_browser(self):
        _, verify, old_checkpoint = self.renamed_desktop()
        fresh, checkpoint = self.policy["history_fresh"], self.policy["checkpoint"]
        rename = self.policy["history_rename"]
        for change in (dict(title="Cafe\u0301 東京 📝"), dict(thread_revision=3), dict(base_revision=6),
                       dict(draft=fresh["draft"]), dict(save=[linux.CHECKPOINT] * 2),
                       dict(body_sha256=checkpoint["body_sha256"]), dict(body_sha256=fresh["body_sha256"])):
            with self.subTest(change=change), patch.dict(rename, change), self.assertRaisesRegex(
                    ValueError, "wrong signed thread rename"):
                verify()
        for key in ("revision", "body_sha256", "reply_sha256"):
            with self.subTest(key=key), patch.dict(checkpoint, {key: old_checkpoint[key]}), \
                    self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
                verify()
        with patch.dict(self.report["linux_probe"], schema="a2e.linux.probe.v33"), \
                self.assertRaisesRegex(ValueError, "unexpected thread rename"):
            verify()

    def replayed_rename_desktop(self):
        again, verify, previous = self.renamed_desktop()
        replay = dict(self.policy["history_stale"], base_revision=5, current_revision=6,
                      current_thread_revision=3, body_sha256=previous["body_sha256"])
        self.assertEqual(previous["body_sha256"], sha256(linux.MULTILINE_CHECKPOINT_PAYLOAD).hexdigest())
        with patch.dict(self.policy, history_rename_replay=replay), \
                self.assertRaisesRegex(ValueError, "unexpected stale rename"):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v35"
        with self.assertRaisesRegex(ValueError, "wrong signed stale rename"):
            verify()
        self.policy["history_rename_replay"] = replay
        self.assertEqual(verify()[linux.CHECKPOINT], linux.RENAME_REPLY)
        return again, verify, previous

    def test_delayed_title_save_requires_the_old_wire_and_the_current_renamed_checkpoint(self):
        _, verify, previous = self.replayed_rename_desktop()
        replay = self.policy["history_rename_replay"]
        for change in (dict(base_revision=6), dict(current_revision=5), dict(thread_revision=3),
                       dict(current_thread_revision=2), dict(current_thread_revision=3.0),
                       dict(allow_replace=True), dict(allow_replace=0), dict(title="A2E notebook"),
                       dict(save=[linux.CHECKPOINT] * 2),
                       *(dict(body_sha256=self.policy[source]["body_sha256"])
                         for source in ("history_stale", "history_fresh", "history_rename", "checkpoint"))):
            with self.subTest(change=change), patch.dict(replay, change), \
                    self.assertRaisesRegex(ValueError, "wrong signed stale rename"):
                verify()
        for missing in ("allow_replace", "current_thread_revision", "body_sha256"):
            with self.subTest(missing=missing), patch.dict(replay), \
                    self.assertRaisesRegex(ValueError, "wrong signed stale rename"):
                del replay[missing]
                verify()
        with patch.dict(self.policy["checkpoint"], previous), \
                self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
            verify()

    def test_selection_requires_five_distinct_requests_then_the_two_thread_checkpoint(self):
        self.check_selected_desktop(empty=False)

    def test_empty_selection_requires_its_own_requests_and_checkpoint_even_with_the_same_receipt(self):
        self.check_selected_desktop(empty=True)

    def check_selected_desktop(self, *, empty):
        again, verify, _ = self.replayed_rename_desktop()
        digests = {
            "history_select": "c61b939f797839a9df91d5dcc3960307b187231a9d7ccdded5e6337b79dd435a",
            "history_selection_replay": "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354",
            "history_selection_omitted": "c866731d5674006d27b658db573083fd4dabe54476b68e2c29c81d4e816ec00e",
            "history_selection_only": "b3b6b24dc7fadefb3d8564b641e5de6bae2ef0893eee79faee665077c794e925",
            "history_selection_ordered": "00913cc904daeb824676677ca7592f99422661e90d8d82aa9badff87bb0f8afb",
        }
        other_digests = dict(
            digests, history_select="3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc",
            history_selection_ordered="bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b")
        if empty:
            digests, other_digests = other_digests, digests
        self.assertEqual(list(linux.SELECTION_PAYLOADS), list(digests))
        template = dict(self.policy["history_rename_replay"], active_thread_id="desk-2")
        del template["thread_revision"], template["current_thread_revision"]
        for phase, digest in digests.items():
            publish = phase == "history_select"
            self.policy[phase] = dict(template, allow_replace=publish, base_revision=6 if publish else 5,
                                      current_revision=6 if publish else 7, body_sha256=digest)
        with self.assertRaisesRegex(ValueError, "unexpected history_select"):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v37" if empty else "a2e.linux.probe.v36"
        checkpoint = self.policy["checkpoint"]
        old_checkpoint = checkpoint.copy()
        empty_body = "a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032"
        populated_body = "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d"
        checkpoint.update(revision=7, body_sha256=empty_body if empty else populated_body,
                          reply_sha256="514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4")
        with self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
            verify()
        history, renderer = again["live_server"]["history"], again["renderer"]
        if empty:
            history.update(bytes=464, value=linux.EMPTY_SELECTED_HISTORY,
                           sha256="5ab82f1ed973ba9971ab275d8f1d22a01c6a3fb08481fec983fd8e1fe4f66757")
            load = "34b9922cacfe82908c84c6636db29edf21b72f0298db803d01874565b4830c13"
        else:
            history.update(bytes=520, value=linux.SELECTED_HISTORY,
                           sha256="5c7f284a27f7a70585eccf95cf873b8de2e9bea9ac6cda62e75516c3f58bf44c")
            load = "7793dd25c37c9e6feb8314978e3d02e426b81b156f74352f7102e9d1f18a14ab"
        renderer["bridge_sha256"].update({
            "conversations:load": load, linux.CHECKPOINT: checkpoint["reply_sha256"]})
        renderer["bytes"] += (history["bytes"] - 369) + (159 - 104)
        self.assertEqual(verify()[linux.CHECKPOINT], linux.SELECTION_REPLY)
        with patch.dict(self.report["linux_probe"], schema="a2e.linux.probe.v36" if empty else "a2e.linux.probe.v37"), \
                self.assertRaisesRegex(ValueError, "wrong signed history_select"):
            verify()
        with patch.dict(checkpoint, body_sha256=populated_body if empty else empty_body), \
                self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
            verify()
        for phase in ("history_select", "history_selection_ordered"):
            with patch.dict(self.policy[phase], body_sha256=other_digests[phase]), \
                    self.assertRaisesRegex(ValueError, "wrong signed " + phase):
                verify()
        for phase, digest in digests.items():
            scope = self.policy.pop(phase)
            with self.subTest(missing=phase), self.assertRaisesRegex(ValueError, "wrong signed " + phase):
                verify()
            self.policy[phase] = scope
            for change in (dict(allow_replace=not scope["allow_replace"]),
                           dict(allow_replace=int(scope["allow_replace"])),
                           dict(active_thread_id="desk-1"), dict(base_revision=4), dict(current_revision=5),
                           dict(thread_revision=2), dict(current_thread_revision=3),
                           *(dict(body_sha256=other) for other in digests.values() if other != digest)):
                with self.subTest(phase=phase, change=change), patch.dict(scope, change), \
                        self.assertRaisesRegex(ValueError, "wrong signed " + phase):
                    verify()
        with patch.dict(checkpoint, old_checkpoint), \
                self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
            verify()
        selected, prior = history["value"]["threads"]
        other = linux.SELECTED_HISTORY if empty else linux.EMPTY_SELECTED_HISTORY
        for changed in (dict(activeThreadId="desk-1"), dict(threads=[prior, selected]),
                        dict(threads=other["threads"]), dict(threads=[prior]), dict(drafts={}), dict(revision=8)):
            record = dict(history["value"], **changed)
            data = linux.preference_bytes(record)
            with self.subTest(changed=changed), patch.dict(history, value=record, bytes=len(data),
                                                          sha256=sha256(data).hexdigest()), \
                    self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
                verify()
        return again, verify

    def test_fallback_loads_a_null_selection_before_one_signed_revision_eight_receipt(self):
        again, verify = self.check_selected_desktop(empty=False)
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v38"
        history, renderer = again["live_server"]["history"], again["renderer"]
        old = history.copy()
        load = renderer["bridge_sha256"]["conversations:load"]
        with self.assertRaisesRegex(ValueError, "wrong signed history_select"):
            verify()
        for phase in linux.SELECTION_PAYLOADS:
            self.policy[phase]["active_thread_id"] = None
        self.policy["history_select"]["body_sha256"] = (
            "995f94a7af4ec2368089698e182c2cf3d97afb178c82d497fd5c47b766d2dd8b")
        checkpoint = self.policy["checkpoint"]
        old_receipt = checkpoint["reply_sha256"]
        with self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
            verify()
        checkpoint.update(allow_replace=True, result_revision=8, active_thread_id="desk-2",
                          reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1")
        with self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
            verify()
        history.update(value=linux.FALLBACK_HISTORY,
                       sha256="3629a0f36a434e1da52883d6663087de6a5ec70f1266c87bc97d5861e331a93c")
        renderer["bridge_sha256"].update({
            "conversations:load": "7728573f2ce3e0a68764b48dfdff1472fbc0a4ecfe90d258125be04a63fb4ca7",
            linux.CHECKPOINT: checkpoint["reply_sha256"]})
        renderer["bytes"] -= 4  # null takes four fewer bytes than the string "desk-2".
        self.assertEqual(verify()[linux.CHECKPOINT], linux.FALLBACK_REPLY)
        with patch.dict(renderer, history_requests=2, requests=renderer["requests"] + 1,
                        bytes=renderer["bytes"] + 537), self.assertRaisesRegex(ValueError, "expected one load"):
            verify()
        for phase in linux.SELECTION_PAYLOADS:
            for replacement in ("desk-2", "desk-1", False):
                with self.subTest(phase=phase, replacement=replacement), \
                        patch.dict(self.policy[phase], active_thread_id=replacement), \
                        self.assertRaisesRegex(ValueError, "wrong signed " + phase):
                    verify()
            with patch.dict(self.policy[phase]), self.assertRaisesRegex(ValueError, "wrong signed " + phase):
                del self.policy[phase]["active_thread_id"]
                verify()
        for change in (dict(revision=8), dict(result_revision=7), dict(result_revision=8.0),
                       dict(active_thread_id="desk-1"), dict(allow_replace=False), dict(allow_replace=1),
                       dict(reply_sha256=old_receipt)):
            with self.subTest(change=change), patch.dict(checkpoint, change), \
                    self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
                verify()
        for digest in (load, "f48d3fb3151f98d0429d522a60f098292b35641e8808b8227b444c4b0f8aa17a"):
            with patch.dict(renderer["bridge_sha256"], {"conversations:load": digest}), \
                    self.assertRaisesRegex(ValueError, "wrong delivered first-run bridge digests"):
                verify()
        with patch.dict(history, old), self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
            verify()

    def test_selection_switch_binds_the_old_browser_replay_and_the_new_active_draft(self):
        again, verify = self.check_selected_desktop(empty=False)
        history, renderer = again["live_server"]["history"], again["renderer"]
        checkpoint = self.policy["checkpoint"]
        old = checkpoint.copy()
        current = self.policy["history_switch"] = dict(
            self.policy["history_selection_only"], base_revision=7, active_thread_id="desk-1", allow_replace=True,
            body_sha256="2613071c73ecdc16bd66dcf7b65e187908017f8e9154bb9ac6b30e6a81786f6d")
        with self.assertRaisesRegex(ValueError, "unexpected history_switch"):
            verify()
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v39"
        with self.assertRaisesRegex(ValueError, "wrong signed history_switch_replay"):
            verify()
        replay = self.policy["history_switch_replay"] = dict(
            current, current_revision=8, allow_replace=False, body_sha256=old["body_sha256"])
        with self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
            verify()
        checkpoint.update(revision=8, body_sha256="3ea99ea4b12ab02e5fd63c89dd22e3944ab384c63132307b4e6dfc5c4f51baaa",
                          reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1")
        with self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
            verify()
        history.update(value=linux.SWITCH_HISTORY,
                       sha256="34f6038cf53dd4e85187a125c0c6ad5e09c39c3c8cf02599a54ad32b2fc1b3f7")
        renderer["bridge_sha256"].update({
            "conversations:load": "40d22e64c7ff39bf6fa2611c6a7172ec740018c761ede97fff19a69075038eb0",
            linux.CHECKPOINT: checkpoint["reply_sha256"]})
        self.assertEqual(verify()[linux.CHECKPOINT], linux.SWITCH_REPLY)
        # The v38 receipt is identical. Its saved first row and delivered load are different.
        self.assertEqual(linux.SWITCH_REPLY, linux.FALLBACK_REPLY)
        other = linux.FALLBACK_HISTORY
        with patch.dict(history, value=other, sha256=sha256(linux.preference_bytes(other)).hexdigest()), \
                self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
            verify()
        other_load = sha256(linux.preference_body(other)).hexdigest()
        with patch.dict(renderer["bridge_sha256"], {"conversations:load": other_load}), \
                self.assertRaisesRegex(ValueError, "wrong delivered first-run bridge digests"):
            verify()
        for phase, turn in (("history_switch", current), ("history_switch_replay", replay)):
            for change in (dict(allow_replace=not turn["allow_replace"]), dict(active_thread_id="desk-2"),
                           dict(current_revision=8 if turn is current else 7), dict(base_revision=5),
                           dict(body_sha256=self.policy["history_selection_only"]["body_sha256"]),
                           dict(body_sha256=checkpoint["body_sha256"])):
                with self.subTest(phase=phase, change=change), patch.dict(turn, change), \
                        self.assertRaisesRegex(ValueError, "wrong signed " + phase):
                    verify()
        inactive = linux.SELECTION_CHECKPOINT_PAYLOAD.replace(b'"revision":7', b'"revision":8', 1).replace(
            b'"activeThreadId":"desk-2"', b'"activeThreadId":"desk-1"')
        self.assertEqual(json.loads(inactive), json.loads(linux.SWITCH_CHECKPOINT_PAYLOAD))
        for change in (dict(body_sha256=sha256(inactive).hexdigest()), dict(body_sha256=old["body_sha256"]),
                       dict(revision=7), dict(reply_sha256=old["reply_sha256"]), dict(allow_replace=True)):
            with self.subTest(change=change), patch.dict(checkpoint, change), \
                    self.assertRaisesRegex(ValueError, "wrong signed renderer checkpoint"):
                verify()

    def test_conversation_and_setup_servers_preserve_the_checkpoint_until_restart(self):
        directory = dict(operation="file.inspect_verified_rooted_directory",
                         path="/state/dimension-settings", value="12:34", error="")
        first = deepcopy(self.guest)
        first["live_server"].update(services=[directory], layout=dict(modified_ms=200), settings=dict(size=332))
        second = deepcopy(first)
        second["anpg"]["monotonic_ms"] = [81, 82, 83, 97]
        data = linux.preference_bytes(linux.SAVED_HISTORY)
        record = dict(bytes=len(data), mode=0o600, modified_ms=202, value=linux.SAVED_HISTORY,
                      sha256=sha256(data).hexdigest())
        second["live_server"].update(preferences={}, history=record, anpg=dict(monotonic_ms=[80, 82, 84, 92]))
        second["renderer"]["bridge_sha256"] = {"user:get": "user", "setup:get": "setup", "conversations:load": "post"}
        for i, (phase, bodies) in enumerate((("setup_save", ["user", "setup"]), ("setup_read", ["user", "setup"]),
                                            ("history_save", ["empty", "post"]), ("history_read", ["post"]))):
            start = 40 + 10 * i
            sends = [dict(operation="net.send_some", body_sha256=b) for b in ["html", "js", *bodies]]
            first[phase] = dict(first["live_server"], services=[directory, *sends], preferences={},
                                anpg=dict(monotonic_ms=[start, start + 2, start + 4, start + 6]))
            if phase in linux.HISTORY:
                first[phase]["history"] = record
        live.check_restart(first, second)
        for phase in linux.HISTORY:
            for change in (dict(history=dict(record, modified_ms=203)), dict(history=None),
                           dict(anpg=dict(monotonic_ms=[55, 57, 59, 82])),
                           dict(services=first[phase]["services"][:-1] + [dict(operation="net.send_some",
                                                                               body_sha256="empty")])):
                with self.subTest(phase=phase, change=change), self.assertRaises(ValueError):
                    live.check_restart(first | {phase: first[phase] | change}, second)
        second["renderer"]["bridge_sha256"]["conversations:load"] = "empty"
        with self.assertRaises(ValueError):
            live.check_restart(first, second)

        source = sha256(linux.preference_body(linux.SAVED_HISTORY)).hexdigest()
        restored = sha256(linux.preference_body(linux.EDITED_HISTORY)).hexdigest()
        edited = dict(bytes=276, mode=0o600, modified_ms=203, value=linux.EDITED_HISTORY,
                      sha256=sha256(linux.preference_bytes(linux.EDITED_HISTORY)).hexdigest())
        first["history_save"]["services"][-1]["body_sha256"] = source
        first["history_read"]["history"] = second["live_server"]["history"] = edited
        first["history_read"]["services"][-1]["body_sha256"] = restored
        second["renderer"]["bridge_sha256"]["conversations:load"] = restored
        change = deepcopy(first["history_read"])
        change["anpg"]["monotonic_ms"] = [67, 68, 69, 70]
        change["services"].append(change["services"][-1].copy())
        first["history_edit"] = change
        live.check_restart(first, second)
        for i in (-1, -2):
            reply = change["services"][i]
            reply["body_sha256"] = source
            with self.assertRaises(ValueError):
                live.check_restart(first, second)
            reply["body_sha256"] = restored
        for invalid in (dict(history=record), dict(history=dict(edited, modified_ms=202)),
                        dict(anpg=dict(monotonic_ms=[66, 68, 69, 71]))):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                live.check_restart(dict(first, history_edit=change | invalid), second)
        digest = sha256(linux.CHECKPOINT_REPLY).hexdigest()
        renderer = second["renderer"]
        renderer.update(checkpoint_requests=1, order=[linux.OPEN_LAYOUT, linux.CHECKPOINT, FONT])
        renderer["bridge_sha256"][linux.CHECKPOINT] = digest
        sends = [dict(operation="net.send_some", body_sha256=name) for name in ("desk", digest, "font")]
        second["live_server"]["services"].extend(sends)
        live.check_restart(first, second)
        sends[1]["body_sha256"] = restored
        with self.assertRaises(ValueError):
            live.check_restart(first, second)

        compact = sha256(linux.DRAFT_REPLY).hexdigest()
        full = sha256(linux.preference_body(linux.DRAFT_HISTORY)).hexdigest()
        record = dict(bytes=329, mode=0o600, modified_ms=204, value=linux.DRAFT_HISTORY,
                      sha256=sha256(linux.preference_bytes(linux.DRAFT_HISTORY)).hexdigest())
        draft = deepcopy(change)
        draft["anpg"]["monotonic_ms"] = [70, 71, 72, 73]
        draft["history"] = second["live_server"]["history"] = first["history_read"]["history"] = record
        first["history_read"]["anpg"]["monotonic_ms"] = [74, 75, 76, 77]
        first["history_read"]["services"][-1]["body_sha256"] = full
        draft["services"][-2]["body_sha256"] = compact
        draft["services"][-1]["body_sha256"] = full
        first["history_draft"] = draft
        sends[1]["body_sha256"] = compact
        renderer["bridge_sha256"].update({"conversations:load": full, linux.CHECKPOINT: compact})
        live.check_restart(first, second)
        for change in (dict(history=edited), dict(services=draft["services"][:-1]),
                       dict(services=draft["services"][:-2] + draft["services"][-2:][::-1])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                live.check_restart(dict(first, history_draft=draft | change), second)

        clear = deepcopy(draft)
        clear["anpg"]["monotonic_ms"] = [73, 74, 75, 76]
        first["history_read"]["anpg"]["monotonic_ms"] = [76, 77, 78, 79]
        compact = sha256(linux.CLEAR_REPLY).hexdigest()
        full = sha256(linux.preference_body(linux.CLEARED_HISTORY)).hexdigest()
        cleared = dict(bytes=276, mode=0o600, modified_ms=205, value=linux.CLEARED_HISTORY,
                       sha256=sha256(linux.preference_bytes(linux.CLEARED_HISTORY)).hexdigest())
        clear["history"] = second["live_server"]["history"] = first["history_read"]["history"] = cleared
        first["history_read"]["services"][-1]["body_sha256"] = full
        for row in clear["services"][-2:]:
            row["body_sha256"] = compact
        first["history_clear"] = clear
        sends[1]["body_sha256"] = compact
        renderer["bridge_sha256"].update({"conversations:load": full, linux.CHECKPOINT: compact})
        live.check_restart(first, second)
        for change in (dict(history=record), dict(services=clear["services"][:-1]),
                       dict(services=clear["services"][:-1] + [dict(clear["services"][-1], sha256="different")])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                live.check_restart(dict(first, history_clear=clear | change), second)

        replay = deepcopy(draft)
        replay["anpg"]["monotonic_ms"] = [76, 77, 78, 79]
        first["history_read"]["anpg"]["monotonic_ms"] = [79, 79, 80, 80]
        compact = sha256(linux.STALE_REPLY).hexdigest()
        full = sha256(linux.preference_body(linux.STALE_HISTORY)).hexdigest()
        restored = dict(bytes=329, mode=0o600, modified_ms=206, value=linux.STALE_HISTORY,
                        sha256=sha256(linux.preference_bytes(linux.STALE_HISTORY)).hexdigest())
        replay["history"] = second["live_server"]["history"] = first["history_read"]["history"] = restored
        first["history_read"]["services"][-1]["body_sha256"] = full
        replay["services"][-2]["body_sha256"] = compact
        replay["services"][-1]["body_sha256"] = full
        first["history_stale"] = replay
        sends[1]["body_sha256"] = compact
        renderer["bridge_sha256"].update({"conversations:load": full, linux.CHECKPOINT: compact})
        live.check_restart(first, second)
        for change in (dict(history=cleared), dict(history=record), dict(history=dict(restored, modified_ms=205)),
                       dict(services=draft["services"]), dict(services=replay["services"][:-1])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                live.check_restart(dict(first, history_stale=replay | change), second)
        with self.assertRaises(ValueError):
            live.check_restart(first, second, preserve_clear=True)
        compact = sha256(linux.CLEAR_REPLY).hexdigest()
        full = sha256(linux.preference_body(linux.CLEARED_HISTORY)).hexdigest()
        replay["history"] = second["live_server"]["history"] = first["history_read"]["history"] = cleared
        first["history_read"]["services"][-1]["body_sha256"] = full
        replay["services"][-2]["body_sha256"] = compact
        replay["services"][-1]["body_sha256"] = full
        sends[1]["body_sha256"] = compact
        renderer["bridge_sha256"].update({"conversations:load": full, linux.CHECKPOINT: compact})
        live.check_restart(first, second, preserve_clear=True)
        with self.assertRaises(ValueError):
            live.check_restart(first, second)
        for phase in ("history_clear", "history_stale", "history_read"):
            for invalid in (restored, dict(cleared, modified_ms=206)):
                with self.subTest(phase=phase, invalid=invalid), self.assertRaises(ValueError):
                    live.check_restart(first | {phase: dict(first[phase], history=invalid)}, second, preserve_clear=True)
        del first["history_clear"]
        with self.assertRaises(ValueError):
            live.check_restart(first, second, preserve_clear=True)
        with self.assertRaises(ValueError):
            live.check_restart(first, second)

        full = sha256(linux.preference_body(linux.BOOKMARK_HISTORY)).hexdigest()
        bookmark = dict(bytes=476, mode=0o600, modified_ms=205, value=linux.BOOKMARK_HISTORY,
                        sha256=sha256(linux.preference_bytes(linux.BOOKMARK_HISTORY)).hexdigest())
        first["history_bookmark"] = clear | dict(history=bookmark)
        replay["history"] = first["history_read"]["history"] = second["live_server"]["history"] = bookmark
        first["history_read"]["services"][-1]["body_sha256"] = replay["services"][-1]["body_sha256"] = full
        renderer["bridge_sha256"]["conversations:load"] = full
        live.check_restart(first, second, message_bookmark=True)
        for options in ({}, dict(preserve_clear=True), dict(preserve_clear=True, message_bookmark=True)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                live.check_restart(first, second, **options)
        for phase in ("history_bookmark", "history_stale", "history_read"):
            for invalid in (cleared, restored, dict(bookmark, modified_ms=206)):
                with self.subTest(phase=phase, invalid=invalid), self.assertRaises(ValueError):
                    live.check_restart(first | {phase: dict(first[phase], history=invalid)}, second, message_bookmark=True)
            missing = {name: row for name, row in first.items() if name != phase}
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                live.check_restart(missing, second, message_bookmark=True)

    def revision_restart(self, *, draft_revisions=False, multiline_draft=False, thread_rename=False,
                         stale_rename=False, stale_selection=False, empty_selection=False, selection_fallback=False,
                         selection_switch=False):
        directory = dict(operation="file.inspect_verified_rooted_directory",
                         path="/state/dimension-settings", value="12:34", error="")
        base = dict(settings={}, layout={}, preferences={})
        first = dict(anpg=dict(monotonic_ms=[1, 2]), live_server=dict(
            base, services=[directory], anpg=dict(monotonic_ms=[1, 2])))

        def server(start, replies, value=None):
            sends = [dict(operation="net.send_some", body_sha256=digest) for digest in replies]
            run = dict(base, services=[directory, *sends], anpg=dict(monotonic_ms=[start, start + 1]))
            if value is not None:
                data = linux.preference_bytes(value)
                run["history"] = dict(bytes=len(data), sha256=sha256(data).hexdigest(), mode=0o600,
                                      modified_ms=200 + value["revision"], value=value)
            return run

        def body(value):
            return sha256(linux.preference_body(value)).hexdigest()

        receipt = sha256(linux.UNPIN_REPLY).hexdigest()
        stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
        stale_rename = stale_rename or stale_selection
        thread_rename = thread_rename or stale_rename
        multiline_draft = multiline_draft or thread_rename
        draft_revisions = draft_revisions or multiline_draft
        last = (linux.MULTILINE_HISTORY if multiline_draft else
                linux.FRESH_HISTORY if draft_revisions else linux.UNPIN_HISTORY)
        final = body(last)
        fourth = sha256(linux.CLEAR_REPLY).hexdigest()
        phases = [
            ("setup_save", ["user", "setup"], None),
            ("setup_read", ["user", "setup"], None),
            ("history_save", ["empty", body(linux.SAVED_HISTORY)], linux.SAVED_HISTORY),
            ("history_edit", [body(linux.EDITED_HISTORY)] * 2, linux.EDITED_HISTORY),
            ("history_draft", [sha256(linux.DRAFT_REPLY).hexdigest(), body(linux.DRAFT_HISTORY)], linux.DRAFT_HISTORY),
        ]
        if draft_revisions:
            phases.extend([
                ("history_newer", [fourth, fourth], linux.NEWER_HISTORY),
                ("history_stale", [fourth, body(linux.NEWER_HISTORY)], linux.NEWER_HISTORY),
                ("history_fresh", [receipt, final], last),
            ])
        else:
            phases.extend([
                ("history_bookmark", [fourth, body(linux.BOOKMARK_HISTORY)], linux.BOOKMARK_HISTORY),
                ("history_unpin", [receipt, receipt], last),
                ("history_stale", [receipt, final], last),
            ])
        if thread_rename:
            last = linux.RENAMED_HISTORY
            final = body(last)
            receipt = sha256(linux.RENAME_REPLY).hexdigest()
            phases.append(("history_rename", [receipt, final], last))
            if stale_rename:
                phases.append(("history_rename_replay", [receipt, final], last))
        if stale_selection:
            last = (linux.FALLBACK_PENDING_HISTORY if selection_fallback else
                    linux.EMPTY_SELECTED_HISTORY if empty_selection else linux.SELECTED_HISTORY)
            final = body(last)
            receipt = sha256(linux.SELECTION_REPLY).hexdigest()
            phases.extend((phase, [receipt, final], last) for phase in linux.SELECTION_PAYLOADS)
        if selection_switch:
            last = linux.SWITCH_HISTORY
            final = body(last)
            receipt = sha256(linux.SWITCH_REPLY).hexdigest()
            phases.extend((phase, [receipt, final], last) for phase in linux.SWITCH_PAYLOADS)
        phases.append(("history_read", [final], last))
        for i, (phase, replies, history) in enumerate(phases):
            first[phase] = server(4 + 2 * i, ["html", "js", *replies], history)
        if selection_fallback:
            last = linux.FALLBACK_HISTORY
            receipt = sha256(linux.FALLBACK_REPLY).hexdigest()
        renderer = dict(checkpoint_requests=1, order=[linux.OPEN_LAYOUT, linux.CHECKPOINT],
                        bridge_sha256={"user:get": "user", "setup:get": "setup", "conversations:load": final,
                                       linux.CHECKPOINT: receipt})
        reopened = 4 + 2 * len(phases)
        second = dict(renderer=renderer, anpg=dict(monotonic_ms=[reopened, reopened + 2]),
                      live_server=server(reopened, ["desk", receipt], last))
        if selection_fallback:
            first["history_fallback_read"] = server(reopened + 3, ["html", "js", body(last)], last)
        return first, second

    def test_restart_requires_the_pinned_file_before_removal_and_no_later_rewrite(self):
        first, second = self.revision_restart()
        live.check_restart(first, second, remove_bookmark=True)
        for options in ({}, dict(message_bookmark=True), dict(remove_bookmark=True, preserve_clear=True)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                live.check_restart(first, second, **options)
        for phase in ("history_bookmark", "history_unpin", "history_stale", "history_read"):
            missing = {key: row for key, row in first.items() if key != phase}
            with self.subTest(missing=phase), self.assertRaises(ValueError):
                live.check_restart(missing, second, remove_bookmark=True)
            run = first[phase]
            other = "history_unpin" if phase == "history_bookmark" else "history_bookmark"
            for change in (dict(history=dict(run["history"], modified_ms=206)),
                           dict(history=first[other]["history"]),
                           dict(services=run["services"][:-1] + [dict(run["services"][-1], body_sha256="wrong")]),
                           dict(anpg=dict(monotonic_ms=[4, 5]))):
                with self.subTest(phase=phase, change=change), self.assertRaises(ValueError):
                    live.check_restart(first | {phase: run | change}, second, remove_bookmark=True)

    def test_newer_draft_survives_both_replays_then_one_fresh_edit_survives_restart(self):
        first, second = self.revision_restart(draft_revisions=True)
        live.check_restart(first, second, draft_revisions=True)
        for options in ({}, dict(preserve_clear=True), dict(remove_bookmark=True),
                        dict(draft_revisions=True, preserve_clear=True)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                live.check_restart(first, second, **options)
        for phase in ("history_newer", "history_stale", "history_fresh", "history_read"):
            missing = {key: row for key, row in first.items() if key != phase}
            with self.subTest(missing=phase), self.assertRaises(ValueError):
                live.check_restart(missing, second, draft_revisions=True)
            run = first[phase]
            other = "history_fresh" if run["history"]["value"]["revision"] == 4 else "history_newer"
            for change in (dict(history=dict(run["history"], modified_ms=206)),
                           dict(history=first[other]["history"]),
                           dict(services=run["services"][:-1] + [dict(run["services"][-1], body_sha256="wrong")]),
                           dict(services=run["services"][:2] + run["services"][2:][::-1]),
                           dict(anpg=dict(monotonic_ms=[4, 5]))):
                if (run | change) == run:
                    continue
                with self.subTest(phase=phase, change=change), self.assertRaises(ValueError):
                    live.check_restart(first | {phase: run | change}, second, draft_revisions=True)
        second["live_server"]["history"]["modified_ms"] += 1
        with self.assertRaises(ValueError):
            live.check_restart(first, second, draft_revisions=True)

    def test_matching_receipts_do_not_allow_swapping_ascii_and_multiline_snapshots(self):
        first, second = self.revision_restart(multiline_draft=True)
        plain, reopened = self.revision_restart(draft_revisions=True)
        live.check_restart(first, second, multiline_draft=True)
        live.check_restart(first, second, unicode_escapes=True)
        self.assertEqual(second["renderer"]["bridge_sha256"][linux.CHECKPOINT],
                         reopened["renderer"]["bridge_sha256"][linux.CHECKPOINT])
        for phase in ("history_fresh", "history_read"):
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                live.check_restart(first | {phase: plain[phase]}, second, multiline_draft=True)
        with self.assertRaises(ValueError):
            live.check_restart(first, reopened, multiline_draft=True)
        with self.assertRaises(ValueError):
            live.check_restart(first, second, draft_revisions=True)
        with self.assertRaises(ValueError):
            live.check_restart(plain, reopened, multiline_draft=True)

    def test_rename_is_a_distinct_publication_then_reopens_without_another_write(self):
        first, second = self.revision_restart(thread_rename=True)
        live.check_restart(first, second, thread_rename=True)
        with self.assertRaisesRegex(ValueError, "wrong thread rename phase"):
            live.check_restart(first, second, unicode_escapes=True)
        with self.assertRaisesRegex(ValueError, "wrong thread rename phase"):
            live.check_restart({k: v for k, v in first.items() if k != "history_rename"}, second, thread_rename=True)
        fresh, renamed = first["history_fresh"], first["history_rename"]
        for phase, other in (("history_fresh", renamed), ("history_rename", fresh), ("history_read", fresh)):
            run = first[phase]
            for change in (dict(history=other["history"]), dict(services=other["services"]),
                           dict(anpg=other["anpg"]), dict(history=dict(run["history"], modified_ms=204))):
                with self.subTest(phase=phase, change=change), self.assertRaises(ValueError):
                    live.check_restart(first | {phase: run | change}, second, thread_rename=True)
        for index in (-2, -1):
            stale = fresh["services"][index]
            with self.subTest(index=index), patch.dict(renamed["services"][index], stale), \
                    self.assertRaisesRegex(ValueError, "wrong rename receipt"):
                live.check_restart(first, second, thread_rename=True)
        _, old = self.revision_restart(multiline_draft=True)
        for key in ("history", "services"):
            with self.subTest(key=key), patch.dict(second["live_server"], {key: old["live_server"][key]}), \
                    self.assertRaises(ValueError):
                live.check_restart(first, second, thread_rename=True)

    def test_old_title_replay_reads_the_renamed_file_without_a_new_publication(self):
        first, second = self.revision_restart(stale_rename=True)
        live.check_restart(first, second, stale_rename=True)
        plain, _ = self.revision_restart(thread_rename=True)
        with self.assertRaisesRegex(ValueError, "wrong delayed rename phase"):
            live.check_restart(plain, second, stale_rename=True)
        with self.assertRaisesRegex(ValueError, "wrong delayed rename phase"):
            live.check_restart(first, second, thread_rename=True)
        replay = first["history_rename_replay"]
        fresh = first["history_fresh"]
        for change in (dict(history=fresh["history"]), dict(anpg=first["history_rename"]["anpg"]),
                       dict(history=dict(replay["history"], modified_ms=207)),
                       dict(services=replay["services"][:-1]),
                       dict(services=replay["services"] + replay["services"][-1:])):
            with self.subTest(change=change), patch.dict(replay, change), self.assertRaises(ValueError):
                live.check_restart(first, second, stale_rename=True)
        for index in (-2, -1):
            with self.subTest(index=index), patch.dict(replay["services"][index], fresh["services"][index]), \
                    self.assertRaisesRegex(ValueError, "delayed rename changed"):
                live.check_restart(first, second, stale_rename=True)
        # Even a replacement that persists through both later reads has to be refused.
        for row in (replay, first["history_read"], second["live_server"]):
            row["history"]["modified_ms"] += 1
        with self.assertRaisesRegex(ValueError, "changed during read-only replay"):
            live.check_restart(first, second, stale_rename=True)

    def test_selection_only_writes_once_and_each_delayed_save_requires_the_current_receipt_and_load(self):
        first, second = self.revision_restart(stale_selection=True)
        live.check_restart(first, second, stale_selection=True)
        with self.assertRaisesRegex(ValueError, "wrong selection phases"):
            live.check_restart(first, second, stale_rename=True)
        old = first["history_rename_replay"]
        for phase in linux.SELECTION_PAYLOADS:
            run = first[phase]
            with self.subTest(missing=phase), patch.dict(first), \
                    self.assertRaisesRegex(ValueError, "wrong selection phases"):
                del first[phase]
                live.check_restart(first, second, stale_selection=True)
            for change in (dict(history=old["history"]), dict(anpg=old["anpg"]),
                           dict(history=dict(run["history"], modified_ms=208)),
                           dict(services=run["services"][:-1])):
                with self.subTest(phase=phase, change=change), patch.dict(run, change), self.assertRaises(ValueError):
                    live.check_restart(first, second, stale_selection=True)
            for index in (-2, -1):
                with self.subTest(phase=phase, index=index), \
                        patch.dict(run["services"][index], old["services"][index]), \
                        self.assertRaisesRegex(ValueError, "wrong selection receipt"):
                    live.check_restart(first, second, stale_selection=True)
        for phase in (*repeat.SELECTION_REPLAYS, "history_read"):
            first[phase]["history"]["modified_ms"] += 1
        second["live_server"]["history"]["modified_ms"] += 1
        with self.assertRaisesRegex(ValueError, "changed during read-only replay"):
            live.check_restart(first, second, stale_selection=True)

    def test_empty_selection_refuses_populated_loads_replaced_files_and_restored_dropped_threads(self):
        first, second = self.revision_restart(empty_selection=True)
        old, reopened = self.revision_restart(stale_selection=True)
        live.check_restart(first, second, empty_selection=True)
        for a, b, flags in ((first, second, dict(stale_selection=True)),
                            (old, reopened, dict(empty_selection=True)),
                            (first, reopened, dict(empty_selection=True))):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                live.check_restart(a, b, **flags)
        for phase in (*linux.EMPTY_SELECTION_PAYLOADS, "history_read"):
            for change in (dict(history=old[phase]["history"]),
                           dict(services=old[phase]["services"]),
                           dict(history=dict(first[phase]["history"], modified_ms=208))):
                with self.subTest(phase=phase, field=next(iter(change))), patch.dict(first[phase], change), \
                        self.assertRaises(ValueError):
                    live.check_restart(first, second, empty_selection=True)
        # A renderer may drop the empty thread or re-add it second after the first automatic save.
        active, pinned = linux.EMPTY_SELECTED_HISTORY["threads"]
        for revision, rows in ((8, [pinned]), (9, [pinned, active])):
            wrong = dict(linux.EMPTY_SELECTED_HISTORY, revision=revision, activeThreadId="desk-1", threads=rows)
            raw = linux.preference_bytes(wrong)
            with patch.dict(second["live_server"]["history"], value=wrong, bytes=len(raw),
                            sha256=sha256(raw).hexdigest()), self.assertRaises(ValueError):
                live.check_restart(first, second, empty_selection=True)

    def test_fallback_must_follow_the_null_replays_and_precede_a_separate_unchanged_read(self):
        first, second = self.revision_restart(selection_fallback=True)
        old, reopened = self.revision_restart(stale_selection=True)
        live.check_restart(first, second, selection_fallback=True)
        with self.assertRaisesRegex(ValueError, "wrong fallback read phase"):
            live.check_restart(first, second, stale_selection=True)
        with patch.dict(first), self.assertRaisesRegex(ValueError, "wrong fallback read phase"):
            del first["history_fallback_read"]
            live.check_restart(first, second, selection_fallback=True)
        for phase in (*linux.SELECTION_PAYLOADS, "history_read"):
            for changed in (old[phase], first["history_fallback_read"]):
                with self.subTest(phase=phase), patch.dict(first[phase], history=changed["history"]), \
                        self.assertRaisesRegex(ValueError, "wrong conversation checkpoint"):
                    live.check_restart(first, second, selection_fallback=True)
        reader, saved = first["history_fallback_read"], second["live_server"]
        with patch.dict(saved["history"], modified_ms=207), self.assertRaisesRegex(ValueError, "did not advance"):
            live.check_restart(first, second, selection_fallback=True)
        with patch.dict(saved["services"][-1], reopened["live_server"]["services"][-1]), \
                self.assertRaisesRegex(ValueError, "incorrect compact reply"):
            live.check_restart(first, second, selection_fallback=True)
        for change in (dict(history=first["history_read"]["history"]),
                       dict(history=dict(saved["history"], modified_ms=209)),
                       dict(services=first["history_read"]["services"]), dict(services=reader["services"][:-1]),
                       dict(anpg=second["anpg"]), dict(settings={"changed": True}),
                       dict(preferences={"changed": True})):
            with self.subTest(field=next(iter(change))), patch.dict(reader, change), self.assertRaises(ValueError):
                live.check_restart(first, second, selection_fallback=True)

    def test_current_selection_must_publish_once_before_an_unchanged_replay_and_reopen(self):
        first, second = self.revision_restart(selection_switch=True)
        live.check_restart(first, second, selection_switch=True)
        for flags in (dict(stale_selection=True), dict(empty_selection=True), dict(selection_fallback=True),
                      dict(selection_switch=True, empty_selection=True)):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                live.check_restart(first, second, **flags)
        with patch.dict(second["renderer"]), self.assertRaisesRegex(ValueError, "missing switch checkpoint"):
            del second["renderer"]["checkpoint_requests"]
            live.check_restart(first, second, selection_switch=True)
        old = first["history_selection_only"]
        for phase in linux.SWITCH_PAYLOADS:
            run = first[phase]
            with patch.dict(first), self.assertRaisesRegex(ValueError, "wrong selection switch phases"):
                del first[phase]
                live.check_restart(first, second, selection_switch=True)
            for field in ("history", "services", "anpg"):
                with self.subTest(phase=phase, field=field), patch.dict(run, {field: old[field]}), \
                        self.assertRaises(ValueError):
                    live.check_restart(first, second, selection_switch=True)
            for index in (-2, -1):
                with self.subTest(phase=phase, index=index), \
                        patch.dict(run["services"][index], old["services"][index]), \
                        self.assertRaisesRegex(ValueError, "wrong switch receipt"):
                    live.check_restart(first, second, selection_switch=True)
        with patch.dict(first["history_switch"]["history"], modified_ms=old["history"]["modified_ms"]), \
                self.assertRaisesRegex(ValueError, "did not follow the previous save"):
            live.check_restart(first, second, selection_switch=True)
        for run in (first["history_switch_replay"], first["history_read"], second["live_server"]):
            run["history"]["modified_ms"] += 1
        with self.assertRaisesRegex(ValueError, "changed during read-only replay"):
            live.check_restart(first, second, selection_switch=True)

    def test_reopen_binds_both_servers_to_the_same_directory_generation_and_nonoverlapping_clocks(self):
        directory = dict(operation="file.inspect_verified_rooted_directory",
                         path="/state/dimension-settings", value="12:34", error="")
        first = deepcopy(self.guest)
        first["live_server"].update(services=[directory], layout=dict(modified_ms=200), settings=dict(size=332))
        second = deepcopy(first)
        second["anpg"]["monotonic_ms"] = [41, 42, 43, 70]
        second["live_server"]["anpg"]["monotonic_ms"] = [40, 42, 44, 60]
        live.check_restart(first, second)
        for change in (dict(services=[dict(directory, value="12:35")]), dict(services=[]),
                       dict(services=[directory, directory]), dict(services=[dict(directory, error="failed")]),
                       dict(layout=dict(modified_ms=201)), dict(settings=dict(size=176)),
                       dict(anpg=dict(monotonic_ms=[36, 41, 42, 43]))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                live.check_restart(first, dict(second, live_server=second["live_server"] | change))

    def test_edit_must_follow_first_shutdown_and_publish_the_only_generation_seen_after_restart(self):
        directory = dict(operation="file.inspect_verified_rooted_directory",
                         path="/state/dimension-settings", value="12:34", error="")
        first = deepcopy(self.guest)
        first["live_server"].update(services=[directory], layout=dict(path="old"), settings=dict(digest="one"))
        second = deepcopy(first)
        second["anpg"]["monotonic_ms"] = [51, 52, 53, 80]
        second["live_server"].update(anpg=dict(monotonic_ms=[50, 52, 54, 70]),
                                     layout=dict(path="new"), settings=dict(digest="two"))
        edit = dict(second["live_server"], anpg=dict(monotonic_ms=[40, 42, 44, 46]))
        live.check_restart(dict(first, edit=edit), second)
        for change in (dict(services=[dict(directory, value="12:35")]), dict(layout=dict(path="old")),
                       dict(settings=dict(digest="one")), dict(anpg=dict(monotonic_ms=[36, 42, 44, 46])),
                       dict(anpg=dict(monotonic_ms=[40, 42, 44, 51]))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                live.check_restart(dict(first, edit=edit | change), second)
        with self.assertRaises(ValueError):
            live.check_restart(dict(first, edit=edit), dict(second, live_server=first["live_server"]))

    def test_surface_posts_can_be_interleaved_but_never_substitute_for_files(self):
        guest = self.lambda_guest()
        renderer = guest["renderer"]
        for a, b in combinations(range(1, 6), 2):
            order = self.order.copy()
            order.insert(a, "surface:get")
            order.insert(b, "surface:open-layout")
            renderer["order"] = order
            with self.subTest(order=order):
                result = self.verify(guest, profile=PROFILE)
                self.assertEqual(list(result), order[1:])
                self.assertEqual(result["surface:get"], b'{"ok":true,"result":"lambda"}')
                self.assertEqual(result["surface:open-layout"], b'{"ok":true,"result":{"version":0,"values":{}}}')
        for tail in (["surface:open-layout", "surface:get"], ["surface:get", "surface:get"],
                     ["surface:get", "surface:set"], ["surface:get", FONT], ["surface:get"]):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                self.verify(dict(guest, renderer=dict(renderer, order=self.order + tail)), profile=PROFILE)
        for changed in (dict(bytes=renderer["bytes"] - 75), dict(requests=renderer["requests"] - 2),
                        dict(files=renderer["files"] | {"surface:get": "extra"}),
                        dict(bridge_sha256=renderer["bridge_sha256"] | {"surface:get": "extra"})):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.verify(dict(guest, renderer=renderer | changed), profile=PROFILE)
        guest["live_server"]["surface_files_absent"].reverse()
        with self.assertRaises(ValueError):
            self.verify(guest, profile=PROFILE)

    def test_only_v18_accepts_the_exact_signed_surface_contract(self):
        guest = self.lambda_guest()
        signed = self.policy["guest_bridge"]
        for change in (dict(max_bytes=257), dict(response_limit=2048), dict(method="GET"), dict(path="/bridge"),
                       dict(missing=[]), dict(channels=["surface:get"]), dict(extra=True)):
            self.policy["guest_bridge"] = signed | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(guest, profile=PROFILE)
        self.policy["guest_bridge"] = signed
        self.report["linux_probe"]["schema"] = "a2e.linux.probe.v17"
        with self.assertRaises(ValueError):
            self.verify(guest, profile=PROFILE)

    def test_profile_receipt_requires_v17_both_defaults_and_exact_transfer_counts(self):
        with self.assertRaises(ValueError):
            self.verify(dict(self.guest, profile=self.guest["setup"]))
        with self.assertRaises(ValueError):
            self.verify(dict(self.guest, renderer=dict(self.guest["renderer"], profile_requests=0)))
        guest = self.first_run()
        self.assertEqual(list(self.verify(guest, profile=PROFILE)), self.order[1:])
        with self.assertRaises(ValueError):
            self.verify(self.guest, profile=PROFILE)
        with self.assertRaises(ValueError):
            self.verify(guest)
        for key, changes in (("profile", (dict(function="other"), dict(role="desktop"), dict(value="{}"),
                                          dict(sha256="other"), dict(calls=True), dict(reads=0))),
                             ("live_server", (dict(user_json_absent=False), dict(user_json_absent=1))),
                             ("renderer", (dict(profile_requests=True), dict(profile_requests=1),
                                           dict(profile_requests=0), dict(requests=8),
                                           dict(bytes=guest["renderer"]["bytes"] - 1)))):
            for change in changes:
                with self.subTest(key=key, change=change), self.assertRaises(ValueError):
                    self.verify(guest | {key: guest[key] | change}, profile=PROFILE)
        self.policy["bridge"] = ["setup:get"]
        with self.assertRaises(ValueError):
            self.verify(guest, profile=PROFILE)

    def test_delivered_bridge_digests_are_exact_and_exclusive_to_v17(self):
        with self.assertRaisesRegex(ValueError, "v16"):
            self.verify(dict(self.guest, renderer=dict(self.guest["renderer"], bridge_sha256={})))
        guest = self.first_run()
        renderer = guest["renderer"]
        digests = renderer.pop("bridge_sha256")
        with self.assertRaisesRegex(ValueError, "digests"):
            self.verify(guest, profile=PROFILE)
        for channel in ("setup:get", "user:get", "user:set"):
            renderer["bridge_sha256"] = digests | {channel: "0" * 64}
            with self.subTest(channel=channel), self.assertRaisesRegex(ValueError, "digests"):
                self.verify(guest, profile=PROFILE)

    def test_first_run_must_be_empty_even_if_the_ordinary_call_matches(self):
        guest = self.first_run()
        for changed in (dict(name="a"), dict(about="a"), dict(pronouns="a"), dict(updatedAt=False),
                        dict(updatedAt=0.0), dict(updatedAt=1), dict(extra="")):
            text = json.dumps(json.loads(PROFILE) | changed, separators=(",", ":"))
            guest["profile"]["value"] = text
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "empty first-run"):
                self.verify(guest, profile=(text + "\n").encode())

    def test_duplicate_profile_fields_cannot_be_hidden_by_json_decoding(self):
        guest = self.first_run()
        duplicate = PROFILE.replace(b'{"name":', b'{"name":"unexpected","name":')
        guest["profile"]["value"] = duplicate.decode().rstrip()
        with self.assertRaisesRegex(ValueError, "duplicate field"):
            self.verify(guest, profile=duplicate)

    def test_both_linux_posts_require_exact_values_types_and_body_digests(self):
        replies = {}
        for channel, default in (("setup:get", SETUP), ("user:get", PROFILE)):
            body = b'{"ok":true,"result":' + default.rstrip() + b'}'
            replies[channel] = dict(status=200, value=json.loads(default), body_sha256=sha256(body).hexdigest(),
                                    body_bytes=len(body))
        control = dict(user_json_absent=True, bridge=replies)
        live.compare_bridge(control, SETUP, PROFILE)
        for change in (dict(user_json_absent=1), dict(user_json_absent=False), dict(bridge={}),
                       dict(bridge=replies | {"user:set": replies["user:get"]})):
            with self.assertRaises(ValueError):
                live.compare_bridge(control | change, SETUP, PROFILE)
        for channel, reply in replies.items():
            changed = dict(showOnStartup=1) if channel == "setup:get" else dict(reply["value"], updatedAt=False)
            for change in (dict(value=changed), dict(status=403), dict(body_sha256="other"), dict(body_bytes=0)):
                with self.subTest(channel=channel, change=change), self.assertRaises(ValueError):
                    live.compare_bridge(dict(control, bridge=replies | {channel: reply | change}), SETUP, PROFILE)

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
