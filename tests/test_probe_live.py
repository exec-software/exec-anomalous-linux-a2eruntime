# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Use real concurrent browser sockets and a scripted guest without a GUI."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import RemoteDisconnected
import json
from queue import Queue
import socket
from threading import Event
import unittest
from unittest.mock import Mock, patch

from a2e.probe_live import EditListener, LiveListener, LiveRenderer, SetupListener
from a2e.probe_state import (SELECTION_PHASES, bookmark_request, checkpoint_exchange, clear_request,
                             draft_request, rename_request, revised_draft_request, selection_request, unpin_request)
from test_probe_renderer import request, setup_request


SCRIPT = "assets/main-12345678.js"
FONT = "assets/text-abcdefgh.ttf"
FILES = {"index.html": b"page", SCRIPT: b"alert(1)", FONT: b"\0\xff\x80\0"}
SETUP = {"showOnStartup": True}
PROFILE = '{"name":"","pronouns":"","about":"","updatedAt":0}'
USER_GET = b'{"channel":"user:get","args":[]}'


SURFACE = {
    "surface:get": b'{"ok":true,"result":"lambda"}',
    "surface:open-layout": b'{"ok":true,"result":{"version":0,"values":{}}}',
}


def query(name):
    return json.dumps({"channel": name, "args": []}, separators=(",", ":")).encode()


def start(listener):
    handle, _ = listener.listen("127.0.0.1", listener.port, 512)
    listener.set_blocking(handle, False)
    listener.watch(handle, 1)
    return handle


def exchange(listener, name, *, bad=None, commit=None, restored=None, result=b'1'):
    def net(op, first=0, second=0, payload=b""):
        value, error = listener.exchange("net." + op, first, second, payload)
        if error:
            raise AssertionError(error)
        return value

    net("wait", 100)
    net("next_ready")
    peer = net("accept", listener.handle)
    net("set_blocking", peer)
    net("set_no_delay", peer, 1)
    net("peer_address", peer)
    net("watch", peer, 1)
    net("accept", listener.handle)
    net("next_ready")
    net("wait", 100)
    net("next_ready")
    length = net("receive", peer, 65536)
    wire = net("received")
    path = "/" if name == "index.html" else "/" + name
    host = f"127.0.0.1:{listener.port}"
    if name in SURFACE or commit:
        data = commit or query(name)
        expected = (f"POST /api/bridge HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n"
                    f"Connection: close\r\n\r\n{data.decode()}")
        body, mime = (b'{"ok":true,"result":' + result + b'}' if commit else SURFACE[name]), "application/json"
        if restored:
            body = b'{"ok":true,"result":{"version":1,"values":' + restored + b'}}'
    else:
        expected = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        body = FILES[name]
        mime = {SCRIPT: "text/javascript; charset=utf-8", FONT: "font/ttf"}.get(name, "text/html; charset=utf-8")
    if wire != expected or len(wire.encode()) != length or listener.names[listener.slot] != name:
        raise AssertionError("wrong browser request")
    net("next_ready")
    payload = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nContent-Type: {mime}\r\n"
               "X-From-Guest: yes\r\nConnection: close\r\n\r\n").encode() + body
    net("send_some", peer, payload=bad or payload)
    net("unwatch", peer)
    net("close", peer)
    return peer


class LiveTests(unittest.TestCase):
    def test_scripted_client_requires_version_two_then_null_on_the_same_server(self):
        layout = b'{"views":"' + b"x" * 1800 + b'Desk"}'
        edits = tuple(layout.replace(b"Desk", name) for name in (b"Plan", b"Old!"))
        for first, second in ((b"2", b"null"), (b"1", b"null"), (b"2", b"3")):
            with self.subTest(first=first, second=second), socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                client = EditListener(reservation, FILES, SCRIPT, layout, edits)
                try:
                    start(client)
                    for name in ("index.html", SCRIPT, "surface:get"):
                        exchange(client, name)
                    exchange(client, "surface:open-layout", restored=layout)
                    for blob, result, expected in zip(edits, (first, second), (b"2", b"null")):
                        data = b'{"channel":"surface:commit-layout","args":[' + blob + b',1]}'
                        if result != expected:
                            with self.assertRaisesRegex(ValueError, "unexpected health response"):
                                exchange(client, "surface:commit-layout", commit=data, result=result)
                            self.assertFalse(client.complete)
                            break
                        exchange(client, "surface:commit-layout", commit=data, result=result)
                    else:
                        self.assertTrue(client.complete)
                finally:
                    client.close()

    def test_setup_client_binds_the_name_only_patch_and_replays_only_verified_reads(self):
        plan = dict(member=SCRIPT, save=["user:set", "setup:complete"], read=["user:get", "setup:get"])
        results = {"user": b'{"name":"Ada"}', "setup": b'{"showOnStartup":false}'}

        def expected(name):
            return b'{"ok":true,"result":' + results[name.split(":")[0]] + b'}'

        for phase in ("save", "read"):
            for changed in (None, *plan[phase]):
                state = Mock(setup_phase=phase, readback={}, multiline_draft=False, preference_response=expected)
                with self.subTest(phase=phase, changed=changed), socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    client = SetupListener(reservation, FILES, state, plan)
                    self.addCleanup(client.close)
                    start(client)
                    for name in ("index.html", SCRIPT):
                        exchange(client, name)
                    for channel in plan[phase]:
                        body = b'{"channel":"user:set","args":[{"name":"Ada"}]}' if channel == "user:set" else query(channel)
                        if channel == changed:
                            with self.assertRaisesRegex(ValueError, "unexpected health response"):
                                exchange(client, channel, commit=body, result=b"null")
                            self.assertNotIn(channel, state.readback)
                            self.assertFalse(client.complete)
                            break
                        exchange(client, channel, commit=body, result=results[channel.split(":")[0]])
                    else:
                        self.assertTrue(client.complete)
                        names = plan[phase] if phase == "read" else []
                        self.assertEqual(state.readback, {name: expected(name) for name in names})
                    client.close()

    def test_history_client_submits_exact_patch_and_keeps_only_the_reopened_reply(self):
        load, save = "conversations:load", "conversations:save"
        plan = dict(member=SCRIPT, save=[load, save], read=[load])
        patch = (b'{"channel":"conversations:save","args":[{"revision":0,"threads":['
                 b'{"id":"desk-1","title":"A2E notebook","messages":[],"createdAt":1700000000000,'
                 b'"pinnedAt":1700000000001}],"activeThreadId":"desk-1","pinned":[],"drafts":{}}]}')
        for phase in ("save", "read"):
            def expected(channel):
                return b'{"ok":true,"result":' + results[channel] + b'}'
            results = {load: b'{"revision":0}' if phase == "save" else b'{"revision":1}', save: b'{"revision":1}'}
            for changed in (None, *plan[phase]):
                state = Mock(setup_phase="history_" + phase, readback={}, multiline_draft=False,
                             history_response=expected)
                with self.subTest(phase=phase, changed=changed), socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    client = SetupListener(reservation, FILES, state, plan)
                    self.addCleanup(client.close)
                    start(client)
                    for name in ("index.html", SCRIPT):
                        exchange(client, name)
                    for channel in plan[phase]:
                        body = patch if channel == save else query(load)
                        if channel == changed:
                            with self.assertRaisesRegex(ValueError, "unexpected health response"):
                                exchange(client, channel, commit=body, result=b"null")
                            self.assertEqual(state.readback, {})
                            self.assertFalse(client.complete)
                            break
                        exchange(client, channel, commit=body, result=results[channel])
                    else:
                        self.assertTrue(client.complete)
                        self.assertEqual(state.readback, {load: expected(load)} if phase == "read" else {})
                    client.close()

    def test_history_edit_client_submits_two_changes_based_on_revision_one(self):
        channel = "conversations:save"
        plan = dict(member=SCRIPT, save=[channel, channel])
        saved = b'{"revision":2}'
        for wrong in (None, 0, 1):
            state = Mock(setup_phase="history_edit", readback={}, multiline_draft=False)
            state.history_response.return_value = b'{"ok":true,"result":' + saved + b'}'
            with self.subTest(wrong=wrong), socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                client = SetupListener(reservation, FILES, state, plan)
                self.addCleanup(client.close)
                start(client)
                for name in ("index.html", SCRIPT):
                    exchange(client, name)
                for i, content in enumerate(("Keep this note after restart.", "Replace this with a stale note.")):
                    message = dict(id="note-1", role="user", content=content)
                    thread = dict(id="desk-1", title="A2E notebook", messages=[message], createdAt=1700000000000,
                                  pinnedAt=1700000000001, revision=1)
                    request = dict(channel=channel, args=[dict(revision=1, threads=[thread])])
                    body = json.dumps(request, separators=(",", ":")).encode()
                    if i == wrong:
                        with self.assertRaisesRegex(ValueError, "unexpected health response"):
                            exchange(client, channel, commit=body, result=b'{"revision":3}')
                        self.assertFalse(client.complete)
                        break
                    exchange(client, channel, commit=body, result=saved)
                else:
                    self.assertTrue(client.complete)
                self.assertFalse(state.readback)
                client.close()

    def test_scripted_draft_save_returns_only_a_receipt_then_loads_the_whole_store(self):
        save, load = "conversations:save", "conversations:load"
        plan = dict(member=SCRIPT, save=[save, load])
        body = draft_request()
        self.assertEqual(len(body), 369)
        self.assertEqual(sha256(body).hexdigest(), "0a21facf16f14157f0fc369bb95ee5e0384792fb8750740f0bcb6bc4abfb517c")
        patch, mode = json.loads(body)["args"]
        self.assertEqual((patch["revision"], patch["threads"][0]["revision"], mode), (2, 2, "receipt"))
        record = dict(patch, revision=3, version=1)
        data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(len(data), 329)
        self.assertEqual(sha256(data).hexdigest(), "5d38f513a48caf3e30b0d5c64cfa65ac81690493f165bd03e9fc4b7c20f81293")
        receipt = b'{"revision":3,"threads":[{"id":"desk-1","revision":2,"title":"A2E notebook"}]}'
        results = {save: receipt, load: data}
        for wrong in (None, save, load):
            state = Mock(setup_phase="history_draft", readback={}, multiline_draft=False)
            state.history_response.side_effect = lambda name: b'{"ok":true,"result":' + results[name] + b'}'
            with self.subTest(wrong=wrong), socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                client = SetupListener(reservation, FILES, state, plan)
                self.addCleanup(client.close)
                start(client)
                for name in ("index.html", SCRIPT):
                    exchange(client, name)
                for channel, request_body in ((save, body), (load, query(load))):
                    if channel == wrong:
                        with self.assertRaisesRegex(ValueError, "unexpected health response"):
                            exchange(client, channel, commit=request_body, result=data if wrong == save else receipt)
                        self.assertFalse(client.complete)
                        break
                    exchange(client, channel, commit=request_body, result=results[channel])
                else:
                    self.assertTrue(client.complete)
                # Only the later, independent read server can seed the WebView.
                self.assertFalse(state.readback)
                client.close()

    def test_scripted_clear_retries_the_identical_base_and_requires_both_receipts(self):
        body = clear_request()
        self.assertEqual(len(body), 316)
        self.assertEqual(sha256(body).hexdigest(), "433af46d5b81463779464de9d4c9f82762a1d347ff3089b9e2c831ba04336a9f")
        patch, mode = json.loads(body)["args"]
        self.assertEqual((patch["revision"], patch["threads"][0]["revision"], patch["drafts"], mode),
                         (3, 2, {}, "receipt"))
        self.check_two_saves("history_clear", body, body)

    def test_bookmark_then_exact_delayed_save_require_both_revision_four_receipts(self):
        body = bookmark_request()
        old = checkpoint_exchange(revision=3)[0]
        self.assertEqual((len(body), len(old)), (516, 369))
        self.assertEqual(sha256(body).hexdigest(), "9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6")
        self.assertEqual(sha256(old).hexdigest(), "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3")
        patch, mode = json.loads(body)["args"]
        self.assertEqual((patch["revision"], patch["threads"][0]["revision"], mode), (3, 2, "receipt"))
        self.assertEqual(json.loads(old)["args"][0], dict(patch, pinned=[]))
        self.check_two_saves("history_bookmark", body, old)

    def test_unpin_then_replay_the_exact_pinned_webview_save(self):
        body = unpin_request()
        pinned, _ = checkpoint_exchange(revision=4, message_bookmark=True)
        self.assertEqual(sha256(body).hexdigest(), "0f6380f18550dfe150631d9fa81bbbef3503bc2b35b8a7b576b2c9a809cd5b57")
        self.assertEqual(json.loads(body)["args"][0], dict(json.loads(pinned)["args"][0], pinned=[]))
        self.assertEqual((len(body), len(pinned)), (369, 516))
        self.check_two_saves("history_unpin", body, pinned)

    def test_newer_draft_then_the_unchanged_revision_three_checkpoint(self):
        old = checkpoint_exchange(revision=3)[0]
        newer = revised_draft_request(3)
        self.assertEqual(newer, old.replace(b"Keep this draft.", b"This is a newer unsent message."))
        self.check_two_saves("history_newer", newer, old)
        self.assertEqual(revised_draft_request(3, multiline_draft=True), newer)
        self.check_two_saves("history_newer", newer, old, multiline=True)
        for base in (2, 3.0, 5, True):
            with self.assertRaises(ValueError):
                revised_draft_request(base)

    def check_two_saves(self, phase, first, second, *, multiline=False):
        save = "conversations:save"
        plan = dict(member=SCRIPT, save=[save, save])
        receipt = b'{"revision":4,"threads":[{"id":"desk-1","revision":2,"title":"A2E notebook"}]}'
        removing = phase == "history_unpin"
        if removing:
            receipt = receipt.replace(b'"revision":4', b'"revision":5')
        for wrong in (None, 0, 1):
            state = Mock(setup_phase=phase, readback={}, remove_bookmark=removing, multiline_draft=multiline)
            state.history_response.return_value = b'{"ok":true,"result":' + receipt + b'}'
            with self.subTest(wrong=wrong), socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                client = SetupListener(reservation, FILES, state, plan)
                self.addCleanup(client.close)
                start(client)
                for name in ("index.html", SCRIPT):
                    exchange(client, name)
                for attempt, body in enumerate((first, second)):
                    if wrong == attempt:
                        with self.assertRaisesRegex(ValueError, "unexpected health response"):
                            exchange(client, save, commit=body, result=receipt.replace(b"5" if removing else b"4", b"3"))
                        self.assertFalse(client.complete)
                        break
                    exchange(client, save, commit=body, result=receipt)
                else:
                    self.assertTrue(client.complete)
                self.assertFalse(state.readback)
                client.close()

    def test_delayed_save_replays_revision_three_then_loads_the_restored_revision_five(self):
        body = checkpoint_exchange(revision=3)[0]
        receipt = b'{"revision":5,"threads":[{"id":"desk-1","revision":2,"title":"A2E notebook"}]}'
        snapshot = dict(json.loads(body)["args"][0], version=1, revision=5)
        data = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(sha256(data).hexdigest(), "eaedb5d3c649e5f18deed3804301cabf81b77a69d841dcc363d3439a326846ed")
        self.check_save_then_load("history_stale", body, receipt, data)

    def test_fresh_edit_returns_the_new_receipt_then_the_full_document(self):
        body = revised_draft_request(4)
        checkpoint, reply = checkpoint_exchange(revision=5, draft_revisions=True)
        self.assertEqual(body, checkpoint.replace(b'"revision":5', b'"revision":4', 1))
        snapshot = dict(json.loads(checkpoint)["args"][0], version=1)
        data = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(sha256(data).hexdigest(), "8b719e0573075997ca2f3867e67efadc54f660a8808675e21b428720b75e27ba")
        self.check_save_then_load("history_fresh", body, reply[len(b'{"ok":true,"result":'):-1], data)

    def test_multiline_edit_uses_utf8_wire_bytes_and_reloads_the_native_escape_spelling(self):
        body = revised_draft_request(4, multiline_draft=True)
        checkpoint, reply = checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=True)
        self.assertEqual(body, checkpoint.replace(b'"revision":5', b'"revision":4', 1))
        self.assertEqual((len(body), len(body.decode())), (400, 391))
        self.assertEqual(sha256(body).hexdigest(), "53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930")
        text = 'Café 東京 📝\nSave "cafe\u0301" in C:\\notes'
        self.assertEqual(json.loads(body)["args"][0]["drafts"]["desk-1"], dict(text=text, attachments=[]))
        self.assertIn(json.dumps(text, ensure_ascii=False).encode(), body)
        data = self.stored_document(checkpoint)
        self.assertEqual(len(data), 364)
        self.assertEqual(sha256(data).hexdigest(), "98e6109f1559f14e313a2068015061beb1a5069f95188fae1d944a04612f65df")
        self.check_save_then_load("history_fresh", body, reply[len(b'{"ok":true,"result":'):-1], data, multiline=True)

    def test_escaped_unicode_edit_reopens_with_the_unescaped_browser_checkpoint(self):
        escaped = revised_draft_request(4, multiline_draft=True, unicode_escapes=True)
        raw = revised_draft_request(4, multiline_draft=True)
        self.assertEqual(json.loads(escaped), json.loads(raw))
        self.assertTrue(escaped.isascii())
        self.assertEqual(len(escaped), 422)
        self.assertIn(rb'Caf\u00e9 \u6771\u4eac \ud83d\udcdd\nSave \"cafe\u0301\" in C:\\notes', escaped)
        self.assertEqual(sha256(escaped).hexdigest(), "0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192")
        checkpoint, reply = checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=True)
        self.assertEqual(checkpoint, raw.replace(b'"revision":4', b'"revision":5', 1))
        self.assertEqual(len(checkpoint), 400)
        self.check_save_then_load("history_fresh", escaped, reply[len(b'{"ok":true,"result":'):-1],
                                  self.stored_document(checkpoint), multiline=True, unicode_escapes=True)

    def test_escaped_input_is_allowed_only_on_the_fresh_multiline_edit(self):
        for base, multiline, flag in [(3, True, True), (4, False, True), (4, True, 1),
                                      (4, True, None), (4, True, 0), (4, True, "yes")]:
            with self.subTest(base=base, multiline=multiline, flag=flag):
                with self.assertRaises(ValueError):
                    revised_draft_request(base, multiline_draft=multiline, unicode_escapes=flag)
                state = Mock(setup_phase="history_fresh" if base == 4 else "history_newer",
                             multiline_draft=multiline)
                with self.assertRaises(ValueError):
                    SetupListener(None, {}, state, {}, unicode_escapes=flag)

    def test_rename_changes_only_the_title_then_returns_both_new_revisions_in_utf8(self):
        previous, _ = checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=True)
        body = rename_request()
        self.assertEqual(body, previous.replace(b'"title":"A2E notebook"', '"title":"Café 東京 📝"'.encode()))
        self.assertEqual(len(body), 405)
        self.assertEqual(sha256(body).hexdigest(), "5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212")
        checkpoint, reply = checkpoint_exchange(revision=6, draft_revisions=True, multiline_draft=True,
                                                thread_rename=True)
        updated = body.replace(b'"revision":5', b'"revision":6').replace(b'"revision":2', b'"revision":3')
        self.assertEqual(checkpoint, updated)
        self.assertEqual(json.loads(reply)["result"], dict(revision=6, threads=[
            dict(id="desk-1", revision=3, title="Café 東京 📝")]))
        data = self.stored_document(checkpoint)
        self.assertEqual((len(data), len(reply)), (369, 104))
        self.assertEqual(sha256(data).hexdigest(), "e9c3eb5e0f6916e754e75386728cfd66cd69c4c338d155a5eaaf7a2755451e6b")
        self.check_save_then_load("history_rename", body, reply[len(b'{"ok":true,"result":'):-1], data, multiline=True)
        state = Mock(setup_phase="history_rename", multiline_draft=True, thread_rename=True)
        with self.assertRaisesRegex(ValueError, "fresh multiline edit"):
            SetupListener(None, {}, state, {}, unicode_escapes=True)

    def test_delayed_pre_rename_save_returns_the_current_title_and_both_revisions(self):
        delayed, old_reply = checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=True)
        latest, reply = checkpoint_exchange(revision=6, draft_revisions=True, multiline_draft=True, thread_rename=True)
        self.assertEqual(len(delayed), 400)
        self.assertEqual(sha256(delayed).hexdigest(),
                         "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354")
        self.assertIn(b'"title":"A2E notebook"', delayed)
        self.assertNotEqual(old_reply, reply)
        self.assertEqual(json.loads(reply)["result"], dict(revision=6, threads=[
            dict(id="desk-1", revision=3, title="Café 東京 📝")]))
        self.check_save_then_load("history_rename_replay", delayed, reply[len(b'{"ok":true,"result":'):-1],
                                  self.stored_document(latest), multiline=True)
        state = Mock(setup_phase="history_rename_replay", multiline_draft=True, thread_rename=True)
        with self.assertRaisesRegex(ValueError, "fresh multiline edit"):
            SetupListener(None, {}, state, {}, unicode_escapes=True)

    @staticmethod
    def wrong_rename_bytes(data):
        # The same title text starts the draft, so target only the title field.
        title = '"title":"Café 東京 📝"'.encode()
        return (data.replace(b'"revision":6', b'"revision":5'), data.replace(b'"revision":3', b'"revision":2'),
                data.replace(title, b'"title":"A2E notebook"'),
                data.replace(title, '"title":"Cafe\u0301 東京 📝"'.encode()),
                data.replace(title, b'"title":' + json.dumps("Café 東京 📝").encode()))

    def test_selection_requests_and_readbacks_bind_both_threads(self):
        expected = {
            "history_select": (556, "c61b939f797839a9df91d5dcc3960307b187231a9d7ccdded5e6337b79dd435a"),
            "history_selection_replay": (400, "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"),
            "history_selection_omitted": (374, "c866731d5674006d27b658db573083fd4dabe54476b68e2c29c81d4e816ec00e"),
            "history_selection_only": (92, "b3b6b24dc7fadefb3d8564b641e5de6bae2ef0893eee79faee665077c794e925"),
            "history_selection_ordered": (448, "00913cc904daeb824676677ca7592f99422661e90d8d82aa9badff87bb0f8afb"),
        }
        self.assertEqual(tuple(expected), SELECTION_PHASES)
        checkpoint, reply = checkpoint_exchange(revision=7, draft_revisions=True, multiline_draft=True,
                                                thread_rename=True, stale_selection=True)
        data = self.stored_document(checkpoint)
        self.assertEqual(sha256(data).hexdigest(), "5c7f284a27f7a70585eccf95cf873b8de2e9bea9ac6cda62e75516c3f58bf44c")
        self.assertEqual(json.loads(reply)["result"], dict(revision=7, threads=[
            dict(id="desk-2", revision=1, title="Second notebook"),
            dict(id="desk-1", revision=3, title="Café 東京 📝")]))
        for phase, identity in expected.items():
            body = selection_request(phase)
            self.assertEqual((len(body), sha256(body).hexdigest()), identity)
            self.check_save_then_load(phase, body, reply[len(b'{"ok":true,"result":'):-1], data, multiline=True)
        with self.assertRaises(ValueError):
            selection_request("history_rename_replay")

    def test_switch_replays_the_old_webview_save_and_restores_the_second_rows_draft(self):
        args = dict(draft_revisions=True, multiline_draft=True, thread_rename=True, stale_selection=True)
        old, prior = checkpoint_exchange(revision=7, **args)
        stored = self.stored_document(old).replace(b'"revision":7', b'"revision":8').replace(
            b'"activeThreadId":"desk-2"', b'"activeThreadId":"desk-1"')
        current = selection_request("history_switch", selection_switch=True)
        self.assertEqual(current, selection_request("history_selection_only").replace(b'"revision":5', b'"revision":7'))
        self.assertEqual(selection_request("history_switch_replay", selection_switch=True), old)
        load = b'{"ok":true,"result":' + stored + b'}'
        save, receipt = checkpoint_exchange(load, revision=8, selection_switch=True, **args)
        self.assertEqual(receipt, prior.replace(b'"revision":7', b'"revision":8'))
        self.assertEqual((len(save), sha256(save).hexdigest()),
                         (556, "3ea99ea4b12ab02e5fd63c89dd22e3944ab384c63132307b4e6dfc5c4f51baaa"))
        patch = json.loads(save)["args"][0]
        self.assertEqual(list(patch["drafts"]["desk-1"]), ["text", "attachments"])
        self.assertEqual(patch["threads"], json.loads(old)["args"][0]["threads"])
        self.assertEqual(self.stored_document(save), stored)
        for phase, body in (("history_switch", current), ("history_switch_replay", old)):
            self.check_save_then_load(phase, body, receipt[len(b'{"ok":true,"result":'):-1], stored,
                                      multiline=True, selection_switch=True)
            with self.assertRaises(ValueError):
                selection_request(phase)
        for wrong in (load.replace(b'"desk-1"', b'"desk-2"', 1), load.replace(b'"revision":8', b'"revision":7')):
            with self.assertRaisesRegex(ValueError, "verified revision 8"):
                checkpoint_exchange(wrong, revision=8, selection_switch=True, **args)
        for flags in (dict(selection_switch=1), dict(selection_switch=True, selection_fallback=True),
                      dict(selection_switch=True, empty_selection=True), dict(selection_switch=False)):
            with self.assertRaises(ValueError):
                checkpoint_exchange(revision=8, **args, **flags)
            with self.assertRaises(ValueError):
                selection_request("history_switch", **flags)

    def test_fallback_creates_explicit_null_and_reuses_the_populated_checkpoint_with_a_new_reply(self):
        args = dict(revision=7, draft_revisions=True, multiline_draft=True, thread_rename=True, stale_selection=True)
        full, previous = checkpoint_exchange(**args)
        stored = self.stored_document(full).replace(b'"activeThreadId":"desk-2"', b'"activeThreadId":null')
        self.assertEqual(sha256(stored).hexdigest(), "d71672cff8eebddad7437e53a7a3a1b5bd24b3951d47c1a4805a5a5929d96712")
        load = b'{"ok":true,"result":' + stored + b'}'
        body, receipt = checkpoint_exchange(load, **args, selection_fallback=True)
        self.assertEqual(body, full)
        self.assertEqual(receipt, previous.replace(b'"revision":7', b'"revision":8'))
        self.assertEqual(sha256(receipt).hexdigest(), "1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1")
        for phase in SELECTION_PHASES:
            message = selection_request(phase, selection_fallback=True)
            if phase == "history_select":
                self.assertIsNone(json.loads(message)["args"][0]["activeThreadId"])
                self.assertEqual((len(message), sha256(message).hexdigest()),
                                 (552, "995f94a7af4ec2368089698e182c2cf3d97afb178c82d497fd5c47b766d2dd8b"))
            else:
                self.assertEqual(message, selection_request(phase))
            self.check_save_then_load(phase, message, previous[len(b'{"ok":true,"result":'):-1], stored,
                                      multiline=True, selection_fallback=True)
        for wrong in (load.replace(b'"activeThreadId":null,', b''), load.replace(b'null', b'"desk-2"'),
                      load.replace(b'"revision":7', b'"revision":8')):
            with self.assertRaisesRegex(ValueError, "verified revision 7"):
                checkpoint_exchange(wrong, **args, selection_fallback=True)
        for flags in (dict(selection_fallback=1), dict(selection_fallback=True, empty_selection=True)):
            with self.assertRaises(ValueError):
                checkpoint_exchange(**args, **flags)
            with self.assertRaises(ValueError):
                selection_request("history_select", **flags)

    def test_empty_selection_requests_change_only_the_two_complete_thread_lists(self):
        args = dict(revision=7, draft_revisions=True, multiline_draft=True, thread_rename=True, stale_selection=True)
        full, receipt = checkpoint_exchange(**args)
        empty, reply = checkpoint_exchange(**args, empty_selection=True)
        self.assertEqual(reply, receipt)
        self.assertNotEqual(empty, full)
        data = self.stored_document(empty)
        self.assertEqual((len(data), sha256(data).hexdigest()), (464,
                         "5ab82f1ed973ba9971ab275d8f1d22a01c6a3fb08481fec983fd8e1fe4f66757"))
        changed = {
            "history_select": (500, "3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc"),
            "history_selection_ordered": (392, "bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b"),
        }
        for phase in SELECTION_PHASES:
            body = selection_request(phase, empty_selection=True)
            if phase in changed:
                self.assertEqual((len(body), sha256(body).hexdigest()), changed[phase])
                self.assertEqual(json.loads(body)["args"][0]["threads"][0]["messages"], [])
            else:
                self.assertEqual(body, selection_request(phase))
            self.check_save_then_load(phase, body, reply[len(b'{"ok":true,"result":'):-1], data,
                                      multiline=True, empty_selection=True)
        for flag in (0, 1, "true", None):
            with self.assertRaises(ValueError):
                selection_request("history_select", empty_selection=flag)
            with self.assertRaises(ValueError):
                checkpoint_exchange(**args, empty_selection=flag)
        with self.assertRaisesRegex(ValueError, "empty selection"):
            checkpoint_exchange(revision=6, draft_revisions=True, multiline_draft=True,
                                thread_rename=True, empty_selection=True)

    @staticmethod
    def stored_document(checkpoint):
        snapshot = dict(json.loads(checkpoint)["args"][0], version=1)
        data = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        # Only replace the actual line break, leaving the literal path intact.
        return data.replace(rb"\nSave", rb"\u000aSave")

    def check_save_then_load(self, phase, body, receipt, data, *, multiline=False, unicode_escapes=False,
                             empty_selection=False, selection_fallback=False, selection_switch=False):
        save, load = "conversations:save", "conversations:load"
        plan = dict(member=SCRIPT, save=[save, load])
        results = {save: receipt, load: data}
        renaming = phase in ("history_rename", "history_rename_replay")
        cases = [(None, None)]
        for channel, result in results.items():
            if selection_switch:
                cases.extend((channel, changed) for changed in (
                    result.replace(b'"revision":8', b'"revision":7'), result.replace(b"desk-1", b"desk-2")))
            elif phase in SELECTION_PHASES:
                cases.extend((channel, changed) for changed in (
                    result.replace(b'"revision":7', b'"revision":6'), result.replace(b"desk-2", b"desk-1")))
            elif renaming:
                cases.extend((channel, changed) for changed in self.wrong_rename_bytes(result))
            else:
                cases.append((channel, result.replace(b'"revision":5', b'"revision":3')))
        if multiline:
            cases.extend(((load, data.replace(rb"\u000a", rb"\n")),
                          (load, data.replace("cafe\u0301".encode(), "café".encode()))))
        for wrong, prior in cases:
            state = Mock(setup_phase=phase, readback={}, remove_bookmark=False, multiline_draft=multiline,
                         thread_rename=renaming, empty_selection=empty_selection, selection_fallback=selection_fallback,
                         selection_switch=selection_switch)
            state.history_response.side_effect = lambda name: b'{"ok":true,"result":' + results[name] + b'}'
            with self.subTest(wrong=wrong), socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                client = SetupListener(reservation, FILES, state, plan, unicode_escapes=unicode_escapes)
                self.addCleanup(client.close)
                start(client)
                for name in ("index.html", SCRIPT):
                    exchange(client, name)
                for channel, request_body in ((save, body), (load, query(load))):
                    if channel == wrong:
                        with self.assertRaisesRegex(ValueError, "unexpected health response"):
                            exchange(client, channel, commit=request_body, result=prior)
                        self.assertFalse(client.complete)
                        break
                    exchange(client, channel, commit=request_body, result=results[channel])
                else:
                    self.assertTrue(client.complete)
                self.assertFalse(state.readback)
                client.close()

    def test_browser_order_setup_and_exact_guest_headers(self):
        first = Event()
        resume = Event()

        def launch(listener):
            start(listener)
            peers = [exchange(listener, "index.html")]
            first.set()
            self.assertTrue(resume.wait(3))
            peers.extend(exchange(listener, name) for name in (FONT, SCRIPT))
            self.assertEqual(len(set(peers)), 3)
            self.assertTrue(listener.complete)
            return {"status": "blocked"}

        with LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch) as server:
            self.assertEqual(request(server, "/" + SCRIPT)[0], 403)
            status, headers, body = request(server, Cookie="ignored", Authorization="ignored")
            self.assertEqual((status, headers["X-From-Guest"], body), (200, "yes", FILES["index.html"]))
            self.assertTrue(first.wait(2))
            self.assertEqual(request(server)[0], 403)
            self.assertEqual(request(server, "/assets/nope-abcdefgh.ttf")[0], 403)
            self.assertEqual(request(server, "/api/events")[0], 403)
            self.assertEqual(setup_request(server, b'{"channel":"user:get","args":[]}')[0], 403)
            with ThreadPoolExecutor(max_workers=2) as pool:
                # Hold one connection in the queue before dispatching another.
                queued = Event()
                enqueue = server.pending.put_nowait

                def queue(item):
                    enqueue(item)
                    queued.set()

                with patch.object(server.pending, "put_nowait", queue):
                    font = pool.submit(request, server, "/" + FONT)
                    self.assertTrue(queued.wait(2))
                    self.assertEqual(request(server, "/" + FONT)[0], 403)
                    script = pool.submit(request, server, "/" + SCRIPT)
                    reply = setup_request(server)
                    self.assertEqual(json.loads(reply[2]), {"ok": True, "result": SETUP})
                    resume.set()
                    for future, name in ((font, FONT), (script, SCRIPT)):
                        status, headers, body = future.result(timeout=3)
                        self.assertEqual((status, headers["X-From-Guest"], body), (200, "yes", FILES[name]))
        row = server.receipt()
        self.assertEqual(row["order"], ["index.html", FONT, SCRIPT])
        self.assertEqual((row["requests"], row["setup_requests"], row["rejected"]), (10, 1, 6))
        self.assertEqual(row["files"], {k: sha256(v).hexdigest() for k, v in FILES.items()})
        self.assertEqual(row["bytes"], len(reply[2]) + sum(map(len, FILES.values())))
        self.assertEqual(server._listener.fileno(), -1)
        with self.assertRaises(ValueError):
            server.__enter__()

    def test_profile_requires_exact_fresh_default_and_a_real_read(self):
        for value in (PROFILE.replace('0}', 'false}'), PROFILE.replace('0}', '0.0}'),
                      PROFILE.replace('"name":""', '"name":"Max"'),
                      PROFILE.replace('0}', '0,"extra":null}'), PROFILE.replace('0}', '0,"updatedAt":0}'),
                      'null', '{}', '[]'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None, profile=value)
        with self.assertRaises(ValueError):
            LiveRenderer(FILES, {"showOnStartup": False}, [SCRIPT, FONT], None, profile=PROFILE)

        def launch(listener):
            start(listener)
            for name in ("index.html", SCRIPT, FONT):
                exchange(listener, name)
            return {"status": "blocked", "user_json_absent": True}

        for enabled in (True, False):
            with LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch, profile=PROFILE) as server:
                for path in ("/", "/" + SCRIPT, "/" + FONT):
                    self.assertEqual(request(server, path)[0], 200)
                reply = setup_request(server)
                self.assertEqual(reply[0], 200)
                for name in SURFACE:
                    self.assertEqual(setup_request(server, query(name))[0], 403)
                for rejected in (b'{"channel":"user:set","args":[]}', b'{"channel":"user:get","args":[1]}',
                                 b'{"channel":"user:get","args":[],"extra":true}',
                                 b'{"channel":"user:get","args":[],"channel":"setup:get"}'):
                    self.assertEqual(setup_request(server, rejected)[0], 403)
                self.assertEqual(setup_request(server, USER_GET, Origin="http://elsewhere")[0], 403)
                if enabled:
                    for _ in range(2):
                        status, headers, body = setup_request(server, USER_GET)
                        self.assertEqual((status, headers.get_content_type()), (200, "application/json"))
                        self.assertEqual(body, b'{"ok":true,"result":' + PROFILE.encode() + b'}')
            if enabled:
                record = server.receipt()
                self.assertEqual((record["profile_requests"], record["setup_requests"], record["rejected"]),
                                 (2, 1, 7))
                self.assertEqual(record["bytes"], sum(map(len, FILES.values())) + len(reply[2]) + 2 * len(body))
                self.assertEqual(record["bridge_sha256"], {"setup:get": sha256(reply[2]).hexdigest(),
                                                           "user:get": sha256(body).hexdigest()})
                server.server["user_json_absent"] = False
            with self.assertRaisesRegex(ValueError, "missing fresh profile evidence"):
                server.receipt()

    def test_guest_handles_both_reads_in_browser_order(self):
        order = ["index.html", "surface:get", SCRIPT, "surface:open-layout", FONT]

        def launch(listener):
            start(listener)
            for name in order:
                exchange(listener, name)
            self.assertTrue(listener.complete)
            return {"user_json_absent": True, "surface_files_absent":
                    ["/state/desktop-surface.json", "/state/lambda-layout.json"]}

        with self.assertRaises(ValueError):
            LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch, lambda_desktop=True)
        with LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch, profile=PROFILE, lambda_desktop=True) as server:
            self.assertEqual(setup_request(server, query("surface:get"))[0], 403)
            self.assertEqual(request(server)[0], 200)
            for data in (query("surface:open-layout"), query("surface:set"), query("surface:save-layout"),
                         b'{"channel":"surface:get","args":[1]}', b'{"channel":"surface:get","args":[],"k":0}'):
                self.assertEqual(setup_request(server, data)[0], 403)
            self.assertEqual(setup_request(server, query("surface:get"), Origin="http://other")[0], 403)
            for name, asset in zip(SURFACE, (SCRIPT, FONT)):
                status, headers, body = setup_request(server, query(name), Cookie="not-forwarded")
                self.assertEqual((status, headers["X-From-Guest"], body), (200, "yes", SURFACE[name]))
                self.assertEqual(setup_request(server, query(name))[0], 403)
                self.assertEqual(request(server, "/" + asset)[0], 200)
            bridge = [setup_request(server)[2], setup_request(server, USER_GET)[2]]
        record = server.receipt()
        self.assertEqual(record["order"], order)
        self.assertEqual(record["rejected"], 9)
        self.assertEqual(set(record["files"]), set(FILES))
        self.assertEqual(record["bytes"], sum(map(len, (*FILES.values(), *SURFACE.values(), *bridge))))
        server.server.pop("surface_files_absent")
        with self.assertRaisesRegex(ValueError, "missing surface evidence"):
            server.receipt()

    def test_layout_commit_and_reopen_use_original_browser_connections(self):
        name = "surface:commit-layout"
        layout = b'{"antimatter.lambda.views":"' + b"x" * 1800 + b'"}'
        body = b'{"channel":"surface:commit-layout","args":[' + layout + b',0]}'
        evidence = {"version": 1, "bytes": len(layout), "sha256": sha256(layout).hexdigest()}

        def launch(listener):
            start(listener)
            exchange(listener, "index.html")
            exchange(listener, "surface:get")
            exchange(listener, "surface:open-layout", restored=restored)
            if not restored:
                exchange(listener, name, commit=body)
            exchange(listener, SCRIPT)
            exchange(listener, FONT)
            return {"layout": evidence, "user_json_absent": True,
                    "surface_files_absent": ["/state/desktop-surface.json", "/state/lambda-layout.json"]}

        for restored in (None, layout):
            with LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch, profile=PROFILE,
                              lambda_layout=True, restored_layout=restored) as server:
                self.assertEqual(request(server)[0], 200)
                self.assertEqual(setup_request(server, body)[0], 403)
                self.assertEqual(setup_request(server, query("surface:get"))[0], 200)
                status, headers, raw = setup_request(server, query("surface:open-layout"))
                self.assertEqual((status, headers["X-From-Guest"]), (200, "yes"))
                self.assertEqual(json.loads(raw)["result"], {"version": int(bool(restored)),
                                                             "values": json.loads(restored or b"{}")})
                for invalid in (query(name), body.replace(b",0]", b",false]"), body.replace(b",0]", b",1]"),
                                body.replace(b"views", b"config"), body.replace(b",0]", b",0,0]"),
                                body.replace(b"xx", b"xxxx"), body.replace(b"args", b"data"),
                                body.replace(layout, b'{"antimatter.lambda.views":{}}')):
                    self.assertEqual(setup_request(server, invalid)[0], 403)
                self.assertEqual(setup_request(server, body, Origin="http://elsewhere")[0], 403)
                if not restored:
                    status, headers, raw = setup_request(server, body)
                    self.assertEqual((status, headers["X-From-Guest"], raw), (200, "yes", b'{"ok":true,"result":1}'))
                self.assertEqual(setup_request(server, body)[0], 403)
                for asset in (SCRIPT, FONT):
                    self.assertEqual(request(server, "/" + asset)[0], 200)
                for data in (query("setup:get"), USER_GET):
                    self.assertEqual(setup_request(server, data)[0], 200)
            self.assertEqual(server.receipt()["order"].count(name), int(not restored))
            server.server["layout"] = dict(evidence, sha256="0"*64)
            with self.assertRaisesRegex(ValueError, "missing live layout evidence"):
                server.receipt()

    def test_reopened_browser_gets_verified_responses_and_cannot_submit_wizard_edits(self):
        layout = b'{"antimatter.lambda.views":"' + b"x" * 1800 + b'"}'
        evidence = {"version": 1, "bytes": len(layout), "sha256": sha256(layout).hexdigest()}
        user = b'{"name":"Ada","updatedAt":123}'
        setup = b'{"completedAt":124,"showOnStartup":false}'
        readback = {k + ":get": b'{"ok":true,"result":' + v + b'}' for k, v in (("user", user), ("setup", setup))}
        preferences = {"user": {"sha256": sha256(user).hexdigest()},
                       "setup": {"sha256": sha256(setup + b"\n").hexdigest()}}

        def launch(listener):
            start(listener)
            for name in ("index.html", SCRIPT, FONT, *SURFACE):
                exchange(listener, name, restored=layout if name == "surface:open-layout" else None)
            return dict(layout=evidence, user_json_absent=False, preferences=preferences,
                        surface_files_absent=["/state/desktop-surface.json", "/state/lambda-layout.json"])

        def renderer(data, history=False):
            return LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch, profile=PROFILE,
                                lambda_layout=True, restored_layout=layout, readback=data, history=history)

        with self.assertRaisesRegex(ValueError, "missing completed profile"):
            renderer({"user:get": readback["user:get"]})
        with renderer(readback) as server:
            for asset in ("", SCRIPT, FONT):
                self.assertEqual(request(server, "/" + asset)[0], 200)
            for channel in SURFACE:
                self.assertEqual(setup_request(server, query(channel))[0], 200)
            for channel, body in readback.items():
                self.assertEqual(setup_request(server, query(channel))[2], body)
            for channel in ("user:set", "setup:complete", "conversations:load", "conversations:save"):
                self.assertEqual(setup_request(server, query(channel))[0], 403)
        self.assertEqual(server.receipt()["bridge_sha256"], {k: sha256(v).hexdigest() for k, v in readback.items()})
        channel = "conversations:load"
        data = {**readback, channel: b'{"ok":true,"result":{"revision":1}}'}
        with self.assertRaises(ValueError):
            renderer(data)
        with self.assertRaises(ValueError):
            renderer(readback, history=True)
        for deliver in (False, True):
            with renderer(data, history=True) as restored:
                for asset in ("", SCRIPT, FONT):
                    self.assertEqual(request(restored, "/" + asset)[0], 200)
                for name in (*SURFACE, *readback):
                    self.assertEqual(setup_request(restored, query(name))[0], 200)
                for body in (query("conversations:save"), query(channel).replace(b"[]", b"[0]"),
                             query(channel).replace(b'"args"', b'"args":[],"args"')):
                    self.assertEqual(setup_request(restored, body)[0], 403)
                if deliver:
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        replies = list(pool.map(lambda _: setup_request(restored, query(channel)), range(2)))
                    self.assertEqual(sorted(row[0] for row in replies), [200, 403])
                    self.assertEqual([row[2] for row in replies if row[0] == 200], [data[channel]])
            restored.server["history"] = dict(value={"revision": 1}, sha256=sha256(b'{"revision":1}').hexdigest())
            if deliver:
                receipt = restored.receipt()
                self.assertEqual(receipt["history_requests"], 1)
                self.assertEqual(receipt["bridge_sha256"][channel], sha256(data[channel]).hexdigest())
                restored.server["history"]["value"]["revision"] = 2
            with self.assertRaisesRegex(ValueError, "WebView history read"):
                restored.receipt()
        preferences["user"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "differs from WebView bridge"):
            server.receipt()

    def test_only_one_unchanged_checkpoint_reaches_the_guest_after_load(self):
        self.check_renderer_checkpoint(2)

    def test_renderer_must_preserve_the_draft_and_both_revisions(self):
        self.check_renderer_checkpoint(3)

    def test_renderer_must_keep_the_draft_cleared_at_store_revision_four(self):
        self.check_renderer_checkpoint(4)

    def test_renderer_must_preserve_the_message_bookmark_and_draft_at_revision_four(self):
        self.check_renderer_checkpoint(4, bookmark=True)

    def test_renderer_rejects_a_bookmark_without_a_revision_four_checkpoint(self):
        with self.assertRaisesRegex(ValueError, "requires a renderer checkpoint"):
            LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None, message_bookmark=True)
        for rev, flag in ((2, True), (3, True), (5, True), (4, 1)):
            with self.subTest(rev=rev, flag=flag), self.assertRaisesRegex(ValueError, "bookmark checkpoint"):
                checkpoint_exchange(revision=rev, message_bookmark=flag)

    def test_renderer_requires_revision_five_even_when_the_draft_equals_revision_three(self):
        self.check_renderer_checkpoint(5)

    def test_checkpoint_can_queue_after_the_last_layout_byte_before_guest_close(self):
        close = LiveListener._close_peer

        class ObservedQueue(Queue):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.queued = Event()

            def put_nowait(self, item):
                super().put_nowait(item)
                if item[0] == "conversations:save":
                    self.queued.set()

        def delay_close(listener):
            if listener.restoring:
                # The client can read the complete response while the
                # guest is still finishing its previous socket turn.
                self.assertTrue(listener.browser.pending.queued.wait(3), "checkpoint did not reach the guest queue")
                self.assertNotIn("surface:open-layout", listener.browser._order)
            return close(listener)

        with patch.object(LiveListener, "_close_peer", delay_close), patch("a2e.probe_live.Queue", ObservedQueue):
            self.check_renderer_checkpoint(4)

    def test_partial_layout_response_cannot_enable_a_checkpoint(self):
        server = LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None)
        server._checkpoint = checkpoint_exchange(revision=4)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            listener = LiveListener(reservation, server, [SCRIPT, FONT])
            listener.restoring = True
            listener.bridge_call = "surface:open-layout"
            listener.index = SURFACE[listener.bridge_call]
            reply = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                     + str(len(listener.index)).encode() + b"\r\n\r\n" + listener.index)
            listener._peer = Mock(spec=socket.socket)

            def short_send(data):
                self.assertTrue(server._lock.locked())
                self.assertFalse(server._layout_sent)
                return len(data) - 1

            listener._peer.send.side_effect = short_send
            with self.assertRaisesRegex(ValueError, "closed during response"):
                listener._send_response(reply)
            self.assertFalse(server._lock.locked())
            self.assertFalse(server._layout_sent)
            listener.close()

    def test_checkpoint_requires_a_known_integer_revision(self):
        for rev in (1, 9, 3.0, 5.0, 6.0, 7.0, 8.0, True, "4", None):
            with self.subTest(revision=rev), self.assertRaisesRegex(ValueError, "unsupported checkpoint"):
                checkpoint_exchange(revision=rev)

    def test_reopened_fresh_draft_requires_the_correct_text_at_revision_five(self):
        for rev, flag in ((3, True), (4, True), (5, 1)):
            with self.assertRaisesRegex(ValueError, "fresh draft checkpoint"):
                checkpoint_exchange(revision=rev, draft_revisions=flag)
        self.check_renderer_checkpoint(5, revised=True)

    def test_multiline_checkpoint_requires_revision_five_and_both_boolean_flags(self):
        for flags in (dict(revision=5), dict(revision=4, message_bookmark=True),
                      dict(revision=4, draft_revisions=True)):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                checkpoint_exchange(**flags, multiline_draft=True)
        for flag in (0, 1, None, "false"):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                revised_draft_request(4, multiline_draft=flag)
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=flag)
            for kwargs in (dict(multiline_draft=flag), dict(draft_revisions=flag)):
                with self.subTest(flags=kwargs), self.assertRaises(ValueError):
                    LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None, **kwargs)
        with self.assertRaisesRegex(ValueError, "multiline draft requires draft revisions"):
            LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None, multiline_draft=True)

    def test_reopened_multiline_checkpoint_requires_unmodified_webview_bytes(self):
        self.check_renderer_checkpoint(5, revised=True, multiline=True)

    def test_rename_requires_the_multiline_profile_and_revision_six(self):
        flags = dict(revision=6, draft_revisions=True, multiline_draft=True, thread_rename=True)
        for change in (dict(revision=5), dict(thread_rename=False), dict(multiline_draft=False),
                       dict(draft_revisions=False), dict(message_bookmark=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                checkpoint_exchange(**(flags | change))
        for flag in (0, 1, "true", None):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "renamed checkpoint"):
                checkpoint_exchange(**dict(flags, thread_rename=flag))
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "thread rename"):
                LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None, thread_rename=flag)
        with self.assertRaisesRegex(ValueError, "thread rename"):
            LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None, draft_revisions=True, thread_rename=True)

    def test_renamed_renderer_accepts_only_the_reopened_revision_six_and_thread_three(self):
        self.check_renderer_checkpoint(6, revised=True, multiline=True, thread_rename=True)

    def test_selection_checkpoint_is_a_current_two_thread_webview_save(self):
        flags = dict(revision=7, draft_revisions=True, multiline_draft=True, thread_rename=True, stale_selection=True)
        for change in (dict(revision=6), dict(stale_selection=False), dict(thread_rename=False),
                       dict(multiline_draft=False), dict(stale_selection=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                checkpoint_exchange(**(flags | change))
        for flag in (True, 1, 0, None):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "selection"):
                LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None, stale_selection=flag)
        self.check_renderer_checkpoint(7, revised=True, multiline=True, thread_rename=True, selection=True)

    def test_fallback_validates_first_choice_and_the_replaced_document_separately(self):
        args = dict(draft_revisions=True, multiline_draft=True, thread_rename=True, stale_selection=True,
                    selection_fallback=True)
        body, reply = checkpoint_exchange(revision=7, **args)
        data = self.stored_document(body)
        initial = data.replace(b'"activeThreadId":"desk-2"', b'"activeThreadId":null')
        after = data.replace(b'"revision":7', b'"revision":8')
        user = b'{"name":"Ada","updatedAt":123}'
        setup = b'{"completedAt":124,"showOnStartup":false}'
        layout = b'{"antimatter.lambda.views":"desk"}'
        readback = {k: b'{"ok":true,"result":' + v + b'}' for k, v in
                    (("setup:get", setup), ("user:get", user), ("conversations:load", initial))}

        def launch(listener):
            start(listener)
            for item in ("index.html", SCRIPT, *SURFACE):
                exchange(listener, item, restored=layout if item == "surface:open-layout" else None)
            exchange(listener, "conversations:save", commit=body, result=reply[len(b'{"ok":true,"result":'):-1])
            return dict(user_json_absent=False,
                        preferences={"user": {"sha256": sha256(user).hexdigest()},
                                     "setup": {"sha256": sha256(setup + b"\n").hexdigest()}},
                        surface_files_absent=["/state/desktop-surface.json", "/state/lambda-layout.json"],
                        layout={"version": 1, "bytes": len(layout), "sha256": sha256(layout).hexdigest()},
                        history={"value": json.loads(after), "sha256": sha256(after).hexdigest()})

        def renderer():
            files = {name: FILES[name] for name in ("index.html", SCRIPT)}
            return LiveRenderer(files, SETUP, [SCRIPT], launch, profile=PROFILE, lambda_layout=True,
                                restored_layout=layout, history=True, checkpoint_revision=7, readback=readback, **args)

        def navigate(server):
            for path in ("/", "/" + SCRIPT):
                self.assertEqual(request(server, path)[0], 200)
            for channel in (*SURFACE, "setup:get", "user:get", "conversations:load"):
                self.assertEqual(setup_request(server, query(channel))[0], 200)

        with self.assertRaisesRegex(ValueError, "first WebView save.*selection fallback"), renderer() as server:
            navigate(server)
            self.assertEqual(setup_request(server, body.replace(b'"activeThreadId":"desk-2"',
                                                                b'"activeThreadId":"desk-1"'))[0], 403)
            self.assertEqual(setup_request(server, body)[0], 403)
        with renderer() as server:
            navigate(server)
            self.assertEqual(setup_request(server, body)[2], reply)
            self.assertEqual(setup_request(server, body)[0], 403)
        self.assertEqual(server.receipt()["checkpoint_requests"], 1)
        for wrong in (initial, data, after.replace(b'pin', b'bin'), after.replace(b"note-2", b"note-1")):
            server.server["history"] = {"value": json.loads(wrong), "sha256": sha256(wrong).hexdigest()}
            with self.assertRaisesRegex(ValueError, "wrong selection after WebView fallback"):
                server.receipt()

    def test_empty_selection_requires_the_first_save_to_keep_the_active_chat(self):
        args = dict(revision=7, draft_revisions=True, multiline_draft=True, thread_rename=True, stale_selection=True)
        body, reply = checkpoint_exchange(**args, empty_selection=True)
        self.assertEqual((len(body), sha256(body).hexdigest()), (500,
                         "a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032"))
        loaded = b'{"ok":true,"result":' + self.stored_document(body) + b'}'
        self.assertEqual((len(loaded), sha256(loaded).hexdigest()), (485,
                         "34b9922cacfe82908c84c6636db29edf21b72f0298db803d01874565b4830c13"))
        user = b'{"name":"Ada","updatedAt":123}'
        setup = b'{"completedAt":124,"showOnStartup":false}'
        layout = b'{"antimatter.lambda.views":"desk"}'
        readback = {k: b'{"ok":true,"result":' + v + b'}' for k, v in
                    (("setup:get", setup), ("user:get", user))}
        name = "conversations:save"

        def launch(listener):
            start(listener)
            for item in ("index.html", SCRIPT, *SURFACE):
                exchange(listener, item, restored=layout if item == "surface:open-layout" else None)
            exchange(listener, name, commit=body, result=reply[len(b'{"ok":true,"result":'):-1])
            return {}

        def renderer(history=loaded):
            return LiveRenderer(FILES, SETUP, [SCRIPT], launch, profile=PROFILE, lambda_layout=True,
                                restored_layout=layout, history=True, checkpoint_revision=7,
                                readback={**readback, "conversations:load": history},
                                draft_revisions=True, multiline_draft=True, thread_rename=True,
                                stale_selection=True, empty_selection=True)

        full = checkpoint_exchange(**args)[0]
        with self.assertRaisesRegex(ValueError, "verified revision 7"):
            renderer(b'{"ok":true,"result":' + self.stored_document(full) + b'}')
        for flag in (True, 1, 0, None):
            with self.assertRaisesRegex(ValueError, "empty selection"):
                LiveRenderer(FILES, SETUP, [SCRIPT], None, empty_selection=flag)

        # The affected renderer dropped desk-2 and submitted only the first
        # chat, with the current store revision and the active draft's keys.
        dropped = checkpoint_exchange(revision=6, draft_revisions=True, multiline_draft=True,
                                      thread_rename=True)[0].replace(b'"revision":6', b'"revision":7')
        self.assertEqual(sha256(dropped).hexdigest(),
                         "8377f0ef5bc976ae9fad4e674742dbde8a7794b4279faefa715d99375018ff42")

        def navigate(server):
            for path in ("/", "/" + SCRIPT):
                self.assertEqual(request(server, path)[0], 200)
            for channel in (*SURFACE, "setup:get", "user:get"):
                self.assertEqual(setup_request(server, query(channel))[0], 200)
            self.assertEqual(setup_request(server, dropped)[0], 403)
            self.assertEqual(setup_request(server, query("conversations:load"))[2], loaded)
            self.assertEqual(setup_request(server, dropped, Origin="http://elsewhere")[0], 403)
            self.assertIsNone(server.checkpoint_error)

        for wrong in (dropped, selection_request("history_select", empty_selection=True),
                      body.replace(b'"activeThreadId":"desk-2"', b'"activeThreadId":"desk-1"')):
            with self.subTest(size=len(wrong)), self.assertRaisesRegex(
                    ValueError, f"first WebView save.*{len(wrong)} bytes received, 500 expected"), renderer() as server:
                navigate(server)
                self.assertEqual(setup_request(server, wrong)[0], 403)
                self.assertEqual(setup_request(server, body)[0], 403)
            self.assertNotIn(name, server._order)

        with renderer() as server:
            navigate(server)
            self.assertEqual(setup_request(server, body)[2], reply)
            self.assertEqual(setup_request(server, dropped)[0], 403)
            self.assertIsNone(server.checkpoint_error)
        self.assertEqual(server._order.count(name), 1)

    def check_renderer_checkpoint(self, revision, *, bookmark=False, revised=False, multiline=False,
                                  thread_rename=False, selection=False):
        name = "conversations:save"
        body, reply = checkpoint_exchange(revision=revision, message_bookmark=bookmark, draft_revisions=revised,
                                          multiline_draft=multiline, thread_rename=thread_rename,
                                          stale_selection=selection)
        size = 400 if multiline else 378 if revised else 516 if bookmark else 369 if revision in (3, 5) else 316
        self.assertEqual((len(body), len(reply)), (556, 159) if selection else (405, 104) if thread_rename else (size, 99))
        if selection:
            self.assertEqual(sha256(body).hexdigest(), "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d")
            self.assertEqual(sha256(reply).hexdigest(), "514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4")
        elif thread_rename:
            self.assertEqual(sha256(body).hexdigest(),
                             "e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f")
            self.assertEqual(sha256(reply).hexdigest(),
                             "782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1")
        elif multiline:
            self.assertEqual(sha256(body).hexdigest(),
                             "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354")
            self.assertEqual(reply, checkpoint_exchange(revision=5, draft_revisions=True)[1])
        elif revised:
            self.assertEqual(sha256(body).hexdigest(), "a23bdf98a853dacd06988356e5a7cba6e2e9458f6a11034f50a381b369b3b55f")
            self.assertEqual(reply, checkpoint_exchange(revision=5)[1])
        elif bookmark:
            self.assertEqual(sha256(body).hexdigest(), "dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191")
            self.assertEqual(sha256(reply).hexdigest(), "8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f")
            self.assertEqual(json.loads(body)["args"][0], dict(json.loads(bookmark_request())["args"][0], revision=4))
        elif revision == 5:
            self.assertEqual(sha256(body).hexdigest(), "5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e")
            self.assertEqual(sha256(reply).hexdigest(), "109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c")
            self.assertEqual(body, checkpoint_exchange(revision=3)[0].replace(b'"revision":3', b'"revision":5'))
        elif revision == 4:
            self.assertEqual(sha256(body).hexdigest(), "b0ad2fea077d6c3167a859e617bab92048e63ff1cca96027768815874232a665")
            self.assertEqual(sha256(reply).hexdigest(), "8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f")
            self.assertEqual(body, clear_request().replace(b'"revision":3', b'"revision":4'))
        elif revision == 3:
            self.assertEqual(sha256(body).hexdigest(), "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3")
            self.assertEqual(sha256(reply).hexdigest(), "d4bda96f2055da1109941c01926d9821b5fc738c99245e4bff4fb02547320858")
        else:
            self.assertEqual(sha256(body).hexdigest(), "912fc2e069e007523be7ad263010ba04f13c15e4ca69ec4eff53171d517eb231")
            self.assertEqual(sha256(reply).hexdigest(), "5def99c07e990a054c68bd2da389a3c0beea65c443bdf20a0385d1c9919afdda")
        data = self.stored_document(body)
        stored = json.loads(data)
        layout = b'{"antimatter.lambda.views":"desk"}'
        user = b'{"name":"Ada","updatedAt":123}'
        setup = b'{"completedAt":124,"showOnStartup":false}'
        readback = {k: b'{"ok":true,"result":' + v + b'}' for k, v in
                    (("setup:get", setup), ("user:get", user), ("conversations:load", data))}
        receipt = json.dumps(json.loads(reply)["result"], ensure_ascii=False, separators=(",", ":")).encode()

        def launch(listener):
            start(listener)
            for item in ("index.html", SCRIPT, *SURFACE):
                exchange(listener, item, restored=layout if item == "surface:open-layout" else None)
            exchange(listener, name, commit=body, result=result)
            # The font may arrive after all three ordered POSTs.
            exchange(listener, FONT)
            return dict(user_json_absent=False,
                        preferences={"user": {"sha256": sha256(user).hexdigest()},
                                     "setup": {"sha256": sha256(setup + b"\n").hexdigest()}},
                        surface_files_absent=["/state/desktop-surface.json", "/state/lambda-layout.json"],
                        layout={"version": 1, "bytes": len(layout), "sha256": sha256(layout).hexdigest()},
                        history={"value": stored, "sha256": sha256(data).hexdigest()})

        def renderer(loaded):
            return LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch, profile=PROFILE, lambda_layout=True,
                                restored_layout=layout, history=True, checkpoint_revision=revision, readback=loaded,
                                message_bookmark=bookmark, draft_revisions=revised, multiline_draft=multiline,
                                thread_rename=thread_rename, stale_selection=selection)

        with self.assertRaisesRegex(ValueError, "requires the verified revision"):
            renderer({**readback, "conversations:load": readback["conversations:load"].replace(b"note-1", b"note-2")})

        if revised:
            other_body, _ = checkpoint_exchange(revision=5, draft_revisions=True,
                                                multiline_draft=thread_rename or not multiline)
            other_load = b'{"ok":true,"result":' + self.stored_document(other_body) + b'}'
            with self.assertRaisesRegex(ValueError, "requires the verified revision"):
                renderer({**readback, "conversations:load": other_load})
        if selection:
            load = readback["conversations:load"]
            self.assertEqual(len(load), 541)
            self.assertEqual(sha256(load).hexdigest(), "7793dd25c37c9e6feb8314978e3d02e426b81b156f74352f7102e9d1f18a14ab")
            with self.assertRaisesRegex(ValueError, "requires the verified revision"):
                renderer({**readback, "conversations:load": load.replace(b"desk-2", b"desk-1")})
        elif thread_rename:
            load = readback["conversations:load"]
            self.assertEqual(len(load), 390)
            self.assertEqual(sha256(load).hexdigest(),
                             "138e536d56b0d992878998561be26b4870e89799598cc91f6755b7ec90f30d01")
            for altered in self.wrong_rename_bytes(load):
                with self.assertRaisesRegex(ValueError, "requires the verified revision"):
                    renderer({**readback, "conversations:load": altered})
        if multiline:
            load = readback["conversations:load"]
            for altered in (load.replace(rb"\u000a", rb"\n"), load.replace(rb"\u000a", rb"\u000A"),
                            load.replace("é".encode(), rb"\u00e9"), load.replace(rb"\\notes", rb"\notes")):
                with self.assertRaisesRegex(ValueError, "requires the verified revision"):
                    renderer({**readback, "conversations:load": altered})

        def navigate(server):
            for path in ("/", "/" + SCRIPT):
                self.assertEqual(request(server, path)[0], 200)
            self.assertEqual(setup_request(server, body)[0], 403)
            for channel in (*SURFACE, "setup:get", "user:get"):
                self.assertEqual(setup_request(server, query(channel))[0], 200)
            self.assertEqual(setup_request(server, body)[0], 403)
            self.assertEqual(setup_request(server, query("conversations:load"))[2], readback["conversations:load"])

        result = receipt
        with renderer(readback) as server:
            navigate(server)
            if revision == 4:
                other, _ = checkpoint_exchange(revision=4, message_bookmark=not bookmark)
                self.assertEqual(setup_request(server, other)[0], 403)
                resurrected = checkpoint_exchange(revision=3)[0].replace(b'"revision":3', b'"revision":4')
                self.assertEqual(setup_request(server, resurrected)[0], 403)
            if bookmark:
                # The first save orders bookmark fields differently from the
                # WebView after loading the canonical stored document.
                reordered = bookmark_request().replace(b'"revision":3', b'"revision":4')
                self.assertEqual(json.loads(reordered), json.loads(body))
                for invalid in (bookmark_request(), reordered, body.replace(b"pin-note-1", b"pin-note-2"),
                                body.replace(b"Ada", b"Eve"), body.replace(b"this draft.", b"that draft.")):
                    self.assertEqual(setup_request(server, invalid)[0], 403)
            if selection:
                for phase in SELECTION_PHASES:
                    self.assertEqual(setup_request(server, selection_request(phase))[0], 403)
                for invalid in (body.replace(b'"activeThreadId":"desk-2"', b'"activeThreadId":"desk-1"'),
                                body.replace(b"note-2", b"note-1"), body.replace(b'"revision":7', b'"revision":6')):
                    self.assertEqual(setup_request(server, invalid)[0], 403)
            elif thread_rename:
                for invalid in (rename_request(), *self.wrong_rename_bytes(body)):
                    self.assertEqual(setup_request(server, invalid)[0], 403)
            if revised:
                for invalid in (checkpoint_exchange(revision=5)[0], other_body, body.replace(b'"attachments":[]', b'"attachments":[1]'),
                                revised_draft_request(4, multiline_draft=multiline)):
                    self.assertEqual(setup_request(server, invalid)[0], 403)
                if multiline:
                    for invalid in (body.replace(rb"\nSave", rb"\u000aSave"), body.replace(rb"\nSave", b"\nSave"),
                                    body.replace("cafe\u0301".encode(), "café".encode()),
                                    body.replace("é".encode(), rb"\u00e9"), body.replace(rb"\\notes", rb"\notes"),
                                    body.replace("📝".encode(), b"\xf0\x9f\x93"), body.replace(rb'\"', b'"')):
                        self.assertEqual(setup_request(server, invalid)[0], 403)
                else:
                    self.assertEqual(setup_request(server, body.replace(b"Fresh edit", b"Older edit"))[0], 403)
            elif revision in (3, 5):
                for invalid in (body.replace(b"this draft.", b"that draft."), body.replace(b'[]}}', b'[1]}}'),
                                body.replace(f'"revision":{revision}'.encode(), b'"revision":2')):
                    self.assertEqual(setup_request(server, invalid)[0], 403)
            for prior in {2, 3, 4, 5} - {revision}:
                self.assertEqual(setup_request(server, checkpoint_exchange(revision=prior)[0])[0], 403)
            thread_revision = b'"revision":3' if thread_rename else b'"revision":2'
            for invalid in (draft_request(), clear_request(),
                            body + b" ", body.replace(b"note-1", b"note-2"), query(name),
                            body.replace(b"Keep this", b"Edit this"), body.replace(thread_revision, b'"revision":1'),
                            body.replace(b',"receipt"', b''), body.replace(b'"args":', b'"args":[],"args":')):
                self.assertEqual(setup_request(server, invalid)[0], 403)
            self.assertEqual(setup_request(server, body, Origin="http://elsewhere")[0], 403)
            with ThreadPoolExecutor(max_workers=2) as pool:
                responses = list(pool.map(lambda _: setup_request(server, body), range(2)))
            self.assertEqual(sorted(row[0] for row in responses), [200, 403])
            accepted, = [row for row in responses if row[0] == 200]
            self.assertEqual((accepted[1]["X-From-Guest"], accepted[2]), ("yes", reply))
            self.assertEqual(setup_request(server, body)[0], 403)
            self.assertEqual(request(server, "/" + FONT)[0], 200)
        record = server.receipt()
        self.assertEqual(record["order"][-2:], [name, FONT])
        self.assertEqual(record["checkpoint_requests"], 1)
        self.assertEqual(record["bridge_sha256"][name], sha256(reply).hexdigest())
        server._bridge_sha256[name] = "0" * 64
        with self.assertRaisesRegex(ValueError, "incorrect WebView checkpoint"):
            server.receipt()

        result = receipt.replace(b"desk-1", b"desk-2")
        with self.assertRaisesRegex(ValueError, "unexpected health response"), renderer(readback) as server:
            navigate(server)
            with self.assertRaises(RemoteDisconnected):
                setup_request(server, body)
        self.assertNotIn(name, server._order)

    def test_wrong_surface_reply_never_reaches_browser(self):
        name = "surface:get"
        good = (b"HTTP/1.1 200 OK\r\nContent-Length: 29\r\nContent-Type: application/json\r\n\r\n" + SURFACE[name])

        def launch(listener):
            start(listener)
            exchange(listener, "index.html")
            exchange(listener, name, bad=bad)

        for bad in (good.replace(b"lambda", b"legacy"), good.replace(b"200", b"401"),
                    good.replace(b"application/json", b"text/plain"), good.replace(b"29", b"30"),
                    good.replace(b"200 OK", b"200 OK\r\nContent-Type: application/json"),
                    good.replace(b"200 OK", b"200 OK\r\nX-Data: " + b"x" * 1024)):
            server = LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch, profile=PROFILE, lambda_desktop=True)
            with self.subTest(header=bad[:72]), self.assertRaises(ValueError), server:
                self.assertEqual(request(server)[0], 200)
                with self.assertRaises(RemoteDisconnected):
                    setup_request(server, query(name))
            self.assertEqual(server._order, ["index.html"])

    def test_bad_guest_response_is_never_replaced_or_forwarded(self):
        def launch(listener):
            start(listener)
            exchange(listener, "index.html", bad=b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\noops")

        server = LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch)
        with self.assertRaisesRegex(ValueError, "unexpected health response"), server:
            with self.assertRaises(RemoteDisconnected):
                request(server)
        self.assertFalse(server._served)
        with self.assertRaises(ValueError):
            server.receipt()

    def test_server_startup_error_and_desktop_abort_release_the_socket(self):
        def wait(listener):
            start(listener)
            listener.exchange("net.wait", 100, 0, b"")

        for launch, message in ((Mock(side_effect=ValueError("startup failure")), "startup failure"),
                                (wait, "desktop failure"), (wait, "next signed request")):
            server = LiveRenderer(FILES, SETUP, [SCRIPT, FONT], launch)
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message), server:
                if message == "desktop failure":
                    raise ValueError("desktop failure")
            self.assertEqual(server._listener.fileno(), -1)
            self.assertTrue(server._task.done())

    def test_timeout_and_abandoned_refusal_count_once(self):
        server = LiveRenderer(FILES, SETUP, [SCRIPT, FONT], None)
        server._host = "127.0.0.1:1"
        for i, problem in enumerate((TimeoutError(), ValueError(), None), 1):
            client = Mock(spec=socket.socket)
            client.sendall.side_effect = BrokenPipeError()
            server._clients.add(client)
            with patch("a2e.probe_renderer._read", side_effect=problem, return_value=None):
                server._serve(client)
            self.assertEqual(server._rejected, i)
            self.assertFalse(server._setup_requests)
            client.close.assert_called_once()
