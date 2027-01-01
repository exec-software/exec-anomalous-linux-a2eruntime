# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Linux HTTP control checks without a release or network access."""

from copy import deepcopy
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_repeat
import repeat_linux as linux


def sample_layout(**changes):
    view = dict(id="generated-λ", name="Desk", lattice=dict(name="Desk"), updatedAt=12345)
    state = dict(version=1, views=[view], activeId=view["id"]) | changes
    inner = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
    return json.dumps({"antimatter.lambda.views": inner}, ensure_ascii=False, separators=(",", ":")).encode()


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

    def test_completion_binds_saved_bytes_and_wall_clock_to_both_http_reads(self):
        state = self.root / "state"
        state.mkdir()
        seed = b'{"assistant":{"name":"Atoma"},"completedAt":null,"showOnStartup":true}\n'
        files = {"user": b'{"about":"","name":"Ada","pronouns":"","updatedAt":110}',
                 "setup": b'{"assistant":{"name":"Atoma"},"completedAt":120,"showOnStartup":false}\n'}
        records = {}
        for kind, data in files.items():
            path = state / (kind + ".json")
            path.touch(mode=0o600)
            path.write_bytes(data)
            records[kind] = linux._preference(self.root, kind)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                linux._preference(self.root, kind)
            path.chmod(0o600)
            for wrong in (data.rstrip() + (b"\n" if kind == "user" else b""), data + b" ", b"x" * 769):
                path.write_bytes(wrong)
                with self.assertRaises(ValueError):
                    linux._preference(self.root, kind)
            path.write_bytes(data)
        check_repeat.check_preferences(records, seed)
        guest = deepcopy(records)
        for kind, stamp in (("user", "updatedAt"), ("setup", "completedAt")):
            guest[kind]["value"][stamp] += 200
            guest[kind]["sha256"] = sha256(files[kind].replace(b":1", b":3")).hexdigest()
            for key in records[kind]:
                bad = deepcopy(records)
                bad[kind][key] = None
                with self.subTest(kind=kind, key=key), self.assertRaises(ValueError):
                    check_repeat.check_preferences(bad, seed)
        check_repeat.check_preferences(guest, seed)
        clock = self.enterContext(patch.object(linux.time, "time_ns"))
        for step, channels in linux.COMPLETION.items():
            for channel in channels:
                kind = channel.split(":")[0]
                body = b'{"ok":true,"result":' + files[kind].rstrip() + b'}'
                head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(body)).encode() + b"\r\n\r\n")
                self.client.recv.side_effect = [head, body, b""]
                clock.side_effect = [(100 if step == "setup_save" else 130) * 10**6, 140 * 10**6]
                row = linux._preference_exchange(self.root, 45678, channel)
                sent = self.client.sendall.call_args.args[0]
                args = b'[{"name":"Ada"}]' if channel == "user:set" else b'[]'
                self.assertTrue(sent.endswith(b'{"channel":"' + channel.encode() + b'","args":' + args + b'}'))
                translated = check_repeat.timed_response(row, channel, records, guest)
                self.assertEqual(translated["response_sha256"], sha256(head + body.replace(b":1", b":3")).hexdigest())
                self.assertEqual(row["response_sha256"], sha256(head + body).hexdigest())
                for change in (dict(header=row["header"].replace("json", "text")), dict(value={}),
                               dict(body_sha256="wrong"), dict(response_sha256="wrong"), dict(end_ms=109),
                               dict(start_ms=121 if step == "setup_save" else 109)):
                    with self.subTest(change=change, channel=channel), self.assertRaises(ValueError):
                        check_repeat.timed_response(row | change, channel, records, guest)
                bad = deepcopy(guest)
                bad[kind]["value"]["extra"] = 1
                with self.assertRaises(ValueError):
                    check_repeat.timed_response(row, channel, records, bad)

    def test_conversation_checkpoint_binds_the_linux_save_and_load_to_one_private_file(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        lock = path.parent / "dimension-settings/settings.lock"
        lock.parent.mkdir()
        server = path.parent / ".server.lock"
        for item in (server, lock):
            item.touch(mode=0o600)
            with self.assertRaises(ValueError):
                linux._history_locks(self.root, os.getpid())
            handle = self.enterContext(item.open("rb"))
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(ValueError):
            linux._history_locks(self.root, os.getppid())
        saved = (b'{"activeThreadId":"desk-1","drafts":{},"pinned":[],"revision":1,"threads":['
                 b'{"createdAt":1700000000000,"id":"desk-1","messages":[],"pinnedAt":1700000000001,'
                 b'"revision":1,"title":"A2E notebook"}],"version":1}')
        empty = b'{"activeThreadId":null,"drafts":{},"pinned":[],"revision":0,"threads":[],"version":1}'
        post = (b'{"channel":"conversations:save","args":[{"revision":0,"threads":[{"id":"desk-1",'
                b'"title":"A2E notebook","messages":[],"createdAt":1700000000000,"pinnedAt":1700000000001}],'
                b'"activeThreadId":"desk-1","pinned":[],"drafts":{}}]}')
        load = b'{"channel":"conversations:load","args":[]}'

        def exchange(payload, data, *, fresh=False, publish=False, touch=False):
            body = b'{"ok":true,"result":' + data + b'}'
            head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode() + b"\r\n\r\n")

            def respond():
                if publish:
                    path.touch(mode=0o600)
                    path.write_bytes(saved)
                if touch:
                    os.utime(path, ns=(1, 1))
                yield head + body
                yield b""

            self.client.recv.side_effect = respond()
            row = linux._history_exchange(self.root, 45678, json.loads(payload)["channel"], os.getpid(), fresh=fresh)
            self.assertEqual(self.client.sendall.call_args.args[0].split(b"\r\n\r\n")[1], payload)
            self.assertEqual(row["body_sha256"], sha256(body).hexdigest())
            self.assertEqual(row["value"], json.loads(data))
            return row

        exchange(load, empty, fresh=True)
        with self.assertRaises(ValueError):
            exchange(load, empty, fresh=True, publish=True)
        path.unlink()
        written = exchange(post, saved, publish=True)
        self.assertEqual(written["response_sha256"], exchange(load, saved)["response_sha256"])
        record = linux._history(self.root)
        check_repeat.check_history(record)
        for field in record:
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_repeat.check_history(record | {field: None})
        for payload, data, options in ((post, saved, {}), (load, empty, dict(fresh=True)), (load, empty, {}),
                                       (load, saved + b" ", {}), (load, saved, dict(touch=True))):
            with self.subTest(payload=payload, data=data, options=options), self.assertRaises(ValueError):
                exchange(payload, data, **options)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            linux._history(self.root)
        path.chmod(0o600)
        link = path.with_suffix(".other")
        link.hardlink_to(path)
        with self.assertRaises(ValueError):
            linux._history(self.root)
        link.unlink()
        for wrong in (empty, saved + b"\n", saved.replace(b'"revision":1', b'"revision":true'), b"x" * 769):
            path.write_bytes(wrong)
            with self.assertRaises(ValueError):
                linux._history(self.root)
        path.rename(link)
        path.symlink_to(link)
        with self.assertRaises(ValueError):
            linux._history(self.root)

    def test_conversation_edit_replaces_once_and_stale_save_cannot_republish(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        path.write_bytes(linux.preference_bytes(linux.SAVED_HISTORY))
        expected = linux.preference_bytes(linux.EDITED_HISTORY)
        self.assertEqual(sha256(expected).hexdigest(),
                         "5fc159b3c629afbab11a3b1cffeeaccec473d56c28eddcbea5de7b242f3bf7db")
        body = linux.preference_body(linux.EDITED_HISTORY)
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))

        def exchange(stale, *, replace):
            def publish(port, target, request, limit):
                self.assertEqual((port, target, limit), (45678, "/api/bridge", 1024))
                content = "Replace this with a stale note." if stale else "Keep this note after restart."
                self.assertTrue(request.endswith(
                    b'{"channel":"conversations:save","args":[{"revision":1,"threads":[{"id":"desk-1",'
                    b'"title":"A2E notebook","messages":[{"id":"note-1","role":"user","content":"'
                    + content.encode() + b'"}],"createdAt":1700000000000,"pinnedAt":1700000000001,"revision":1}]}]}'))
                if replace:
                    fresh = path.with_suffix(".new")
                    fresh.touch(mode=0o600)
                    fresh.write_bytes(expected)
                    fresh.replace(path)
                return 45679, {b"content-type": [b"application/json"]}, body, b"headers" + body

            with patch.object(linux, "_request", side_effect=publish):
                return linux._history_exchange(self.root, 45678, "conversations:save", os.getpid(),
                                               edited=True, stale=stale)

        with self.assertRaises(ValueError):
            exchange(True, replace=False)
        success = exchange(False, replace=True)
        rejected = exchange(True, replace=False)
        self.assertEqual(success["response_sha256"], rejected["response_sha256"])
        self.assertNotEqual(success["request_sha256"], rejected["request_sha256"])
        record = linux._history(self.root, edited=True)
        check_repeat.check_history(record, edited=True)
        with self.assertRaises(ValueError):
            check_repeat.check_history(record)
        with self.assertRaises(ValueError):
            exchange(False, replace=True)
        with self.assertRaisesRegex(ValueError, "stale save changed"):
            exchange(True, replace=True)  # Even identical bytes in another inode are a second publication.

    def test_renderer_checkpoint_uses_the_compact_reply_and_never_rewrites_the_file(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        data = linux.preference_bytes(linux.EDITED_HISTORY)
        path.write_bytes(data)
        locks = self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))
        expected = linux.CHECKPOINT_REPLY

        def exchange(reply=expected, *, mutate=None):
            def respond(port, route, request, limit):
                self.assertEqual((port, route, limit), (45678, "/api/bridge", 1024))
                post = request.partition(b"\r\n\r\n")[2]
                self.assertEqual(len(post), 316)
                self.assertEqual(sha256(post).hexdigest(),
                                 "912fc2e069e007523be7ad263010ba04f13c15e4ca69ec4eff53171d517eb231")
                if mutate:
                    mutate()
                return 45679, {b"content-type": [b"application/json"]}, reply, b"headers" + reply

            with patch.object(linux, "_request", side_effect=respond):
                return linux._renderer_checkpoint(self.root, 45678, os.getpid())

        result = exchange()
        self.assertEqual((result["channel"], result["body_bytes"]), ("conversations:save", 99))
        self.assertEqual(result["value"], dict(revision=2, threads=[dict(id="desk-1", revision=2, title="A2E notebook")]))
        for wrong in (linux.preference_body(linux.EDITED_HISTORY), expected + b" ", expected.replace(b":2", b":1")):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                exchange(wrong)

        def republish():
            replacement = path.with_suffix(".new")
            replacement.touch(mode=0o600)
            replacement.write_bytes(data)
            replacement.replace(path)

        for mutate in (republish, lambda: os.utime(path, ns=(1, 1))):
            with self.assertRaises(ValueError):
                exchange(mutate=mutate)
        locks.side_effect = [[(1, 2), (1, 3)], [(1, 2), (1, 4)]]
        with self.assertRaises(ValueError):
            exchange()

    def test_draft_save_replaces_the_note_once_and_browser_checkpoint_preserves_it(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        path.write_bytes(linux.preference_bytes(linux.EDITED_HISTORY))
        os.utime(path, ns=(1, 1))
        data = linux.preference_bytes(linux.DRAFT_HISTORY)
        self.assertEqual(sha256(data).hexdigest(), "5d38f513a48caf3e30b0d5c64cfa65ac81690493f165bd03e9fc4b7c20f81293")
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))

        def exchange(*, publish=False, replace=False, reply=linux.DRAFT_REPLY):
            def respond(port, route, request, limit):
                self.assertEqual((port, route, limit), (45678, "/api/bridge", 1024))
                body = request.partition(b"\r\n\r\n")[2]
                expected = ("0a21facf16f14157f0fc369bb95ee5e0384792fb8750740f0bcb6bc4abfb517c" if publish else
                            "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3")
                self.assertEqual((len(body), sha256(body).hexdigest()), (369, expected))
                if replace:
                    staged = path.with_suffix(".new")
                    staged.touch(mode=0o600)
                    staged.write_bytes(data)
                    staged.replace(path)
                return 45679, {b"content-type": [b"application/json"]}, reply, b"headers" + reply

            with patch.object(linux, "_request", side_effect=respond):
                return linux._compact_save(self.root, 45678, os.getpid(), draft=True, publish=publish)

        with self.assertRaises(ValueError):
            exchange(publish=True)
        scripted = exchange(publish=True, replace=True)
        restored = exchange()
        self.assertEqual(scripted["response_sha256"], restored["response_sha256"])
        self.assertNotEqual(scripted["request_sha256"], restored["request_sha256"])
        self.assertEqual(restored["value"], dict(revision=3, threads=[dict(id="desk-1", revision=2,
                                                                          title="A2E notebook")]))
        record = linux._history(self.root, draft=True)
        check_repeat.check_history(record, draft=True)
        with self.assertRaises(ValueError):
            check_repeat.check_history(record, edited=True)
        for reply in (linux.CHECKPOINT_REPLY, linux.DRAFT_REPLY.replace(b":2", b":3"), linux.preference_body(record["value"])):
            with self.assertRaises(ValueError):
                exchange(reply=reply)
        with self.assertRaises(ValueError):
            exchange(replace=True)

    def test_clear_replays_the_same_post_twice_then_checkpoints_at_revision_four(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        path.write_bytes(linux.preference_bytes(linux.DRAFT_HISTORY))
        os.utime(path, ns=(1, 1))
        data = linux.preference_bytes(linux.CLEARED_HISTORY)
        self.assertEqual(sha256(data).hexdigest(), "0703cde2cfc5cd7d71f8d5119feaf91bff83f8d9811b1180c0a198363005573b")
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))

        def exchange(*, publish=False, duplicate=False, replace=False, reply=linux.CLEAR_REPLY):
            def respond(port, route, request, limit):
                self.assertEqual((port, route, limit), (45678, "/api/bridge", 1024))
                body = request.partition(b"\r\n\r\n")[2]
                expected = ("433af46d5b81463779464de9d4c9f82762a1d347ff3089b9e2c831ba04336a9f" if publish or duplicate
                            else "b0ad2fea077d6c3167a859e617bab92048e63ff1cca96027768815874232a665")
                self.assertEqual((len(body), sha256(body).hexdigest()), (316, expected))
                if replace:
                    staged = path.with_suffix(".new")
                    staged.touch(mode=0o600)
                    staged.write_bytes(data)
                    staged.replace(path)
                return 45679, {b"content-type": [b"application/json"]}, reply, b"headers" + reply

            with patch.object(linux, "_request", side_effect=respond):
                return linux._compact_save(self.root, 45678, os.getpid(), draft=True, cleared=True,
                                           publish=publish, duplicate=duplicate)

        with self.assertRaises(ValueError):
            exchange(duplicate=True)
        with self.assertRaises(ValueError):
            exchange(publish=True)
        first = exchange(publish=True, replace=True)
        self.assertEqual(exchange(duplicate=True), first)
        checkpoint = exchange()
        self.assertNotEqual(checkpoint["request_sha256"], first["request_sha256"])
        self.assertEqual(first["body_sha256"], "8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f")
        self.assertEqual(checkpoint["body_sha256"], first["body_sha256"])
        record = linux._history(self.root, cleared=True)
        check_repeat.check_history(record, cleared=True)
        for wrong in (linux.DRAFT_REPLY, linux.CLEAR_REPLY.replace(b":2", b":4"), linux.preference_body(record["value"])):
            with self.assertRaises(ValueError):
                exchange(duplicate=True, reply=wrong)
        with self.assertRaises(ValueError):
            exchange(duplicate=True, replace=True)
        with self.assertRaises(ValueError):
            exchange(replace=True)

    def test_known_bug_replays_old_draft_against_cleared_file_then_checkpoints_revision_five(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        path.write_bytes(linux.preference_bytes(linux.CLEARED_HISTORY))
        os.utime(path, ns=(1, 1))
        data = linux.preference_bytes(linux.STALE_HISTORY)
        self.assertEqual(sha256(data).hexdigest(), "eaedb5d3c649e5f18deed3804301cabf81b77a69d841dcc363d3439a326846ed")
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))

        def exchange(*, publish=False, replace=False, reply=linux.STALE_REPLY):
            def respond(port, route, request, limit):
                self.assertEqual((port, route, limit), (45678, "/api/bridge", 1024))
                body = request.partition(b"\r\n\r\n")[2]
                expected = ("ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3" if publish else
                            "5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e")
                self.assertEqual((len(body), sha256(body).hexdigest()), (369, expected))
                if replace:
                    staged = path.with_suffix(".new")
                    staged.touch(mode=0o600)
                    staged.write_bytes(data)
                    staged.replace(path)
                return 45679, {b"content-type": [b"application/json"]}, reply, b"headers" + reply

            with patch.object(linux, "_request", side_effect=respond):
                return linux._compact_save(self.root, 45678, os.getpid(), draft=True, cleared=True,
                                           stale_draft=True, publish=publish)

        with self.assertRaises(ValueError):
            exchange(publish=True)
        replay = exchange(publish=True, replace=True)
        checkpoint = exchange()
        self.assertNotEqual(checkpoint["request_sha256"], replay["request_sha256"])
        self.assertEqual(replay["body_sha256"], "109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c")
        self.assertEqual(checkpoint["body_sha256"], replay["body_sha256"])
        record = linux._history(self.root, stale_draft=True)
        check_repeat.check_history(record, stale_draft=True)
        with self.assertRaises(ValueError):
            check_repeat.check_history(record, draft=True)
        for wrong in (linux.DRAFT_REPLY, linux.CLEAR_REPLY, linux.STALE_REPLY.replace(b":2", b":5"),
                      linux.preference_body(record["value"])):
            with self.assertRaises(ValueError):
                exchange(reply=wrong)
        with self.assertRaises(ValueError):
            exchange(publish=True, replace=True)
        with self.assertRaises(ValueError):
            exchange(replace=True)

    def test_preserve_clear_replays_the_old_payload_without_rewriting_even_identical_bytes(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        data = linux.preference_bytes(linux.CLEARED_HISTORY)
        path.write_bytes(data)
        os.utime(path, ns=(1_000_000, 1_000_000))
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))

        def exchange(*, change=None, reply=linux.CLEAR_REPLY, **flags):
            def respond(port, route, request, limit):
                self.assertEqual((port, route, limit), (45678, "/api/bridge", 1024))
                self.assertEqual(request.partition(b"\r\n\r\n")[2], linux.DRAFT_CHECKPOINT_PAYLOAD)
                if change:
                    change()
                return 45679, {b"content-type": [b"application/json"]}, reply, b"headers" + reply

            with patch.object(linux, "_request", side_effect=respond):
                return linux._compact_save(self.root, 45678, os.getpid(), draft=True, cleared=True,
                                           preserve_clear=True, publish=False, **flags)

        before = linux._snapshot(path)
        replay = exchange()
        self.assertEqual(linux._snapshot(path), before)
        self.assertEqual(replay["body_sha256"], "8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f")
        self.assertEqual(replay["value"], dict(revision=4, threads=[dict(id="desk-1", revision=2, title="A2E notebook")]))
        check_repeat.check_history(linux._history(self.root, cleared=True), stale_draft=True, preserve_clear=True)
        for reply in (linux.STALE_REPLY, linux.DRAFT_REPLY, linux.preference_body(linux.CLEARED_HISTORY)):
            with self.assertRaises(ValueError):
                exchange(reply=reply)
        with self.assertRaises(ValueError):
            exchange(duplicate=True)
        with self.assertRaises(ValueError):
            exchange(change=lambda: path.write_bytes(data))
        staged = path.with_suffix(".new")
        staged.touch(mode=0o600)
        staged.write_bytes(data)
        stamp = path.lstat().st_mtime_ns
        os.utime(staged, ns=(stamp, stamp))
        with self.assertRaises(ValueError):
            exchange(change=lambda: staged.replace(path))
        with self.assertRaises(ValueError):
            exchange(change=lambda: path.write_bytes(linux.preference_bytes(linux.STALE_HISTORY)))

    def _check_bookmark_exchange(self, data, payloads, *, removing, receipt):
        before_edit = linux.BOOKMARK_HISTORY if removing else linux.DRAFT_HISTORY
        expected = linux.UNPIN_REPLY if removing else linux.CLEAR_REPLY
        state = dict(message_bookmark=True, remove_bookmark=removing)
        wrong_state = dict(message_bookmark=True) if removing else dict(cleared=True)
        wrong_file = dict(linux.BOOKMARK_HISTORY, revision=6) if removing else linux.STALE_HISTORY
        wrong_replies = ((linux.CLEAR_REPLY, expected.replace(b'"revision":5', b'"revision":6')) if removing
                         else (linux.DRAFT_REPLY, linux.STALE_REPLY))
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        path.write_bytes(linux.preference_bytes(before_edit))
        os.utime(path, ns=(1, 1))
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))

        def replace():
            staged = path.with_suffix(".new")
            staged.touch(mode=0o600)
            staged.write_bytes(data)
            staged.replace(path)

        def exchange(operation, change=None, reply=expected):
            def respond(port, route, request, limit):
                self.assertEqual((port, route, limit), (45678, "/api/bridge", 1024))
                body = request.partition(b"\r\n\r\n")[2]
                self.assertEqual((len(body), sha256(body).hexdigest()), payloads[operation])
                if change:
                    change()
                return 45679, {b"content-type": [b"application/json"]}, reply, b"headers" + reply

            with patch.object(linux, "_request", side_effect=respond):
                if operation == "checkpoint":
                    return linux._renderer_checkpoint(self.root, 45678, os.getpid(), draft=True, **state)
                save = linux._unpin_save if removing else linux._bookmark_save
                return save(self.root, 45678, os.getpid(), operation)

        with self.assertRaises(ValueError):
            exchange("publish")
        published = exchange("publish", replace)
        self.assertEqual(published["body_sha256"], receipt)
        before = linux._snapshot(path)
        for operation in ("replay", "replay", "checkpoint"):
            self.assertEqual(exchange(operation)["response_sha256"], published["response_sha256"])
            self.assertEqual(linux._snapshot(path), before)
        record = linux._history(self.root, **state)
        check_repeat.check_history(record, **state)
        with self.assertRaises(ValueError):
            check_repeat.check_history(record, **wrong_state)
        for reply in (*wrong_replies, linux.preference_body(record["value"])):
            with self.assertRaises(ValueError):
                exchange("replay", reply=reply)
        for operation in ("replay", "checkpoint"):
            with self.assertRaises(ValueError):
                exchange(operation, replace)
        with self.assertRaises(ValueError):
            exchange("replay", lambda: path.write_bytes(linux.preference_bytes(wrong_file)))

    def test_message_bookmark_is_the_only_change_and_replay_keeps_the_same_file(self):
        data = linux.preference_bytes(linux.BOOKMARK_HISTORY)
        self.assertEqual(len(data), 476)
        self.assertEqual(sha256(data).hexdigest(), "c077ca9f3ed3137209be015de8fd92fc1c97e18a30231ffa782bc7e582820e5e")
        payloads = {
            "publish": (516, "9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6"),
            "replay": (369, "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3"),
            "checkpoint": (516, "dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191"),
        }
        self._check_bookmark_exchange(data, payloads, removing=False,
                                      receipt="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f")

    def test_unpin_replays_the_old_webview_request_without_restoring_the_bookmark(self):
        data = linux.preference_bytes(linux.UNPIN_HISTORY)
        self.assertEqual(linux.UNPIN_HISTORY, dict(linux.BOOKMARK_HISTORY, pinned=[], revision=5))
        self.assertEqual(len(data), 329)
        self.assertEqual(sha256(data).hexdigest(), "eaedb5d3c649e5f18deed3804301cabf81b77a69d841dcc363d3439a326846ed")
        payloads = {
            "publish": (369, "0f6380f18550dfe150631d9fa81bbbef3503bc2b35b8a7b576b2c9a809cd5b57"),
            "replay": (516, "dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191"),
            "checkpoint": (369, "5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e"),
        }
        self._check_bookmark_exchange(data, payloads, removing=True,
                                      receipt="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c")

    def test_bookmark_workers_publish_a_draft_then_pin_once_and_replay_twice(self):
        # Exercise the worker dispatch without launching a server for each step.
        calls = []

        def save(root, port, pid, payload, *, publish, prior, current):
            calls.append((payload, publish, linux.history_value(edited=True, **prior),
                          linux.history_value(edited=True, **current)))

        with patch.object(linux, "_save_receipt", side_effect=save), patch.object(
                linux, "_history_exchange", autospec=True) as read:
            for phase in ("history_draft", "history_bookmark", "history_stale", "history_read"):
                turns = linux._history_turns(self.root, 45678, os.getpid(), phase, edited=True, draft=True,
                                             message_bookmark=phase != "history_draft", cleared=False,
                                             stale_draft=False, preserve_clear=False)
                self.assertEqual(len(turns), len(linux.BOOKMARK_PHASES[phase]))
            self.assertEqual([entry.kwargs["message_bookmark"] for entry in read.call_args_list], [False, True, True])
            self.assertTrue(all(entry.args[2] == "conversations:load" for entry in read.call_args_list))
        self.assertEqual(calls, [
            (linux.DRAFT_PAYLOAD, True, linux.EDITED_HISTORY, linux.DRAFT_HISTORY),
            (linux.BOOKMARK_PAYLOAD, True, linux.DRAFT_HISTORY, linux.BOOKMARK_HISTORY),
            (linux.STALE_PAYLOAD, False, linux.BOOKMARK_HISTORY, linux.BOOKMARK_HISTORY),
            (linux.STALE_PAYLOAD, False, linux.BOOKMARK_HISTORY, linux.BOOKMARK_HISTORY),
        ])

    def test_message_bookmark_excludes_all_clear_scenarios(self):
        self.assertEqual(list(linux.BOOKMARK_PHASES), ["history_save", "history_edit", "history_draft",
                                                       "history_bookmark", "history_stale", "history_read"])
        self.assertEqual(list(linux.UNPIN_PHASES), ["history_save", "history_edit", "history_draft", "history_bookmark",
                                                    "history_unpin", "history_stale", "history_read"])
        for mode in ("message_bookmark", "remove_bookmark"):
            for option in ("clear_draft", "stale_draft", "preserve_clear"):
                with self.subTest(mode=mode, option=option):
                    with self.assertRaisesRegex(ValueError, "different conversation histories"):
                        linux.check_linux(self.root, **{mode: True, option: True})

    def test_unpin_workers_load_the_pin_then_remove_it_once_and_replay_twice(self):
        calls = []

        def save(root, port, pid, payload, *, publish, prior, current):
            calls.append((payload, publish, linux.history_value(edited=True, **prior),
                          linux.history_value(edited=True, **current)))

        def read(root, port, channel, pid, *, fresh, stale, **state):
            self.assertFalse(fresh or stale)
            calls.append((channel, linux.history_value(**state)))

        with patch.object(linux, "_save_receipt", side_effect=save), patch.object(
                linux, "_history_exchange", side_effect=read):
            for phase in ("history_bookmark", "history_unpin", "history_stale", "history_read"):
                turns = linux._history_turns(self.root, 45678, os.getpid(), phase, edited=True, draft=True,
                                             message_bookmark=True, remove_bookmark=True, cleared=False,
                                             stale_draft=False, preserve_clear=False)
                self.assertEqual(len(turns), len(linux.UNPIN_PHASES[phase]))
        self.assertEqual(calls, [
            (linux.BOOKMARK_PAYLOAD, True, linux.DRAFT_HISTORY, linux.BOOKMARK_HISTORY),
            ("conversations:load", linux.BOOKMARK_HISTORY),
            (linux.UNPIN_PAYLOAD, True, linux.BOOKMARK_HISTORY, linux.UNPIN_HISTORY),
            (linux.BOOKMARK_CHECKPOINT_PAYLOAD, False, linux.UNPIN_HISTORY, linux.UNPIN_HISTORY),
            (linux.BOOKMARK_CHECKPOINT_PAYLOAD, False, linux.UNPIN_HISTORY, linux.UNPIN_HISTORY),
            ("conversations:load", linux.UNPIN_HISTORY),
            ("conversations:load", linux.UNPIN_HISTORY),
        ])

    def test_draft_revisions_require_a_distinct_history(self):
        self.assertEqual(list(linux.REVISIONS_PHASES), [
            "history_save", "history_edit", "history_draft", "history_newer", "history_stale",
            "history_fresh", "history_read",
        ])
        for mode in ("clear_draft", "stale_draft", "preserve_clear", "message_bookmark", "remove_bookmark"):
            for flag in ("draft_revisions", "multiline_draft", "unicode_escapes", "thread_rename",
                         "stale_rename", "stale_selection", "empty_selection", "selection_fallback",
                         "selection_switch"):
                with self.subTest(mode=mode, flag=flag):
                    with self.assertRaisesRegex(ValueError, "different conversation histories"):
                        linux.check_linux(self.root, **{flag: True, mode: True})
        with self.assertRaisesRegex(ValueError, "boolean multiline"):
            linux.check_linux(self.root, multiline_draft=1)
        with self.assertRaisesRegex(ValueError, "boolean Unicode"):
            linux.check_linux(self.root, unicode_escapes=1)
        with self.assertRaisesRegex(ValueError, "boolean thread rename"):
            linux.check_linux(self.root, thread_rename=1)
        with self.assertRaisesRegex(ValueError, "boolean stale rename"):
            linux.check_linux(self.root, stale_rename=1)
        with self.assertRaisesRegex(ValueError, "boolean stale selection"):
            linux.check_linux(self.root, stale_selection=1)
        for flag in (0, 1, None, "true"):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "boolean empty selection"):
                linux.check_linux(self.root, empty_selection=flag)
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "boolean selection fallback"):
                linux.check_linux(self.root, selection_fallback=flag)
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "boolean selection switch"):
                linux.check_linux(self.root, selection_switch=flag)
        for mode in ("selection_fallback", "empty_selection"):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "saved active ID"):
                linux.check_linux(self.root, selection_switch=True, **{mode: True})
        with self.assertRaisesRegex(ValueError, "populated threads"):
            linux.check_linux(self.root, empty_selection=True, selection_fallback=True)
        with self.assertRaisesRegex(ValueError, "boolean stale selection"):
            linux.check_linux(self.root, stale_selection=1, empty_selection=True)

    def test_multiline_draft_keeps_utf8_and_distinguishes_browser_and_stored_lf(self):
        data = linux.preference_bytes(linux.MULTILINE_HISTORY)
        self.assertEqual((len(data), sha256(data).hexdigest()),
                         (364, "98e6109f1559f14e313a2068015061beb1a5069f95188fae1d944a04612f65df"))
        self.assertEqual(sha256(linux.preference_body(linux.MULTILINE_HISTORY)).hexdigest(),
                         "0353c87b760a514e248a800eabce5b18064cd393ec0d0b34e09a49035d3528ca")
        self.assertIn(rb'\u000aSave \"cafe' + b"\xcc\x81" + rb'\" in C:\\notes', data)
        for revision, request, digest in (
                (4, linux.MULTILINE_PAYLOAD, "53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930"),
                (5, linux.MULTILINE_CHECKPOINT_PAYLOAD,
                 "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354")):
            self.assertEqual((len(request), len(request.decode()), sha256(request).hexdigest()), (400, 391, digest))
            expected = 'Caf\u00e9 東京 📝'.encode() + rb'\nSave \"cafe' + b"\xcc\x81" + rb'\" in C:\\notes'
            self.assertIn(expected, request)
            patch, mode = json.loads(request)["args"]
            self.assertEqual((patch["revision"], mode), (revision, "receipt"))
            self.assertEqual(dict(patch, version=1, revision=5), json.loads(data))
            headers, wire = linux._post(45678, linux.CHECKPOINT, [patch, mode]).split(b"\r\n\r\n")
            self.assertIn(b"Content-Length: 400\r\n", headers)
            self.assertEqual(wire, request)
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        short = data.replace(rb"\u000a", rb"\n")
        self.assertEqual(json.loads(short), json.loads(data))
        for wrong in (short, data.replace(rb"\u000a", rb"\u000A"), data.replace(b"e\xcc\x81", b"\xc3\xa9"),
                      data.replace(rb"C:\\notes", rb"C:\u000aotes"), linux.preference_bytes(linux.FRESH_HISTORY)):
            path.write_bytes(wrong)
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "conversation bytes"):
                linux._history(self.root, multiline_draft=True)

    def test_draft_revisions_accept_two_edits_without_writing_during_the_old_saves_or_checkpoint(self):
        self.check_revision_saves(multiline=False)

    def test_multiline_edit_survives_replay_readback_and_final_checkpoint(self):
        self.check_revision_saves(multiline=True)

    def test_unicode_escapes_change_only_the_fresh_edit_before_webview_reopens(self):
        request = linux.UNICODE_ESCAPES_PAYLOAD
        self.assertEqual((len(request), sha256(request).hexdigest()),
                         (422, "0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192"))
        self.assertTrue(request.isascii())
        self.assertIn(rb'Caf\u00e9 \u6771\u4eac \ud83d\udcdd\nSave \"cafe\u0301\" in C:\\notes', request)
        self.assertEqual(json.loads(request), json.loads(linux.MULTILINE_PAYLOAD))
        self.check_revision_saves(unicode_escapes=True)

    def test_rename_changes_only_the_title_and_revisions_then_reopens_read_only(self):
        self.assertEqual(list(linux.RENAME_PHASES),
                         [*list(linux.REVISIONS_PHASES)[:-1], "history_rename", "history_read"])
        self.assertEqual(linux.RENAME_PHASES["history_rename"], [linux.CHECKPOINT, "conversations:load"])
        self.assertEqual(linux.RENAME_PAYLOAD,
                         linux.MULTILINE_CHECKPOINT_PAYLOAD.replace(b"A2E notebook", "Café 東京 📝".encode()))
        for raw, size, digest in (
                (linux.RENAME_PAYLOAD, 405, "5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212"),
                (linux.RENAME_REPLY, 104, "782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1"),
                (linux.RENAME_CHECKPOINT_PAYLOAD, 405,
                 "e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f"),
                (linux.preference_bytes(linux.RENAMED_HISTORY), 369,
                 "e9c3eb5e0f6916e754e75386728cfd66cd69c4c338d155a5eaaf7a2755451e6b"),
                (linux.preference_body(linux.RENAMED_HISTORY), 390,
                 "138e536d56b0d992878998561be26b4870e89799598cc91f6755b7ec90f30d01")):
            self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
        expected = deepcopy(linux.MULTILINE_HISTORY)
        expected.update(revision=6)
        expected["threads"][0].update(title="Café 東京 📝", revision=3)
        self.assertEqual(linux.RENAMED_HISTORY, expected)
        self.check_revision_saves(thread_rename=True)

    def test_delayed_rename_replay_checks_the_new_receipt_and_never_rewrites_the_record(self):
        self.assertEqual(list(linux.STALE_RENAME_PHASES),
                         [*list(linux.RENAME_PHASES)[:-1], "history_rename_replay", "history_read"])
        self.assertEqual(linux.STALE_RENAME_PHASES["history_rename_replay"],
                         ["conversations:save", "conversations:load"])
        self.assertEqual(linux.history_value(stale_rename=True), linux.RENAMED_HISTORY)
        self.assertEqual(linux.compact_reply(stale_rename=True), linux.RENAME_REPLY)
        self.assertEqual(linux.checkpoint_payload(stale_rename=True), linux.RENAME_CHECKPOINT_PAYLOAD)
        self.check_revision_saves(stale_rename=True)

    def test_delayed_selection_keeps_both_threads_in_order_and_preserves_the_active_one(self):
        phases = ["history_select", "history_selection_replay", "history_selection_omitted",
                  "history_selection_only", "history_selection_ordered"]
        self.assertEqual(list(linux.SELECTION_PAYLOADS), phases)
        self.assertEqual(list(linux.STALE_SELECTION_PHASES),
                         [*list(linux.STALE_RENAME_PHASES)[:-1], *phases, "history_read"])
        for phase in phases:
            self.assertEqual(linux.STALE_SELECTION_PHASES[phase], ["conversations:save", "conversations:load"])
        current = linux.history_value(stale_selection=True)
        self.assertEqual((current["revision"], current["activeThreadId"]), (7, "desk-2"))
        self.assertEqual([(t["id"], t["revision"]) for t in current["threads"]], [("desk-2", 1), ("desk-1", 3)])
        self.assertEqual(current["threads"][1:], linux.RENAMED_HISTORY["threads"])
        self.assertEqual(current["drafts"], linux.RENAMED_HISTORY["drafts"])
        for value, size, digest in (
                (linux.preference_bytes(current), 520, "5c7f284a27f7a70585eccf95cf873b8de2e9bea9ac6cda62e75516c3f58bf44c"),
                (linux.preference_body(current), 541, "7793dd25c37c9e6feb8314978e3d02e426b81b156f74352f7102e9d1f18a14ab"),
                (linux.compact_reply(stale_selection=True), 159,
                 "514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4"),
                (linux.checkpoint_payload(stale_selection=True), 556,
                 "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d")):
            self.assertEqual((len(value), sha256(value).hexdigest()), (size, digest))
        self.check_revision_saves(stale_selection=True)

    def test_empty_selection_preserves_the_empty_chat_and_an_inactive_draft(self):
        current = linux.history_value(empty_selection=True)
        self.assertEqual(current, dict(linux.SELECTED_HISTORY, threads=[
            dict(linux.SELECTED_HISTORY["threads"][0], messages=[]), *linux.RENAMED_HISTORY["threads"]]))
        self.assertEqual(linux.compact_reply(empty_selection=True), linux.SELECTION_REPLY)
        self.assertEqual(list(linux.EMPTY_SELECTION_PAYLOADS), list(linux.SELECTION_PAYLOADS))
        changed = [name for name, body in linux.EMPTY_SELECTION_PAYLOADS.items()
                   if body != linux.SELECTION_PAYLOADS[name]]
        self.assertEqual(changed, ["history_select", "history_selection_ordered"])
        for value, size, digest in (
                (linux.preference_bytes(current), 464,
                 "5ab82f1ed973ba9971ab275d8f1d22a01c6a3fb08481fec983fd8e1fe4f66757"),
                (linux.preference_body(current), 485,
                 "34b9922cacfe82908c84c6636db29edf21b72f0298db803d01874565b4830c13"),
                (linux.EMPTY_SELECTION_PAYLOADS["history_select"], 500,
                 "3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc"),
                (linux.EMPTY_SELECTION_PAYLOADS["history_selection_ordered"], 392,
                 "bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b"),
                (linux.checkpoint_payload(empty_selection=True), 500,
                 "a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032")):
            self.assertEqual((len(value), sha256(value).hexdigest()), (size, digest))
        self.check_revision_saves(empty_selection=True)

    def test_selection_fallback_preserves_null_until_the_webview_selects_the_first_thread(self):
        pending = linux.history_value(selection_fallback=True)
        applied = linux.history_value(selection_fallback=True, fallback_applied=True)
        self.assertEqual(pending, dict(linux.SELECTED_HISTORY, activeThreadId=None))
        self.assertEqual(applied, dict(pending, revision=8, activeThreadId="desk-2"))
        self.assertEqual(list(linux.FALLBACK_PHASES), [*linux.STALE_SELECTION_PHASES, "history_fallback_read"])
        self.assertEqual(linux.FALLBACK_PHASES["history_fallback_read"], ["conversations:load"])
        self.assertEqual(linux.compact_reply(selection_fallback=True), linux.SELECTION_REPLY)
        self.assertEqual(linux.checkpoint_payload(selection_fallback=True), linux.SELECTION_CHECKPOINT_PAYLOAD)
        self.assertEqual([name for name, body in linux.FALLBACK_PAYLOADS.items()
                          if body != linux.SELECTION_PAYLOADS[name]], ["history_select"])
        for value, size, digest in (
                (linux.FALLBACK_PAYLOADS["history_select"], 552,
                 "995f94a7af4ec2368089698e182c2cf3d97afb178c82d497fd5c47b766d2dd8b"),
                (linux.preference_bytes(pending), 516,
                 "d71672cff8eebddad7437e53a7a3a1b5bd24b3951d47c1a4805a5a5929d96712"),
                (linux.preference_body(pending), 537,
                 "7728573f2ce3e0a68764b48dfdff1472fbc0a4ecfe90d258125be04a63fb4ca7"),
                (linux.compact_reply(selection_fallback=True, fallback_applied=True), 159,
                 "1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1"),
                (linux.preference_bytes(applied), 520,
                 "3629a0f36a434e1da52883d6663087de6a5ec70f1266c87bc97d5861e331a93c"),
                (linux.preference_body(applied), 541,
                 "f48d3fb3151f98d0429d522a60f098292b35641e8808b8227b444c4b0f8aa17a")):
            self.assertEqual((len(value), sha256(value).hexdigest()), (size, digest))
        self.check_revision_saves(selection_fallback=True)

    def test_current_selection_switch_reopens_the_second_stored_row_and_its_draft(self):
        current = linux.history_value(selection_switch=True)
        self.assertEqual(current, dict(linux.SELECTED_HISTORY, revision=8, activeThreadId="desk-1"))
        self.assertEqual(list(linux.SWITCH_PHASES), [*list(linux.STALE_SELECTION_PHASES)[:-1], "history_switch",
                                                     "history_switch_replay", "history_read"])
        self.assertEqual(linux.SWITCH_PAYLOADS["history_switch"],
                         linux.SELECTION_PAYLOADS["history_selection_only"].replace(b'"revision":5', b'"revision":7'))
        self.assertEqual(linux.SWITCH_PAYLOADS["history_switch_replay"], linux.SELECTION_CHECKPOINT_PAYLOAD)
        # The same receipt represents different saved choices on v38 and v39.
        self.assertEqual(linux.compact_reply(selection_switch=True), linux.FALLBACK_REPLY)
        self.assertNotEqual(linux.preference_body(current), linux.preference_body(linux.FALLBACK_HISTORY))
        for value, size, digest in (
                (linux.SWITCH_PAYLOADS["history_switch"], 92,
                 "2613071c73ecdc16bd66dcf7b65e187908017f8e9154bb9ac6b30e6a81786f6d"),
                (linux.preference_bytes(current), 520,
                 "34f6038cf53dd4e85187a125c0c6ad5e09c39c3c8cf02599a54ad32b2fc1b3f7"),
                (linux.preference_body(current), 541,
                 "40d22e64c7ff39bf6fa2611c6a7172ec740018c761ede97fff19a69075038eb0"),
                (linux.checkpoint_payload(selection_switch=True), 556,
                 "3ea99ea4b12ab02e5fd63c89dd22e3944ab384c63132307b4e6dfc5c4f51baaa")):
            self.assertEqual((len(value), sha256(value).hexdigest()), (size, digest))
        self.check_revision_saves(selection_switch=True)

    def test_selection_fallback_rejects_in_place_changes_and_the_old_receipt(self):
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))

        def reply(*args):
            target = path if in_place else path.with_suffix(".new")
            target.touch(mode=0o600)
            target.write_bytes(linux.preference_bytes(linux.FALLBACK_HISTORY))
            os.utime(target, ns=(2_000_000, 2_000_000))
            if not in_place:
                target.replace(path)
            return 45679, {b"content-type": [b"application/json"]}, receipt, b"headers" + receipt

        for in_place, receipt, failure in ((True, linux.FALLBACK_REPLY, "did not replace"),
                                           (False, linux.SELECTION_REPLY, "required receipt")):
            path.write_bytes(linux.preference_bytes(linux.FALLBACK_PENDING_HISTORY))
            os.utime(path, ns=(1_000_000, 1_000_000))
            with patch.object(linux, "_request", side_effect=reply), self.assertRaisesRegex(ValueError, failure):
                linux._renderer_checkpoint(self.root, 45678, os.getpid(), selection_fallback=True)

    def check_revision_saves(self, *, multiline=False, unicode_escapes=False, thread_rename=False, stale_rename=False,
                             stale_selection=False, empty_selection=False, selection_fallback=False,
                             selection_switch=False):
        stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
        stale_rename = stale_rename or stale_selection
        thread_rename = thread_rename or stale_rename
        unicode_escapes = unicode_escapes or thread_rename
        multiline = multiline or unicode_escapes
        mode = dict(multiline_draft=True) if multiline else dict(draft_revisions=True)
        worker_mode = (dict(selection_switch=True) if selection_switch else
                       dict(selection_fallback=True) if selection_fallback else
                       dict(empty_selection=True) if empty_selection else
                       dict(stale_selection=True) if stale_selection else
                       dict(stale_rename=True) if stale_rename else dict(thread_rename=True) if thread_rename else
                       dict(unicode_escapes=True) if unicode_escapes else mode)
        current = linux.MULTILINE_HISTORY if multiline else linux.FRESH_HISTORY
        edit = (linux.UNICODE_ESCAPES_PAYLOAD if unicode_escapes else
                linux.MULTILINE_PAYLOAD if multiline else linux.FRESH_PAYLOAD)
        body = linux.MULTILINE_CHECKPOINT_PAYLOAD if multiline else linux.FRESH_CHECKPOINT_PAYLOAD
        path = self.root / "state/conversations.json"
        path.parent.mkdir()
        path.touch(mode=0o600)
        path.write_bytes(linux.preference_bytes(linux.DRAFT_HISTORY))
        os.utime(path, ns=(1_000_000, 1_000_000))
        self.enterContext(patch.object(linux, "_history_locks", return_value=[(1, 2), (1, 3)]))
        newer = linux.preference_bytes(linux.NEWER_HISTORY)
        fresh = linux.preference_bytes(current)
        self.assertEqual((len(newer), sha256(newer).hexdigest()),
                         (344, "70adaf900cc2decef33336a4aeb16803bb01a07af7866590abfe6245a7a3e59c"))
        self.assertEqual(sha256(linux.NEWER_PAYLOAD).hexdigest(),
                         "cf849d576929d09309b22b10a4efe81ccfabddf1e8bc4bb16bab978374e21047")
        if not multiline:
            self.assertEqual((len(fresh), sha256(fresh).hexdigest()),
                             (338, "8b719e0573075997ca2f3867e67efadc54f660a8808675e21b428720b75e27ba"))
            self.assertEqual(sha256(edit).hexdigest(),
                             "f43646c792466eadf0976ac76a37be9091497fbccb276d5426d0f7b024b729ea")
            self.assertEqual(sha256(body).hexdigest(),
                             "a23bdf98a853dacd06988356e5a7cba6e2e9458f6a11034f50a381b369b3b55f")
        load = b'{"channel":"conversations:load","args":[]}'
        late = (linux.DRAFT_CHECKPOINT_PAYLOAD, linux.CLEAR_REPLY, None)
        read = (load, linux.preference_body(linux.NEWER_HISTORY), None)
        final = (load, linux.preference_body(current), None)
        checkpoint = (body, linux.UNPIN_REPLY, None)

        def run(phase, *turns):
            expected = iter(turns)

            def respond(port, route, request, limit):
                self.assertEqual((port, route, limit), (45678, "/api/bridge", 1024))
                payload, reply, write = next(expected)
                self.assertIn(f"Content-Length: {len(payload)}\r\n".encode(), request.partition(b"\r\n\r\n")[0])
                self.assertEqual(request.partition(b"\r\n\r\n")[2], payload)
                if write is not None:
                    staged = path.with_suffix(".new")
                    staged.touch(mode=0o600)
                    staged.write_bytes(write)
                    # Preserve timestamps on identical rewrites to test replacement detection.
                    stamp = path.stat().st_mtime_ns + int(write != path.read_bytes())
                    os.utime(staged, ns=(stamp, stamp))
                    staged.replace(path)
                return 45679, {b"content-type": [b"application/json"]}, reply, b"headers" + reply

            with patch.object(linux, "_request", side_effect=respond):
                if phase == "restart":
                    linux._renderer_checkpoint(self.root, 45678, os.getpid(), draft=True, **mode)
                else:
                    linux._history_turns(self.root, 45678, os.getpid(), phase, edited=True, draft=True,
                                         message_bookmark=False, cleared=False, stale_draft=False, preserve_clear=False,
                                         **worker_mode)
            self.assertIsNone(next(expected, None))

        with self.assertRaises(ValueError):
            run("history_newer", (linux.NEWER_PAYLOAD, linux.CLEAR_REPLY, None))
        run("history_newer", (linux.NEWER_PAYLOAD, linux.CLEAR_REPLY, newer), late)
        run("history_stale", late, read)
        record = linux._history(self.root, newer_draft=True)
        check_repeat.check_history(record, draft_revisions=True, newer_draft=True)
        with self.assertRaises(ValueError):
            check_repeat.check_history(record, cleared=True)
        for reply, rewrite in ((linux.UNPIN_REPLY, None), (linux.CLEAR_REPLY, newer)):
            with self.assertRaises(ValueError):
                run("history_stale", (linux.STALE_PAYLOAD, reply, rewrite))
        with self.assertRaises(ValueError):
            run("history_fresh", (edit, linux.UNPIN_REPLY, None))
        run("history_fresh", (edit, linux.UNPIN_REPLY, fresh), final)
        if thread_rename:
            mode = dict(thread_rename=True)
            check_repeat.check_history(linux._history(self.root, multiline_draft=True), unicode_escapes=True)
            with self.assertRaises(ValueError):
                run("history_rename", (linux.RENAME_PAYLOAD, linux.RENAME_REPLY, None))
            fresh = linux.preference_bytes(linux.RENAMED_HISTORY)
            final = (load, linux.preference_body(linux.RENAMED_HISTORY), None)
            run("history_rename", (linux.RENAME_PAYLOAD, linux.RENAME_REPLY, fresh), final)
            if stale_rename:
                old = linux.MULTILINE_CHECKPOINT_PAYLOAD
                before = linux._snapshot(path), path.stat().st_ctime_ns
                run("history_rename_replay", (old, linux.RENAME_REPLY, None), final)
                self.assertEqual((linux._snapshot(path), path.stat().st_ctime_ns), before)
                with self.assertRaisesRegex(ValueError, "required receipt"):
                    run("history_rename_replay", (old, linux.UNPIN_REPLY, None))
                with self.assertRaisesRegex(ValueError, "changed the conversation"):
                    run("history_rename_replay", (old, linux.RENAME_REPLY, fresh))
            body = linux.RENAME_CHECKPOINT_PAYLOAD
            checkpoint = (body, linux.RENAME_REPLY, None)
            with self.assertRaises(ValueError):
                run("restart", (body, linux.UNPIN_REPLY, None))
        if stale_selection:
            mode = worker_mode
            selected = linux.SELECTED_HISTORY if selection_switch else linux.history_value(**mode)
            payloads = (linux.FALLBACK_PAYLOADS if selection_fallback else
                        linux.EMPTY_SELECTION_PAYLOADS if empty_selection else linux.SELECTION_PAYLOADS)
            fresh = linux.preference_bytes(selected)
            final = (load, linux.preference_body(selected), None)
            for phase, payload in payloads.items():
                if phase == "history_select":
                    with self.assertRaises(ValueError):
                        run(phase, (payload, linux.SELECTION_REPLY, None))
                    run(phase, (payload, linux.SELECTION_REPLY, fresh), final)
                    continue
                before = linux._snapshot(path), path.stat().st_ctime_ns
                run(phase, (payload, linux.SELECTION_REPLY, None), final)
                self.assertEqual((linux._snapshot(path), path.stat().st_ctime_ns), before)
                with self.assertRaisesRegex(ValueError, "required receipt"):
                    run(phase, (payload, linux.RENAME_REPLY, None))
                with self.assertRaisesRegex(ValueError, "changed the conversation"):
                    run(phase, (payload, linux.SELECTION_REPLY, fresh))
            body = linux.EMPTY_SELECTION_CHECKPOINT_PAYLOAD if empty_selection else linux.SELECTION_CHECKPOINT_PAYLOAD
            checkpoint = (body, linux.SELECTION_REPLY, None)
            with self.assertRaisesRegex(ValueError, "Wrong Linux conversation bytes"):
                linux._history(self.root, stale_selection=True, empty_selection=not empty_selection)
            if selection_switch:
                current = linux.SWITCH_PAYLOADS["history_switch"]
                replay = linux.SWITCH_PAYLOADS["history_switch_replay"]
                fresh = linux.preference_bytes(linux.SWITCH_HISTORY)
                final = (load, linux.preference_body(linux.SWITCH_HISTORY), None)
                with self.assertRaisesRegex(ValueError, "Wrong Linux conversation bytes"):
                    run("history_switch", (current, linux.SWITCH_REPLY, None))
                run("history_switch", (current, linux.SWITCH_REPLY, fresh), final)
                before = linux._snapshot(path), path.stat().st_ctime_ns
                run("history_switch_replay", (replay, linux.SWITCH_REPLY, None), final)
                self.assertEqual((linux._snapshot(path), path.stat().st_ctime_ns), before)
                with self.assertRaisesRegex(ValueError, "required receipt"):
                    run("history_switch_replay", (replay, linux.SELECTION_REPLY, None))
                with self.assertRaisesRegex(ValueError, "changed the conversation"):
                    run("history_switch_replay", (replay, linux.SWITCH_REPLY, fresh))
                with self.assertRaisesRegex(ValueError, "stored snapshot"):
                    run("history_read", (load, linux.preference_body(linux.FALLBACK_HISTORY), None))
                body = linux.SWITCH_CHECKPOINT_PAYLOAD
                checkpoint = (body, linux.SWITCH_REPLY, None)
                with self.assertRaisesRegex(ValueError, "required receipt"):
                    run("restart", (body, linux.SELECTION_REPLY, None))
            elif selection_fallback:
                with self.assertRaisesRegex(ValueError, "Wrong Linux conversation bytes"):
                    run("restart", (body, linux.FALLBACK_REPLY, None))
                with self.assertRaisesRegex(ValueError, "Wrong Linux conversation bytes"):
                    run("history_fallback_read", final)
                checkpoint = (body, linux.FALLBACK_REPLY, linux.preference_bytes(linux.FALLBACK_HISTORY))
            else:
                with self.assertRaisesRegex(ValueError, "required receipt"):
                    run("restart", (body, linux.RENAME_REPLY, None))
            with self.assertRaises(ValueError):
                linux._history(self.root, stale_rename=True)
        run("history_read", final)
        run("restart", checkpoint)
        if selection_fallback:
            before = linux._snapshot(path), path.stat().st_ctime_ns
            run("history_fallback_read", (load, linux.preference_body(linux.FALLBACK_HISTORY), None))
            self.assertEqual((linux._snapshot(path), path.stat().st_ctime_ns), before)
            with self.assertRaisesRegex(ValueError, "stored snapshot"):
                run("history_fallback_read", final)
            with self.assertRaisesRegex(ValueError, "changed conversations"):
                run("history_fallback_read", (load, linux.preference_body(linux.FALLBACK_HISTORY), checkpoint[2]))
            with self.assertRaises(ValueError):
                linux._history(self.root, **mode)
        record = linux._history(self.root, fallback_applied=selection_fallback, **mode)
        check_repeat.check_history(record, draft_revisions=True, multiline_draft=multiline, thread_rename=thread_rename,
                                   stale_selection=stale_selection, empty_selection=empty_selection,
                                   selection_fallback=selection_fallback, fallback_applied=selection_fallback,
                                   selection_switch=selection_switch)
        if stale_selection:
            with self.assertRaises(ValueError):
                check_repeat.check_history(record, stale_selection=True, empty_selection=not empty_selection)
        with self.assertRaises(ValueError):
            if thread_rename:
                linux._history(self.root, multiline_draft=True)
            else:
                linux._history(self.root, draft_revisions=True, multiline_draft=not multiline)
        with self.assertRaises(ValueError):
            check_repeat.check_history(record, stale_draft=True)
        with self.assertRaises(ValueError):
            run("restart", (body, checkpoint[1], fresh))

    def test_renderer_checkpoint_requires_one_post_after_layout_reopen(self):
        asset = "assets/main-9s5300I9.js"
        surface, opened = linux.SURFACE_BODIES
        save = linux.CHECKPOINT
        for valid in ([asset, surface, opened, save], [surface, opened, save, asset]):
            self.assertEqual(linux._static_members(valid, renderer_checkpoint=True), [asset])
            with self.assertRaises(ValueError):
                linux._static_members(valid)
        for bad in ([surface, asset, opened], [asset, surface, save, opened], [surface, opened, save, asset, save]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                linux._static_members(bad, renderer_checkpoint=True)

    def test_preference_publication_requires_the_initial_snapshot_and_a_new_revision(self):
        seed = b'{"showOnStartup":true}\n'
        prefs = dict(setup=dict(bytes=40, sha256="hash", modified_ms=235, value=dict(completedAt=234)))
        root = dict(operation="file.inspect_rooted_directory", value="123:4", path="/state", error="")
        actual = [{}, {}, dict(modified_ms=100), {}, {}, {}, dict(revision="a"*64), dict(revision="b"*64)]

        def build(rows):
            return check_repeat.preference_events("setup:complete", prefs, seed, root, rows)

        rows = build(actual)
        self.assertEqual(rows[2]["sha256"], sha256(seed).hexdigest())
        self.assertEqual(rows[2]["modified_ms"], rows[6]["modified_ms"])
        self.assertEqual(rows[3], dict(operation="std_time.now", value=234, error=""))
        self.assertEqual(rows[6]["revision"], rows[7]["previous_revision"])
        self.assertEqual(rows[6]["sha256"], rows[7]["previous_sha256"])
        self.assertEqual(rows[7]["sha256"], "hash")
        for i, change in ((2, dict(modified_ms=False)), (6, dict(revision="g"*64)),
                          (7, dict(revision="a"*64)), (7, dict(revision="b"*63))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                build(rows[:i] + [rows[i] | change] + rows[i+1:])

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

    def test_first_layout_binds_utf8_values_to_one_commit_path_and_versioned_settings(self):
        data = '{"antimatter.lambda.views":"λ"}'.encode()
        payload = b'{"channel":"surface:commit-layout","args":[' + data + b',0]}'
        request = (b"POST /api/bridge HTTP/1.1\r\nHost: 127.0.0.1:45678\r\nOrigin: http://127.0.0.1:45678\r\n"
                   b"Content-Type: application/json\r\nContent-Length: 79\r\nConnection: close\r\n\r\n" + payload)
        row = dict(operation="net.received", value=request.decode())
        self.assertEqual(check_repeat.received_layout([row]), data)
        self.assertEqual(linux.layout_evidence(data), dict(
            version=1, mode=0o600, bytes=32,
            sha256="2bfc3609dc53a3e5b4164d20d5730027a11602079baa73b142081269f1a9624a",
            path="/state/dimension-settings/layout-aab9c840ef3ec507258979ebb610783a3f78daf5053bf9d4695f5decb3c3c440.json"))
        self.assertEqual(linux.layout_store(), check_repeat.MIGRATION_STORE)
        self.assertEqual(sha256(linux.layout_store(data)).hexdigest(),
                         "5863a9892eb8d5bb2c529187e2dd10b011c34b2fa5176dcec2cd220e3a01f81b")
        self.assertEqual(len(linux.layout_store(data)), 332)
        for invalid in ([], [row, row]):
            with self.assertRaises(ValueError):
                check_repeat.received_layout(invalid)
        for changed in (payload + b" ", payload.replace(b",0]", b",false]"), payload.replace(b",0]", b",1]"),
                        payload.replace(data, b'{"antimatter.lambda.views":{}}'), payload.replace(data, b'{}'),
                        payload.replace(data, b'{"antimatter.lambda.views":"' + b"x" * 3072 + b'"}'),
                        payload.replace(data, b'{"antimatter.lambda.views":"x","antimatter.lambda.views":"x"}'),
                        payload.replace(data, b'{"antimatter.lambda.views":"x","other":"x"}'),
                        payload.replace(b'"args"', b'"other":1,"args"')):
            with self.subTest(payload=changed[:100]), self.assertRaises(ValueError):
                check_repeat.received_layout([dict(row, value=request.replace(payload, changed).decode())])

        body = b'{"ok":true,"result":1}'
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 22\r\n\r\n"
        self.client.recv.side_effect = [head + body, b""]
        result = linux._surface_exchange(45678, "surface:commit-layout", layout=data)
        self.client.sendall.assert_called_once_with(request)
        self.assertEqual(result["value"], 1)
        for changed in (body.replace(b"1", b"0"), body.replace(b"1", b"2")):
            self.client.recv.side_effect = [head + changed, b""]
            with self.assertRaises(ValueError):
                linux._surface_exchange(45678, "surface:commit-layout", layout=data)

    def test_edit_and_conflict_are_distinct_version_one_requests_with_exact_replies(self):
        data = sample_layout()
        for stale, name, reply, value in ((False, b"Plan", linux.EDITED, 2), (True, b"Old!", linux.CONFLICT, None)):
            change = linux.edited_layout(data, stale=stale)
            self.assertEqual(change, data.replace(b"Desk", name, 1))
            body = b'{"channel":"surface:commit-layout","args":[' + change + b',1]}'

            def exchange(result):
                head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(result)).encode() + b"\r\n\r\n")
                self.client.recv.side_effect = [head, result, b""]
                return linux._surface_exchange(45678, linux.COMMIT, layout=change, version=2, stale=stale)

            self.assertEqual(exchange(reply)["value"], value)
            request = self.client.sendall.call_args.args[0]
            self.assertEqual(request.partition(b"\r\n\r\n")[-1], body)
            self.assertIn(b"Content-Length: " + str(len(body)).encode() + b"\r\n", request)
            for wrong in (linux.COMMITTED, linux.EDITED if stale else linux.CONFLICT, b'{"ok":true,"result":false}'):
                with self.subTest(stale=stale, wrong=wrong), self.assertRaises(ValueError):
                    exchange(wrong)
        for invalid in (sample_layout(version=True), sample_layout(views=[]), sample_layout(views=[None]),
                        sample_layout(activeId="other"), sample_layout(views=[{}, {}]), data.replace(b"Desk", b"Plan"),
                        data.replace(b"12345", b"12345 "), data.replace(b"12345", b'null,\\"updatedAt\\":12345')):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                linux.edited_layout(invalid)

    def test_restart_verifies_both_settings_checksums_and_never_rewrites_the_store(self):
        policy = check_repeat.reliquary.SETTINGS_POLICY
        data = b'{"antimatter.lambda.views":"{}"}'
        store = linux.layout_store(data)
        digest = sha256(store).hexdigest()
        path = policy["path"]
        events = [dict(operation="file.is_private_regular_file", path=path, value=1, error=""),
                  dict(operation="file.read_regular_bytes", path=path, bytes=332, limit=262144, sha256=digest, error=""),
                  dict(operation="checksum.sha256_hex", bytes=268, value=sha256(store[:-64]).hexdigest(), error=""),
                  dict(operation="checksum.sha256_hex", bytes=332, value=digest, error="")]
        settings = dict(checksum_verified=True, lock_held=True, private=True, published_bytes=332, published_sha256=digest)

        def verify(rows):
            check_repeat.check_settings(dict(locked=True, settings=settings, services=rows), "live", policy,
                                        layout=data, reopen=True)

        verify(events)
        for invalid in (events[:-1], [events[0], events[1], events[3], events[2]],
                        [*events[:2], dict(events[2], value=digest), events[3]],
                        [*events, dict(operation="file.write_bytes_durable", path=path)]):
            with self.assertRaises(ValueError):
                verify(invalid)

    def test_second_restart_reacquires_the_lock_and_validates_the_edited_store_before_http(self):
        policy = check_repeat.reliquary.SETTINGS_POLICY
        data = linux.edited_layout(sample_layout())
        store = linux.layout_store(data, 2)
        digest = sha256(store).hexdigest()
        path = policy["path"]
        held = dict(operation="file.file_lock_is_held", handle=7, value=1, error="")
        events = [dict(operation="file.acquire_file_lock", path="/state/dimension-settings/settings.lock",
                       value=7, error=""),
                  dict(operation="file.is_private_regular_file", path=path, value=1, error=""),
                  dict(operation="file.read_regular_bytes", path=path, bytes=332, limit=262144, sha256=digest, error=""),
                  check_repeat.digest_event(store[:-64]), check_repeat.digest_event(store),
                  *([held] * 5), check_repeat.digest_event(b"/state"), check_repeat.digest_event(b"/state"),
                  dict(operation="net.wait")]
        settings = dict(checksum_verified=True, lock_held=True, private=True, published_bytes=332, published_sha256=digest)

        def verify(rows):
            check_repeat.check_settings(dict(locked=True, settings=settings, services=rows), "live", policy,
                                        layout=data, reopen=True, version=2)

        verify(events)
        for i in range(len(events)):
            with self.subTest(removed=i), self.assertRaises(ValueError):
                verify(events[:i] + events[i+1:])
        for i, change in ((0, dict(value=8)), (9, dict(handle=6)), (10, dict(bytes=7)), (11, dict(value=digest))):
            with self.subTest(changed=i), self.assertRaises(ValueError):
                verify([*events[:i], events[i] | change, *events[i+1:]])

    def test_restart_requires_version_one_with_exact_original_layout_bytes(self):
        data = b'{"antimatter.lambda.views":"' + b"x" * 1800 + b'"}'
        body = b'{"ok":true,"result":{"version":1,"values":' + data + b'}}'
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n")
        self.client.recv.side_effect = [head, body, b""]
        result = linux._surface_exchange(45678, "surface:open-layout", layout=data, reopen=True)
        self.assertEqual(result["body_sha256"], sha256(body).hexdigest())
        self.assertTrue(self.client.sendall.call_args.args[0].endswith(b'{"channel":"surface:open-layout","args":[]}'))
        for changed in (body.replace(b"1", b"0"), body.replace(b"x", b"y"), body[:-1], body + b" "):
            self.client.recv.side_effect = [head + changed, b""]
            with self.assertRaises(ValueError):
                linux._surface_exchange(45678, "surface:open-layout", layout=data, reopen=True)
        for name, options in (("surface:open-layout", {}), ("surface:commit-layout", {}),
                              ("surface:commit-layout", dict(reopen=True, layout=data))):
            self.client.recv.side_effect = [head + body, b""]
            with self.assertRaises(ValueError):
                linux._surface_exchange(45678, name, **options)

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

    def test_two_linux_launches_share_an_unchanged_private_layout_and_setup(self):
        data = b'{"antimatter.lambda.views":"{}"}'
        first = [self.members[0], "surface:get", self.members[1], "surface:open-layout", "surface:commit-layout"]
        second = ["surface:get", *reversed(self.members), "surface:open-layout"]
        options = dict(setup=self.setup, members=first, reopen_members=second, live=True,
                       first_run_profile=True, lambda_desktop=True, layout=data)
        launch = self.enterContext(patch.object(linux.subprocess, "Popen"))
        for change in (dict(reopen_members=None), dict(reopen_members=first), dict(reopen_members=second[1:]),
                       dict(reopen_members=second[:1] + second[2:]), dict(members=first[:-1]), dict(layout=None),
                       dict(ports=[12345]), dict(lambda_desktop=False), dict(first_run_profile=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                linux.check_linux(self.root, **(options | change))
        launch.assert_not_called()

        def worker(command, *, cwd, **kwargs):
            settings = cwd / "state/dimension-settings/settings.bin"
            seed = cwd / "state/setup.json"
            blob = cwd / linux.layout_evidence(data)["path"].lstrip("/")
            self.assertNotIn(data, command)
            if "--layout-worker" in command:
                self.assertEqual(command[-len(first):], first)
                settings.parent.mkdir()
                for path, content in ((settings, linux.layout_store(data)), (seed, self.setup), (blob, data)):
                    path.touch(mode=0o600)
                    path.write_bytes(content)
                if alter == "bad mode":
                    blob.chmod(0o644)
                elif alter == "extra blob":
                    (settings.parent / "layout-unexpected.json").write_bytes(data)
                elif alter == "wrong reference":
                    settings.write_bytes(linux.layout_store())
            else:
                self.assertIn("--reopen-worker", command)
                self.assertEqual(command[-len(second):], second)
                for path in (settings, seed, blob):
                    if alter == path.name:
                        other = path.with_suffix(".copy")
                        other.touch(mode=0o600)
                        other.write_bytes(path.read_bytes())
                        other.replace(path)
            return launch.return_value

        launch.side_effect = worker
        launch.return_value.returncode = 0
        launch.return_value.communicate.return_value = (b'{"pid":1}', b"")
        alter = None
        fresh, restart = linux.check_linux(self.root, **options)
        self.assertEqual(fresh["layout"], restart["layout"])
        self.assertEqual(fresh["settings_bytes"], 332)
        self.assertEqual([c.kwargs["input"] for c in launch.return_value.communicate.call_args_list], [data, data])
        for alter in ("settings.bin", "setup.json", Path(fresh["layout"]["path"]).name,
                      "extra blob", "bad mode", "wrong reference"):
            with self.subTest(change=alter), self.assertRaises(ValueError):
                linux.check_linux(self.root, **options)

    def test_selection_fallback_runs_a_fresh_reader_after_the_checkpoint(self):
        phases = [*linux.STALE_SELECTION_PHASES, "restart", "history_fallback_read"]
        stores = [linux.FALLBACK_PENDING_HISTORY] * 6 + [linux.FALLBACK_HISTORY] * 2
        runs, commands = self.check_selection_launches(
            phases, stores, ["history_fallback_read"], selection_fallback=True)
        self.assertEqual([command[4] for command in commands[-8:]],
                         [f"--revisions-selection-fallback-{mode}-worker"
                          for mode in ("create", "replay", "omitted", "only", "ordered", "read", "restart", "verify")])
        self.assertEqual(commands[-1][7:], [min(self.members)])
        self.assertEqual(runs[-2]["history"], runs[-1]["history"])

    def test_selection_switch_reopens_without_rewriting_the_switched_store(self):
        phases = [*linux.SWITCH_PHASES, "restart"]
        stores = [linux.SELECTED_HISTORY] * 5 + [linux.SWITCH_HISTORY] * 4
        runs, commands = self.check_selection_launches(
            phases, stores, ["history_switch_replay", "history_read", "restart"], selection_switch=True)
        self.assertEqual(len(runs), 20)
        self.assertEqual([command[4] for command in commands[-4:]],
                         [f"--revisions-selection-switch-{mode}-worker"
                          for mode in ("save", "replay", "read", "restart")])
        self.assertEqual(commands[-2][7:], [min(self.members)])
        self.assertEqual([r["history"] for r in runs[-4:]], [runs[-4]["history"]] * 4)

    def check_selection_launches(self, phases, selected, protected, **profile):
        layout = sample_layout()
        first = [*self.members, *linux.SURFACE_BODIES, linux.COMMIT]
        second = [*self.members, *linux.SURFACE_BODIES, linux.CHECKPOINT]
        options = dict(setup=self.setup, members=first, reopen_members=second, live=True,
                       first_run_profile=True, lambda_desktop=True, layout=layout, **profile)
        phases = ["fresh", *linux.COMPLETION, *phases]
        ports = list(range(4100, 4100 + len(phases)))
        launch = self.enterContext(patch.object(linux.subprocess, "Popen"))
        with self.assertRaisesRegex(ValueError, "one Linux port per launch"):
            linux.check_linux(self.root, ports=ports[:-1], **options)
        launch.assert_not_called()
        stores = [linux.SAVED_HISTORY, linux.EDITED_HISTORY, linux.DRAFT_HISTORY, linux.NEWER_HISTORY,
                  linux.NEWER_HISTORY, linux.MULTILINE_HISTORY, linux.RENAMED_HISTORY, linux.RENAMED_HISTORY,
                  *selected]

        def worker(command, *, cwd, **kwargs):
            def replace(path, data):
                stage = path.with_suffix(".new")
                stage.touch(mode=0o600)
                stage.write_bytes(data)
                stage.replace(path)

            state = cwd / "state"
            settings = state / "dimension-settings"
            history = state / "conversations.json"
            slot = launch.call_count - 1
            result = {}
            if slot == 0:
                settings.mkdir()
                replace(settings / "settings.bin", linux.layout_store(layout))
                replace(cwd / linux.layout_evidence(layout)["path"].lstrip("/"), layout)
                replace(state / "setup.json", self.setup)
            elif slot == 1:
                replace(state / "setup.json", self.setup)
                replace(state / "user.json", b"{}")
            elif slot >= 3:
                if slot == 3:
                    (settings / "settings.lock").touch(mode=0o600)
                    (state / ".server.lock").touch(mode=0o600)
                value = stores[slot - 3]
                if slot == 3 or value != stores[slot - 4] or phases[slot] == rewrite:
                    replace(history, linux.preference_bytes(value))
                result["history"] = linux._preference(cwd, "conversations")
            launch.return_value.communicate.return_value = json.dumps(result).encode(), b""
            return launch.return_value

        launch.side_effect = worker
        launch.return_value.returncode = 0
        rewrite = None
        runs = linux.check_linux(self.root, ports=ports, **options)
        self.assertEqual([r["phase"] for r in runs], phases)
        commands = [call.args[0] for call in launch.call_args_list]
        self.assertEqual(commands[phases.index("restart")][7:], second)
        for rewrite in protected:
            launch.reset_mock()
            with self.subTest(rewrite=rewrite), self.assertRaisesRegex(ValueError, rewrite + " changed conversations"):
                linux.check_linux(self.root, **options)
        return runs, commands

    def test_linux_edit_retires_one_blob_and_conflict_never_replaces_either_file(self):
        original = sample_layout()
        edited = linux.edited_layout(original)
        stale = linux.edited_layout(original, stale=True)
        for invalid in (None, "keep old", "wrong version", "stale blob", "settings", "layout"):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                old, new = (root / linux.layout_evidence(data)["path"].lstrip("/") for data in (original, edited))
                old.parent.mkdir(parents=True)
                store = old.parent / "settings.bin"

                def publish(path, data):
                    temp = path.with_suffix(".tmp")
                    temp.touch(mode=0o600)
                    temp.write_bytes(data)
                    temp.replace(path)

                publish(old, original)
                publish(store, linux.layout_store(original))

                def send(port, name, **args):
                    self.assertEqual((port, name), (45678, linux.COMMIT))
                    if args.get("stale"):
                        self.assertEqual(args, dict(layout=stale, version=2, stale=True))
                        if invalid == "stale blob":
                            publish(old, stale)
                        elif invalid in ("settings", "layout"):
                            path = store if invalid == "settings" else new
                            publish(path, path.read_bytes())
                        return None
                    self.assertEqual(args, dict(layout=edited, version=2))
                    publish(new, edited)
                    publish(store, linux.layout_store(edited, 1 if invalid == "wrong version" else 2))
                    if invalid != "keep old":
                        old.unlink()
                    return 2

                with patch.object(linux, "_surface_exchange", side_effect=send):
                    if invalid is None:
                        self.assertEqual(linux._edit_layout(root, 45678, original), (2, None))
                    else:
                        with self.assertRaises(ValueError):
                            linux._edit_layout(root, 45678, original)

    def test_bookmark_and_draft_comparisons_require_the_old_request_in_wire_order(self):
        from test_catalog_gate import browser_turn

        layout = sample_layout()
        member = self.members[0]
        load = b'{"channel":"conversations:load","args":[]}'
        post = (linux.BOOKMARK_PAYLOAD, linux.CLEAR_REPLY)
        replay = (linux.STALE_PAYLOAD, linux.CLEAR_REPLY)
        read = (load, linux.preference_body(linux.BOOKMARK_HISTORY))
        restore = (b'{"channel":"surface:open-layout","args":[]}', linux.reopened_body(layout))
        checkpoint = (linux.BOOKMARK_CHECKPOINT_PAYLOAD, linux.CLEAR_REPLY)

        def compare(phase, *messages, removing=False, revising=False, multiline=False, escaped=False, rename=False,
                    stale_rename=False, stale_selection=False, empty_selection=False, selection_switch=False):
            reopened = phase == "restart"
            expected_reply = (linux.SWITCH_REPLY if selection_switch else
                              linux.SELECTION_REPLY if stale_selection or empty_selection else
                              linux.RENAME_REPLY if rename or stale_rename else
                              linux.UNPIN_REPLY if removing or revising else checkpoint[1])
            assets = ({linux.OPEN_LAYOUT: restore[1], linux.CHECKPOINT: expected_reply} if reopened
                      else {member: self.assets[member]})
            rows, exchanges = [], []
            static = [("/", self.index)] if reopened else [("/", self.index), ("/" + member, self.assets[member])]
            for i, (target, body) in enumerate([*static, *messages]):
                if isinstance(target, str):
                    request = f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1:34567\r\nConnection: close\r\n\r\n".encode()
                else:
                    query = json.loads(target)
                    request = linux._post(34567, query["channel"], query["args"], ensure_ascii=target.isascii())
                    self.assertEqual(request.partition(b"\r\n\r\n")[2], target)
                response = b"headers" + body
                ref = linux._wire_receipt(45678 + i, request, response, body)
                if isinstance(target, bytes):
                    ref.update(channel=query["channel"], value=json.loads(body)["result"])
                exchanges.append(ref)
                # Reuse the freestanding VM's complete listener/peer sequence.
                for _, event in browser_turn(i, request):
                    op = event.target
                    row = dict(operation=op, value=event.value, error="")
                    if op == "net.listen":
                        row.update(port=event.first)
                    elif op == "net.wait":
                        row.update(timeout_ms=event.first)
                    elif op == "net.received":
                        row.update(value=event.data.decode())
                    elif op == "net.send_some":
                        row.update(value=len(response), sha256=ref["response_sha256"], status=200,
                                   body_bytes=len(body), body_sha256=ref["body_sha256"])
                    elif op != "net.next_ready":
                        row.update(handle=event.first, argument=event.second)
                        if op == "net.peer_address":
                            row.update(value=f"127.0.0.1:{56789+i}")
                    rows.append(row)
            check_repeat.compare_sockets(rows, dict(port=34567, exchanges=exchanges), index=self.index, assets=assets,
                                         reopen=True, completion=phase, edited_history=True, draft=True,
                                         message_bookmark=not revising, remove_bookmark=removing,
                                         draft_revisions=revising, multiline_draft=multiline, unicode_escapes=escaped,
                                         thread_rename=rename, stale_rename=stale_rename, stale_selection=stale_selection,
                                         empty_selection=empty_selection, selection_switch=selection_switch,
                                         renderer_checkpoint=reopened, layout=layout)

        compare("history_bookmark", post, replay)
        compare("history_stale", replay, read)
        compare("history_read", read)
        compare("restart", restore, checkpoint)
        for phase, messages in (("history_bookmark", (replay, post)), ("history_bookmark", (post, post)),
                                ("history_bookmark", (post, checkpoint)), ("history_stale", (post, read)),
                                ("history_stale", (replay, (load, linux.preference_body(linux.CLEARED_HISTORY)))),
                                ("history_read", ((load, linux.preference_body(linux.STALE_HISTORY)),)),
                                ("restart", (restore, post)), ("restart", (restore, replay))):
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                compare(phase, *messages)

        unpin = (linux.UNPIN_PAYLOAD, linux.UNPIN_REPLY)
        late = (linux.BOOKMARK_CHECKPOINT_PAYLOAD, linux.UNPIN_REPLY)
        removed = (load, linux.preference_body(linux.UNPIN_HISTORY))
        reopened = (linux.UNPIN_CHECKPOINT_PAYLOAD, linux.UNPIN_REPLY)
        compare("history_bookmark", post, read, removing=True)
        compare("history_unpin", unpin, late, removing=True)
        compare("history_stale", late, removed, removing=True)
        compare("history_read", removed, removing=True)
        compare("restart", restore, reopened, removing=True)
        for phase, messages in (("history_bookmark", (post, replay)), ("history_bookmark", (post, removed)),
                                ("history_unpin", (late, unpin)), ("history_unpin", (unpin, unpin)),
                                ("history_unpin", (unpin, (linux.BOOKMARK_PAYLOAD, linux.UNPIN_REPLY))),
                                ("history_stale", (checkpoint, removed)), ("history_stale", (late, read)),
                                ("history_read", (read,)), ("restart", (restore, late)),
                                ("restart", (restore, unpin))):
            with self.subTest(removing=True, phase=phase), self.assertRaises(ValueError):
                compare(phase, *messages, removing=True)

        newer = (linux.NEWER_PAYLOAD, linux.CLEAR_REPLY)
        newer_read = (load, linux.preference_body(linux.NEWER_HISTORY))
        fresh = (linux.FRESH_PAYLOAD, linux.UNPIN_REPLY)
        fresh_read = (load, linux.preference_body(linux.FRESH_HISTORY))
        current = (linux.FRESH_CHECKPOINT_PAYLOAD, linux.UNPIN_REPLY)
        compare("history_newer", newer, replay, revising=True)
        compare("history_stale", replay, newer_read, revising=True)
        compare("history_fresh", fresh, fresh_read, revising=True)
        compare("history_read", fresh_read, revising=True)
        compare("restart", restore, current, revising=True)
        for phase, messages in (("history_newer", (replay, newer)), ("history_newer", (newer, newer)),
                                ("history_stale", (newer, newer_read)), ("history_stale", (replay, fresh_read)),
                                ("history_fresh", (current, fresh_read)), ("history_fresh", (fresh, newer_read)),
                                ("history_read", (newer_read,)), ("restart", (restore, fresh)),
                                ("restart", (restore, reopened))):
            with self.subTest(revising=True, phase=phase), self.assertRaises(ValueError):
                compare(phase, *messages, revising=True)

        multiline = (linux.MULTILINE_PAYLOAD, linux.UNPIN_REPLY)
        multiline_read = (load, linux.preference_body(linux.MULTILINE_HISTORY))
        multiline_checkpoint = (linux.MULTILINE_CHECKPOINT_PAYLOAD, linux.UNPIN_REPLY)
        compare("history_newer", newer, replay, revising=True, multiline=True)
        compare("history_stale", replay, newer_read, revising=True, multiline=True)
        compare("history_fresh", multiline, multiline_read, revising=True, multiline=True)
        compare("history_read", multiline_read, revising=True, multiline=True)
        compare("restart", restore, multiline_checkpoint, revising=True, multiline=True)
        wrong_load = (load, multiline_read[1].replace(rb"\u000a", rb"\n"))
        normalized = (multiline[0].replace(b"e\xcc\x81", b"\xc3\xa9"), linux.UNPIN_REPLY)
        for phase, messages in (("history_fresh", (fresh, multiline_read)),
                                ("history_fresh", (normalized, multiline_read)),
                                ("history_fresh", (multiline_checkpoint, multiline_read)),
                                ("history_read", (wrong_load,)), ("history_read", (fresh_read,)),
                                ("restart", (restore, multiline)), ("restart", (restore, current))):
            with self.subTest(phase=phase, multiline=True), self.assertRaises(ValueError):
                compare(phase, *messages, revising=True, multiline=True)
        with self.assertRaises(ValueError):
            compare("restart", restore, multiline_checkpoint, revising=True)

        # The two fresh requests decode to the same text but are not interchangeable.
        escaped = (linux.UNICODE_ESCAPES_PAYLOAD, linux.UNPIN_REPLY)
        escaped_checkpoint = (json.dumps(json.loads(multiline_checkpoint[0]), ensure_ascii=True,
                                         separators=(",", ":")).encode(), linux.UNPIN_REPLY)
        compare("history_fresh", escaped, multiline_read, revising=True, escaped=True)
        compare("history_read", multiline_read, revising=True, escaped=True)
        compare("restart", restore, multiline_checkpoint, revising=True, escaped=True)
        with self.assertRaises(ValueError):
            compare("history_fresh", escaped, multiline_read, revising=True, multiline=True)
        with self.assertRaises(ValueError):
            compare("history_fresh", multiline, multiline_read, revising=True, escaped=True)
        with self.assertRaises(ValueError):
            compare("restart", restore, escaped_checkpoint, revising=True, escaped=True)

        rename = (linux.RENAME_PAYLOAD, linux.RENAME_REPLY)
        renamed_read = (load, linux.preference_body(linux.RENAMED_HISTORY))
        renamed_checkpoint = (linux.RENAME_CHECKPOINT_PAYLOAD, linux.RENAME_REPLY)
        compare("history_fresh", escaped, multiline_read, revising=True, rename=True)
        compare("history_rename", rename, renamed_read, revising=True, rename=True)
        compare("history_read", renamed_read, revising=True, rename=True)
        compare("restart", restore, renamed_checkpoint, revising=True, rename=True)
        with self.assertRaises(ValueError):
            compare("history_rename", rename, renamed_read, revising=True, escaped=True)
        for phase, messages in (("history_fresh", (escaped, renamed_read)),
                                ("history_rename", ((multiline_checkpoint[0], linux.RENAME_REPLY), renamed_read)),
                                ("history_rename", (renamed_checkpoint, renamed_read)),
                                ("history_rename", ((rename[0], linux.UNPIN_REPLY), renamed_read)),
                                ("history_rename", (rename, multiline_read)),
                                ("history_read", (multiline_read,)), ("restart", (restore, rename)),
                                ("restart", (restore, multiline_checkpoint))):
            with self.subTest(phase=phase, rename=True), self.assertRaises(ValueError):
                compare(phase, *messages, revising=True, rename=True)

        delayed = (linux.MULTILINE_CHECKPOINT_PAYLOAD, linux.RENAME_REPLY)
        compare("history_rename_replay", delayed, renamed_read, revising=True, stale_rename=True)
        compare("history_read", renamed_read, revising=True, stale_rename=True)
        compare("restart", restore, renamed_checkpoint, revising=True, stale_rename=True)
        with self.assertRaises(ValueError):
            compare("history_rename_replay", delayed, renamed_read, revising=True, rename=True)
        for messages in ((rename, renamed_read), (renamed_checkpoint, renamed_read), (escaped_checkpoint, renamed_read),
                         (multiline_checkpoint, renamed_read), (delayed, multiline_read), (renamed_read, delayed)):
            with self.subTest(messages=messages), self.assertRaises(ValueError):
                compare("history_rename_replay", *messages, revising=True, stale_rename=True)

        for empty, payloads, other, saved, crossed in (
                (False, linux.SELECTION_PAYLOADS, linux.EMPTY_SELECTION_PAYLOADS,
                 linux.SELECTED_HISTORY, linux.EMPTY_SELECTED_HISTORY),
                (True, linux.EMPTY_SELECTION_PAYLOADS, linux.SELECTION_PAYLOADS,
                 linux.EMPTY_SELECTED_HISTORY, linux.SELECTED_HISTORY)):
            profile = dict(revising=True, stale_selection=True, empty_selection=empty)
            selected_read = (load, linux.preference_body(saved))
            crossed_read = (load, linux.preference_body(crossed))
            selected_checkpoint = (linux.checkpoint_payload(stale_selection=True, empty_selection=empty),
                                   linux.SELECTION_REPLY)
            crossed_checkpoint = (linux.checkpoint_payload(stale_selection=True, empty_selection=not empty),
                                  linux.SELECTION_REPLY)
            for phase, payload in payloads.items():
                post = (payload, linux.SELECTION_REPLY)
                compare(phase, post, selected_read, **profile)
                wrong = next(body for body in payloads.values() if body != payload)
                for messages in (((wrong, linux.SELECTION_REPLY), selected_read),
                                 ((payload, linux.RENAME_REPLY), selected_read), (post, renamed_read),
                                 (selected_read, post), (selected_checkpoint, selected_read), (post, crossed_read)):
                    with self.subTest(phase=phase, empty=empty, messages=messages), self.assertRaises(ValueError):
                        compare(phase, *messages, **profile)
                if other[phase] != payload:
                    with self.assertRaises(ValueError):
                        compare(phase, (other[phase], linux.SELECTION_REPLY), selected_read, **profile)
            compare("history_read", selected_read, **profile)
            compare("restart", restore, selected_checkpoint, **profile)
            with self.assertRaises(ValueError):
                compare("history_read", crossed_read, **profile)
            for wrong in (renamed_checkpoint, crossed_checkpoint):
                with self.assertRaises(ValueError):
                    compare("restart", restore, wrong, **profile)
            with self.assertRaises(ValueError):
                compare("restart", restore, selected_checkpoint, revising=True, stale_rename=True)

        profile = dict(revising=True, selection_switch=True)
        switched = (load, linux.preference_body(linux.SWITCH_HISTORY))
        for phase, payload in linux.SWITCH_PAYLOADS.items():
            post = (payload, linux.SWITCH_REPLY)
            compare(phase, post, switched, **profile)
            wrong = next(body for body in linux.SWITCH_PAYLOADS.values() if body != payload)
            for messages in (((wrong, linux.SWITCH_REPLY), switched),
                             ((payload, linux.SELECTION_REPLY), switched),
                             (post, (load, linux.preference_body(linux.FALLBACK_HISTORY))),
                             (post, (load, linux.preference_body(linux.SELECTED_HISTORY))),
                             (switched, post)):
                with self.subTest(phase=phase, messages=messages), self.assertRaises(ValueError):
                    compare(phase, *messages, **profile)
        compare("history_read", switched, **profile)
        compare("restart", restore, (linux.SWITCH_CHECKPOINT_PAYLOAD, linux.SWITCH_REPLY), **profile)
        with self.assertRaises(ValueError):
            compare("restart", restore, (linux.SELECTION_CHECKPOINT_PAYLOAD, linux.SWITCH_REPLY), **profile)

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
        for operation in ("file.create_verified_rooted_file", "file.read_verified_rooted_snapshot_with_permissions",
                          "file.read_versioned_rooted_snapshot", "file.replace_versioned_owned_rooted_file"):
            with self.assertRaises(ValueError):
                check_repeat.check_lambda_services([dict(operation=operation), *events], order)
        for path in ("/state/user.json", "/state/setup.json", "/state/conversations.json"):
            with self.assertRaisesRegex(ValueError, "preference access before HTTP"):
                check_repeat.check_lambda_services([dict(operation="file.exists", path=path), *events], order)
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

        # Reuse the final HTTP exchange to isolate the state operations.
        data = b'{"antimatter.lambda.views":"{}"}'
        last = max(i for i, row in enumerate(events) if row["operation"] == "net.receive")
        offset = events.index(held, last)
        commit = check_repeat.layout_events(data, held)
        read = check_repeat.layout_events(data, held, modified_ms=456)
        self.assertEqual([row["operation"] for row in read], [
            "file.file_lock_is_held", "checksum.sha256_hex", "file.read_verified_rooted_snapshot_with_permissions"])
        self.assertEqual(read[-1]["limit"], 921600)
        self.assertEqual(commit[4]["path"], read[-1]["path"])
        self.assertEqual(commit[-1]["sha256"], sha256(linux.layout_store(data)).hexdigest())
        start = max(i for i, row in enumerate(events) if row["operation"] == "net.wait" and i < last - 3)
        for prefix, actions, names, modified in ((events + events[start:offset], commit, [*order, linux.COMMIT], None),
                                                (events[:offset], read, order, 456)):
            def verify(rows):
                check_repeat.check_lambda_services(prefix + rows + events[offset+2:], names,
                                                   layout=data, modified_ms=modified)
            verify(actions)
            for i, row in enumerate(actions):
                for key in row:
                    with self.subTest(action=i, field=key, modified=modified), self.assertRaises(ValueError):
                        verify([*actions[:i], dict(row, **{key: None}), *actions[i+1:]])
            with self.assertRaises(ValueError):
                verify(actions + [actions[-1]])

        for phase, channels in linux.STALE_PHASES.items():
            draft_save = phase == "history_draft"
            clear = phase == "history_clear"
            recovery = (check_repeat.history_events("history_read", "conversations:load", edited=draft_save,
                                                    draft=clear, cleared=phase == "history_stale")
                        if phase != "history_save" else [dict(operation="file.exists", value=0, error="")])
            trace = [dict(operation="file.exists"), dict(operation="file.create_private_directory"),
                     dict(operation="file.is_private_directory"),
                     dict(operation="file.acquire_file_lock", value=2, error=""), clock,
                     *recovery, dict(operation="net.listen"), acquire]
            for n, name in enumerate(channels):
                actions = check_repeat.history_events(phase, name, stale=phase == "history_edit" and n == 1,
                                                     duplicate=clear and n == 1)
                trace.extend(events[start:offset] + actions + events[offset+2:])
            check_repeat.check_lambda_services(trace, channels, completion=phase, edited_history=draft_save)
            for invalid in (trace[:3] + trace[4:], trace[:5] + trace[6:], trace[:5] + recovery + trace[5:],
                            trace[:3] + [dict(trace[3], value=12)] + trace[4:]):
                with self.subTest(phase=phase), self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(invalid, channels, completion=phase, edited_history=draft_save)
            if phase in ("history_edit", "history_draft", "history_clear", "history_stale"):
                writes = [row for row in trace if row["operation"] == "file.write_bytes_durable"]
                self.assertEqual(len(writes), 1)
                self.assertIs(writes[0]["replace"], True)
                reads = [i for i, row in enumerate(trace) if row["operation"] == "file.read_regular_bytes"]
                sizes = {"history_edit": [205, 205, 276], "history_draft": [276, 276, 329],
                         "history_clear": [329, 329, 276], "history_stale": [276, 276, 329]}
                self.assertEqual([trace[i]["bytes"] for i in reads], sizes[phase])
                at = reads[-1] + 1
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(trace[:at] + writes + trace[at:], channels, completion=phase,
                                                       edited_history=draft_save)
            if phase == "history_stale":
                preserved = [row for row in trace if row["operation"] != "file.write_bytes_durable"]
                reads = [i for i, row in enumerate(preserved) if row["operation"] == "file.read_regular_bytes"]
                preserved[reads[-1]] = preserved[reads[0]].copy()
                options = dict(completion=phase, preserve_clear=True)
                check_repeat.check_lambda_services(preserved, channels, **options)
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(preserved, channels, completion=phase)
                for wrong in (trace, preserved[:reads[1]+1] + writes + preserved[reads[1]+1:],
                              preserved[:reads[-1]] + [dict(preserved[reads[-1]], bytes=329)] + preserved[reads[-1]+1:]):
                    with self.assertRaises(ValueError):
                        check_repeat.check_lambda_services(wrong, channels, **options)
            if phase == "history_read":
                recovery_prefix = trace[:9]
                updated = check_repeat.history_events(phase, "conversations:load", edited=True)
                revised = trace[:5] + updated + trace[8:]
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(revised, channels, completion=phase, edited_history=True)
                i = max(i for i, row in enumerate(revised) if row["operation"] == "file.read_regular_bytes")
                revised[i] = updated[-1]
                check_repeat.check_lambda_services(revised, channels, completion=phase, edited_history=True)
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(revised, channels, completion=phase)
                check_repeat.check_lambda_services(revised[:9] + events, order, restored_history=True,
                                                   edited_history=True)
                options = dict(restored_history=True, edited_history=True, renderer_checkpoint=True)
                saved = check_repeat.history_events("history_edit", linux.CHECKPOINT, stale=True)
                prefix = revised[:9] + events + events[start:offset]
                names = [*order, linux.CHECKPOINT]
                check_repeat.check_lambda_services(prefix + saved + events[offset+2:], names, **options)
                for wrong in (saved[:-1], saved + [dict(operation="file.write_bytes_durable")],
                              saved[:-1] + [dict(saved[-1], bytes=205)]):
                    with self.assertRaises(ValueError):
                        check_repeat.check_lambda_services(prefix + wrong + events[offset+2:], names, **options)
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(prefix + saved + events[offset+2:], names + [linux.CHECKPOINT],
                                                       **options)
                draft_read = check_repeat.history_events("history_read", "conversations:load", draft=True)
                draft_checkpoint = check_repeat.history_events("history_edit", linux.CHECKPOINT, stale=True, draft=True)
                draft_prefix = prefix[:5] + draft_read + prefix[8:]
                check_repeat.check_lambda_services(draft_prefix + draft_checkpoint + events[offset+2:], names,
                                                   draft=True, **options)
                for bad in (draft_prefix + saved, prefix + draft_checkpoint):
                    with self.assertRaises(ValueError):
                        check_repeat.check_lambda_services(bad + events[offset+2:], names, draft=True, **options)
                clear_read = check_repeat.history_events("history_read", "conversations:load", cleared=True)
                clear_checkpoint = check_repeat.history_events("history_edit", linux.CHECKPOINT, stale=True, cleared=True)
                clear_prefix = prefix[:5] + clear_read + prefix[8:]
                check_repeat.check_lambda_services(clear_prefix + clear_checkpoint + events[offset+2:], names,
                                                   draft=True, cleared=True, **options)
                for bad in (clear_prefix + draft_checkpoint, draft_prefix + clear_checkpoint, clear_prefix + saved):
                    with self.assertRaises(ValueError):
                        check_repeat.check_lambda_services(bad + events[offset+2:], names, draft=True, cleared=True,
                                                           **options)
                stale_read = check_repeat.history_events("history_read", "conversations:load", stale_draft=True)
                stale_checkpoint = check_repeat.history_events("history_edit", linux.CHECKPOINT, stale=True,
                                                               stale_draft=True)
                stale_prefix = prefix[:5] + stale_read + prefix[8:]
                check_repeat.check_lambda_services(stale_prefix + stale_checkpoint + events[offset+2:], names,
                                                   draft=True, cleared=True, stale_draft=True, **options)
                for bad in (clear_prefix + stale_checkpoint, draft_prefix + stale_checkpoint,
                            stale_prefix + clear_checkpoint, stale_prefix + draft_checkpoint):
                    with self.assertRaises(ValueError):
                        check_repeat.check_lambda_services(bad + events[offset+2:], names, draft=True, cleared=True,
                                                           stale_draft=True, **options)
                check_repeat.check_lambda_services(clear_prefix + clear_checkpoint + events[offset+2:], names,
                                                   draft=True, cleared=True, stale_draft=True, preserve_clear=True, **options)
                for bad in (stale_prefix + stale_checkpoint, clear_prefix + stale_checkpoint,
                            stale_prefix + clear_checkpoint):
                    with self.assertRaises(ValueError):
                        check_repeat.check_lambda_services(bad + events[offset+2:], names, draft=True, cleared=True,
                                                           stale_draft=True, preserve_clear=True, **options)
                check_repeat.check_lambda_services(recovery_prefix + events, order, restored_history=True)
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(recovery_prefix + events, order)
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(events, order, restored_history=True)
            for i, action in enumerate(trace):
                if action.get("path") == "/state/conversations.json":
                    for field in action:
                        bad = [*trace[:i], action | {field: None}, *trace[i+1:]]
                        with self.subTest(phase=phase, i=i, field=field), self.assertRaises(ValueError):
                            check_repeat.check_lambda_services(bad, channels, completion=phase, edited_history=draft_save)
            with self.assertRaises(ValueError):
                check_repeat.check_lambda_services(trace, channels, completion="setup_read")

        # The add and remove phases each publish once. A v30 bookmark is
        # read back before removal, while v29 immediately replays a save.
        pin = dict(draft=True, message_bookmark=True)
        bookmark_read = check_repeat.history_events("history_read", "conversations:load", **pin)
        unpin_read = check_repeat.history_events("history_read", "conversations:load", **pin, remove_bookmark=True)

        revisions = dict(draft=True, draft_revisions=True)
        newer_read = check_repeat.history_events("history_read", "conversations:load", newer_draft=True)

        def check_edit_phase(phase, *, removing=False, revising=False, multiline=False, renaming=False, replaying=False,
                             selecting=False, empty=False, switching=False):
            publishing = phase in ("history_bookmark", "history_unpin", "history_newer",
                                   "history_fresh", "history_rename", "history_select", "history_switch")
            if switching:
                mode = dict(draft=True, selection_switch=True)
                phases = linux.SWITCH_PHASES
                recovery = check_repeat.history_events("history_read", "conversations:load", stale_selection=True,
                                                       selection_switch=phase != "history_switch")
                initial, size, previous_edit = 520, 520, "history_switch"
            elif selecting:
                mode = dict(draft=True, stale_selection=True, empty_selection=empty)
                phases = linux.STALE_SELECTION_PHASES
                recovery = check_repeat.history_events("history_read", "conversations:load", thread_rename=True,
                                                       stale_selection=phase != "history_select",
                                                       empty_selection=empty and phase != "history_select")
                initial, size, previous_edit = 369, 464 if empty else 520, "history_select"
            elif renaming or replaying:
                mode = dict(draft=True, stale_rename=True) if replaying else dict(draft=True, thread_rename=True)
                phases = linux.STALE_RENAME_PHASES if replaying else linux.RENAME_PHASES
                recovery = check_repeat.history_events("history_read", "conversations:load", multiline_draft=True,
                                                       thread_rename=phase != "history_rename")
                initial, size, previous_edit = 364, 369, "history_rename"
            elif revising:
                mode = dict(revisions, multiline_draft=multiline)
                fresh_read = check_repeat.history_events("history_read", "conversations:load", **mode)
                phases = linux.REVISIONS_PHASES
                recovery = (draft_read if phase == "history_newer" else
                            newer_read if phase in ("history_stale", "history_fresh") else fresh_read)
                size = 344 if phase in ("history_newer", "history_stale") else 364 if multiline else 338
                initial = 329 if phase == "history_newer" else 344
                previous_edit = "history_newer" if size == 344 else "history_fresh"
            else:
                mode = dict(pin, remove_bookmark=removing)
                phases = linux.UNPIN_PHASES if removing else linux.BOOKMARK_PHASES
                pinned = phase == "history_bookmark" or not removing
                recovery = (draft_read if phase == "history_bookmark" else
                            bookmark_read if phase == "history_unpin" or pinned else unpin_read)
                size, initial = (476, 329) if pinned else (329, 476)
                previous_edit = "history_unpin" if removing else "history_bookmark"
            trace = [*recovery_prefix[:5], *recovery, *recovery_prefix[8:]]
            if phase == "restart":
                trace.extend(events)
                channels = [linux.CHECKPOINT]
                names = [*order, *channels]
                options = dict(restored_history=True, edited_history=True, renderer_checkpoint=True, **mode)
            else:
                trace.append(acquire)
                channels = names = phases[phase]
                options = dict(completion=phase, **mode)
            for i, name in enumerate(channels):
                replay = publishing and i == 1 and name == linux.CHECKPOINT
                actions = (check_repeat.history_events("history_edit", name, stale=True, **mode)
                           if phase == "restart" else check_repeat.history_events(phase, name, stale=replay, **mode))
                trace.extend(events[start:offset] + actions + events[offset+2:])
            check_repeat.check_lambda_services(trace, names, **options)
            reads = [row["bytes"] for row in trace if row["operation"] == "file.read_regular_bytes"]
            self.assertEqual(reads, [initial, initial, size] if publishing else [size] * (1 + len(channels)))
            writes = [row for row in trace if row["operation"] == "file.write_bytes_durable"]
            self.assertEqual(len(writes), int(publishing))
            if switching:
                # All three files are 520 bytes. Check every digest around the switch.
                before, after, wrong = [sha256(linux.preference_bytes(value)).hexdigest() for value in
                                        (linux.SELECTED_HISTORY, linux.SWITCH_HISTORY, linux.FALLBACK_HISTORY)]
                rows = [(i, r["sha256"]) for i, r in enumerate(trace) if r["operation"] in (
                    "file.read_regular_bytes", "file.write_bytes_durable")]
                self.assertEqual([digest for _, digest in rows], [before, before, after, after]
                                 if publishing else [after] * len(reads))
                for i, digest in rows:
                    for changed in (after if digest == before else before, wrong):
                        crossed = [*trace[:i], dict(trace[i], sha256=changed), *trace[i+1:]]
                        with self.subTest(phase=phase, at=i, changed=changed), self.assertRaises(ValueError):
                            check_repeat.check_lambda_services(crossed, names, **options)
            if publishing:
                publication, = writes
                self.assertEqual((publication["bytes"], publication["replace"]), (size, True))
                with self.assertRaises(ValueError):
                    check_repeat.check_lambda_services([r for r in trace if r is not publication], names, **options)
            else:
                publication = check_repeat.history_events(previous_edit, linux.CHECKPOINT, **mode)[-1]
            at = max(i for i, row in enumerate(trace) if row["operation"] == "file.read_regular_bytes")
            wrong_size = initial if initial != size else 329
            for wrong in ([*trace[:at], dict(trace[at], bytes=wrong_size), *trace[at+1:]],
                          [*trace[:at], dict(trace[at], sha256=draft_read[-1]["sha256"]), *trace[at+1:]],
                          [*trace[:at+1], publication, *trace[at+1:]]):
                with self.subTest(phase=phase, removing=removing, revising=revising), self.assertRaises(ValueError):
                    check_repeat.check_lambda_services(wrong, names, **options)

        for phase in ("history_bookmark", "history_stale", "history_read", "restart"):
            check_edit_phase(phase)
            check_edit_phase(phase, removing=True)
        check_edit_phase("history_unpin", removing=True)
        for phase in ("history_newer", "history_stale", "history_fresh", "history_read", "restart"):
            check_edit_phase(phase, revising=True)
            check_edit_phase(phase, revising=True, multiline=True)
        for phase in ("history_rename", "history_read", "restart"):
            check_edit_phase(phase, renaming=True)
        for phase in ("history_rename_replay", "history_read", "restart"):
            check_edit_phase(phase, replaying=True)
        for phase in (*linux.SELECTION_PAYLOADS, "history_read", "restart"):
            check_edit_phase(phase, selecting=True)
            check_edit_phase(phase, selecting=True, empty=True)
        for phase in (*linux.SWITCH_PAYLOADS, "history_read", "restart"):
            check_edit_phase(phase, switching=True)

        original = sample_layout()
        edited = linux.edited_layout(original)
        actions = check_repeat.layout_events(edited, held, previous=original)
        self.assertEqual(actions[10]["sha256"], sha256(linux.layout_store(original)).hexdigest())
        self.assertEqual(actions[12]["sha256"], sha256(linux.layout_store(edited, 2)).hexdigest())
        self.assertEqual([r["path"] for r in actions[-2:]], [linux.layout_evidence(original)["path"]] * 2)
        self.assertEqual([r["operation"] for r in actions[-2:]],
                         ["file.rooted_stage_removal_open", "file.rooted_stage_unlink_file"])
        restored = check_repeat.layout_events(original, held, modified_ms=456)
        between = events[offset+2:] + events[start:offset]

        def edit_check(commit, conflict):
            trace = events[:offset] + restored + between + commit + between + conflict + events[offset+2:]
            check_repeat.check_lambda_services(trace, [*order, linux.COMMIT, linux.COMMIT],
                                               layout=original, modified_ms=456, edit=True)

        edit_check(actions, [held])
        for i, row in enumerate(actions):
            for field in row:
                with self.subTest(action=i, field=field), self.assertRaises(ValueError):
                    edit_check([*actions[:i], dict(row, **{field: None}), *actions[i+1:]], [held])
        for stale in ([], [held, held], actions, [held, *actions[-2:]]):
            with self.assertRaises(ValueError):
                edit_check(actions, stale)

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
