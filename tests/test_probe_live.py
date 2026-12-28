# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Use real concurrent browser sockets and a scripted guest without a GUI."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import RemoteDisconnected
import json
import socket
from threading import Event
import unittest
from unittest.mock import Mock, patch

from a2e.probe_live import LiveRenderer
from test_probe_renderer import request, setup_request


SCRIPT = "assets/main-12345678.js"
FONT = "assets/text-abcdefgh.ttf"
FILES = {"index.html": b"page", SCRIPT: b"alert(1)", FONT: b"\0\xff\x80\0"}
SETUP = {"showOnStartup": True}
PROFILE = '{"name":"","pronouns":"","about":"","updatedAt":0}'
USER_GET = b'{"channel":"user:get","args":[]}'


def start(listener):
    handle, _ = listener.listen("127.0.0.1", listener.port, 512)
    listener.set_blocking(handle, False)
    listener.watch(handle, 1)
    return handle


def exchange(listener, name, *, bad=None):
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
    if (wire != f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{listener.port}\r\nConnection: close\r\n\r\n"
            or len(wire) != length or listener.names[listener.slot] != name):
        raise AssertionError("wrong browser request")
    net("next_ready")
    body = FILES[name]
    mime = {SCRIPT: "text/javascript; charset=utf-8", FONT: "font/ttf"}.get(name, "text/html; charset=utf-8")
    payload = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nContent-Type: {mime}\r\n"
               "X-From-Guest: yes\r\nConnection: close\r\n\r\n").encode() + body
    net("send_some", peer, payload=bad or payload)
    net("unwatch", peer)
    net("close", peer)
    return peer


class LiveTests(unittest.TestCase):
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
                                 (2, 1, 5))
                self.assertEqual(record["bytes"], sum(map(len, FILES.values())) + len(reply[2]) + 2 * len(body))
                self.assertEqual(record["bridge_sha256"], {"setup:get": sha256(reply[2]).hexdigest(),
                                                           "user:get": sha256(body).hexdigest()})
                server.server["user_json_absent"] = False
            with self.assertRaisesRegex(ValueError, "missing fresh profile evidence"):
                server.receipt()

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
