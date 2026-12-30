# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Loopback protocol checks with synthetic renderer bytes and no WebView."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection
import json
import socket
from time import monotonic
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from a2e.probe_renderer import Renderer, _read


INDEX = b'<div id="root"></div><script type="module" src="/assets/app.js"></script>'
FILES = {"index.html": memoryview(INDEX), "assets/app.js": memoryview(b'const text = "hello";'),
         "assets/style.css": b"body { color: red }", "about.html": b"not the main document"}
SETUP = {"assistant": {"name": "test", "personality": ""}, "showOnStartup": False, "completedAt": None}
BRIDGE = b'{"channel":"setup:get","args":[]}'


def request(server, path="/", method="GET", body=None, **headers):
    url = urlsplit(server.address)
    conn = HTTPConnection(url.hostname, url.port, timeout=4)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        conn.close()


def setup_request(server, body=BRIDGE, **overrides):
    headers = {"Content-Type": "application/json", "Origin": server.address[:-1], **overrides}
    return request(server, "/api/bridge", "POST", body, **headers)


class RendererTests(unittest.TestCase):
    def test_only_the_exact_checkpoint_can_use_the_larger_save_allowance(self):
        host = "127.0.0.1:12345"
        save = "conversations:save"

        def post(body, expected, *, history=b"{}", channels=(save,)):
            client = Mock()
            header = (f"POST /api/bridge HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                      f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode()
            client.recv.side_effect = [header + body[:512], body[512:]]
            return _read(client, host, SETUP, guest_channels=channels, history=history, checkpoint=expected)

        def checkpoint(size):
            template = b'{"channel":"conversations:save","args":[{"pinned":[{"title":""}]},"receipt"]}'
            return template.replace(b'""', b'"' + b'a' * (size - len(template)) + b'"')

        for length in (512, 513, 516, 1024):
            body = checkpoint(length)
            with self.subTest(length=length):
                self.assertEqual(post(body, body), (save, body))
                with self.assertRaises(ValueError):
                    post(body.replace(b'aaa', b'bbb', 1), body)
                with self.assertRaises(ValueError):
                    post(body, None)
                with self.assertRaises(ValueError):
                    post(body, body, history=None)
                with self.assertRaises(ValueError):
                    post(body, body, channels=())
        for body in (checkpoint(1025), BRIDGE.ljust(516)):
            with self.assertRaises(ValueError):
                post(body, body, channels=(save, "surface:commit-layout"))
        with self.assertRaises(ValueError):
            post(BRIDGE.ljust(513), checkpoint(516))
        self.assertIsNone(post(BRIDGE.ljust(512), checkpoint(516)))

    def test_history_body_and_checkpoint_permission_change_together(self):
        # At the instant sendall hands its last byte to the browser, the
        # browser can already submit a save on a second connection.
        body = b'{"channel":"conversations:load","args":[]}'
        for fail in (False, True):
            with self.subTest(fail=fail):
                server = Renderer(FILES, SETUP)
                server._host = "127.0.0.1:12345"
                server._history = b'{"ok":true,"result":{"revision":4}}'
                client = Mock()
                client.recv.return_value = (
                    f"POST /api/bridge HTTP/1.1\r\nHost: {server._host}\r\nOrigin: http://{server._host}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
                server._clients.add(client)

                def send(data):
                    if data == server._history:
                        self.assertTrue(server._lock.locked())
                        self.assertEqual(server._history_requests, 0)
                        if fail:
                            raise BrokenPipeError

                client.sendall.side_effect = send
                server._serve(client)
                self.assertEqual(client.sendall.call_args.args, (server._history,))
                self.assertEqual(server._history_requests, 0 if fail else 1)
                self.assertEqual(server._bytes, 0 if fail else len(server._history))
                self.assertEqual(server._rejected, int(fail))
                self.assertFalse(server._lock.locked())

    def test_main_document_assets_and_only_the_guest_setup(self):
        with Renderer(FILES, SETUP) as server:
            self.assertRegex(server.address, r"^http://127\.0\.0\.1:[1-9][0-9]*/$")
            status, headers, body = request(server)
            self.assertEqual((status, body), (200, INDEX))
            self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
            self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
            self.assertEqual(headers["Cross-Origin-Resource-Policy"], "same-origin")
            status, headers, script = request(server, "/assets/app.js")
            self.assertEqual((status, script), (200, FILES["assets/app.js"]))
            self.assertEqual(headers.get_content_type(), "text/javascript")
            status, headers, reply = setup_request(server)
            self.assertEqual((status, headers.get_content_type()), (200, "application/json"))
            self.assertEqual(json.loads(reply), {"ok": True, "result": SETUP})
        evidence = json.loads(json.dumps(server.receipt()))
        self.assertEqual(evidence["files"], {k: sha256(FILES[k]).hexdigest()
                                           for k in ("index.html", "assets/app.js")})
        self.assertEqual(evidence["setup_requests"], 1)
        self.assertEqual(evidence["bytes"], len(body) + len(script) + len(reply))
        self.assertEqual((evidence["requests"], evidence["rejected"]), (3, 0))

    def test_static_only_rejects_setup_and_nonliteral_targets(self):
        with Renderer(FILES, None) as server:
            self.assertEqual(setup_request(server)[0], 403)
            for target in ("//assets/app.js", "/assets/../index.html", "/assets/%2e%2e/index.html",
                           "/assets/app.js?x", "/about.html", "/etc/passwd", "/api/events",
                           "http://127.0.0.1/assets/app.js", "/assets/missing"):
                with self.subTest(target=target):
                    status, headers, body = request(server, target)
                    self.assertEqual(status, 403)
                    self.assertIsNone(headers["Location"])
                    self.assertNotIn(target.encode(), body)
            self.assertEqual(request(server, Host="localhost")[0], 403)
            self.assertEqual(request(server, Origin="https://other.invalid")[0], 403)
        self.assertEqual(server.receipt()["files"], {})
        self.assertEqual(server.receipt()["setup_requests"], 0)

    def test_no_generic_bridge_or_cross_origin_post(self):
        with Renderer(FILES, SETUP) as server:
            for body in (b'{"channel":"setup:complete","args":[]}', b'{"channel":"setup:get","args":[1]}',
                         b'{"channel":"other","channel":"setup:get","args":[]}',
                         b'{"channel":"setup:get","args":[],"extra":true}', b"bad json", b"x" * 513):
                with self.subTest(body=body[:60]):
                    self.assertEqual(setup_request(server, body)[0], 403)
            for bad in ({"Origin": "null"}, {"Origin": "http://127.0.0.1:1"}, {"Host": "other.invalid"},
                        {"Content-Type": "text/plain"}, {"Transfer-Encoding": "chunked"}):
                with self.subTest(headers=bad):
                    self.assertEqual(setup_request(server, **bad)[0], 403)
            self.assertEqual(request(server, "/api/bridge", "POST", BRIDGE,
                                     **{"Content-Type": "application/json"})[0], 403)
            self.assertEqual(request(server, "/api/bridge")[0], 403)
        self.assertEqual(server.receipt()["setup_requests"], 0)

    def test_header_refusal_finishes_even_when_the_post_body_is_still_arriving(self):
        with Renderer(FILES, SETUP) as server:
            url = urlsplit(server.address)
            with socket.create_connection((url.hostname, url.port), timeout=2) as client:
                header = (f"POST /api/bridge HTTP/1.1\r\nHost: {url.netloc}\r\nOrigin: null\r\n"
                          "Content-Type: application/json\r\nContent-Length: 6144\r\n\r\n")
                client.sendall(header.encode() + b"x" * 6144)
                with client.makefile("rb") as stream:
                    headers, body = stream.read().split(b"\r\n\r\n")
                self.assertTrue(headers.startswith(b"HTTP/1.1 403 Forbidden"))
                self.assertIn(f"Content-Length: {len(body)}".encode(), headers)
                self.assertEqual(json.loads(body)["ok"], False)
        self.assertEqual(server.receipt()["rejected"], 1)
        self.assertEqual(server.receipt()["setup_requests"], 0)

    def test_ambiguous_or_oversized_requests_are_never_served(self):
        with Renderer(FILES, None) as server:
            target = urlsplit(server.address)
            for extra in (b"Host: other", b"X-Test: " + b"x" * 8200, b"Content-Length: 2",
                          b"Upgrade: websocket", b"Expect: 100-continue"):
                with socket.create_connection((target.hostname, target.port), timeout=3) as sock:
                    sock.sendall(b"GET / HTTP/1.1\r\nHost: " + target.netloc.encode()
                                 + b"\r\n" + extra + b"\r\n\r\n")
                    self.assertTrue(sock.recv(200).startswith(b"HTTP/1.1 403"))
        self.assertEqual(server.receipt()["files"], {})
        self.assertEqual(server.receipt()["rejected"], 5)

    def test_parallel_module_load_and_teardown_with_an_idle_client(self):
        assets = {f"assets/m{i}.js": bytes([i]) * 262144 for i in range(16)}
        with Renderer({**FILES, **assets}, None) as server:
            target = urlsplit(server.address)
            idle = socket.create_connection((target.hostname, target.port), timeout=3)
            self.addCleanup(idle.close)
            idle.sendall(b"GET / HTTP/1.1\r\n")
            with ThreadPoolExecutor(max_workers=8) as pool:
                replies = pool.map(lambda name: request(server, "/" + name), assets)
                for reply, data in zip(replies, assets.values(), strict=True):
                    self.assertEqual((reply[0], reply[2]), (200, data))
            started = monotonic()
        self.assertLess(monotonic() - started, 1.5)
        self.assertEqual(set(server.receipt()["files"]), set(assets))
        with self.assertRaises(OSError):
            socket.create_connection((target.hostname, target.port), timeout=1).close()

    def test_invalid_setup_or_inventory_cannot_be_published(self):
        for setup in ({}, {"showOnStartup": 1}, {"showOnStartup": True, "x": "x" * 4096}):
            with self.assertRaises(ValueError):
                Renderer(FILES, setup)
        for files in ({}, {"index.html": b""}, {**FILES, "assets/../app.js": b"bad"}):
            with self.assertRaises(ValueError):
                Renderer(files, None)

    def test_budget_is_per_session_and_counts_bytes_not_elements(self):
        with patch("a2e.probe_renderer._OUTPUT", 8):
            with self.assertRaises(ValueError):
                Renderer({"index.html": memoryview(bytes(16)).cast("I")}, None)
            with Renderer({"index.html": b"1234"}, None) as server:
                self.assertEqual([request(server)[0] for _ in range(3)], [200, 200, 403])
            self.assertEqual(server.receipt()["bytes"], 8)
            self.assertEqual(server.receipt()["rejected"], 1)
            with self.assertRaises(ValueError):
                with server:
                    self.fail("a spent renderer must not be reused")
