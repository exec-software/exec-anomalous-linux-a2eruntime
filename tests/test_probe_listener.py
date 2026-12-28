# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Test idle listeners and the bounded health and renderer exchanges."""

import os
from hashlib import sha256
import socket
import unittest
from unittest.mock import patch

from a2e.probe_listener import HealthListener, Listener


HOST = "127.0.0.1"


class ListenerTests(unittest.TestCase):
    def test_one_idle_wait_then_one_empty_ready_set(self):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            listener = Listener(sock)
            handle, _ = listener.listen(*sock.getsockname(), 512)
            listener.set_blocking(handle, False)
            with self.assertRaises(ValueError):
                listener.wait_idle(100)
            listener.watch(handle, 1)
            for timeout in (-1, 0, 99, 101, 100.0, True):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    listener.wait_idle(timeout)
            with self.assertRaises(ValueError):
                listener.next_ready()
            self.assertEqual(listener.wait_idle(100), (0, ""))
            self.assertEqual(listener.next_ready(), (0, ""))
            with self.assertRaises(ValueError):
                listener.next_ready()
            with self.assertRaises(ValueError):
                listener.wait_idle(100)

    def test_unexpected_readiness_never_produces_an_idle_reply(self):
        with socket.socket() as sock, patch("select.poll") as poll:
            sock.bind((HOST, 0))
            listener = Listener(sock)
            handle, _ = listener.listen(*sock.getsockname(), 512)
            listener.set_blocking(handle, False)
            listener.watch(handle, 1)
            poll.return_value.poll.return_value = [(sock.fileno(), 1)]
            with self.assertRaises(ValueError):
                listener.wait_idle(100)
            with self.assertRaises(ValueError):
                listener.next_ready()
            with self.assertRaises(ValueError):
                listener.wait_idle(100)
            poll.return_value.poll.assert_called_once_with(100)

    def test_one_listen_on_the_reserved_port_and_caller_cleanup(self):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            address = sock.getsockname()
            listener = Listener(sock)
            handle, error = listener.listen(*address, 512)
            self.assertEqual(error, "")
            self.assertGreater(handle, 0)
            self.assertNotEqual(handle, sock.fileno())
            self.assertEqual(sock.getsockname(), address)
            self.assertEqual(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)
            with self.assertRaises(ValueError):
                listener.listen(*address, 512)
            with self.assertRaises(ValueError):
                Listener(sock)
            self.assertEqual(listener.set_blocking(handle, False), (0, ""))
            self.assertFalse(os.get_blocking(sock.fileno()))
            self.assertEqual(listener.watch(handle, 1), (1, ""))
            with self.assertRaises(ValueError):
                listener.watch(handle, 1)
        with socket.socket() as released:
            released.bind(address)

    def test_invalid_requests_cannot_start_a_listener(self):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            _, port = sock.getsockname()
            listener = Listener(sock)
            for args in (("0.0.0.0", port, 512), ("localhost", port, 512), (HOST, 0, 512),
                         (HOST, port + 1, 512), (HOST, float(port), 512), (HOST, port, 1),
                         (HOST, port, 512.0)):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    listener.listen(*args)
                self.assertEqual(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 0)
                self.assertIsNone(listener.handle)
        with self.assertRaises(ValueError):
            listener.listen(HOST, port, 512)

    def test_unbound_or_wrong_transport_is_refused(self):
        with socket.socket() as unbound, socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((HOST, 0))
            for candidate in (None, unbound, udp):
                with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                    Listener(candidate)

    def test_operations_require_the_exact_handle_and_order(self):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            listener = Listener(sock)
            with self.assertRaises(ValueError):
                listener.set_blocking(0, False)
            handle, _ = listener.listen(*sock.getsockname(), 512)
            with self.assertRaises(ValueError):
                listener.watch(handle, 1)
            for token, mode in ((handle + 1, False), (handle, True), (handle, 0), (float(handle), False)):
                with self.assertRaises(ValueError):
                    listener.set_blocking(token, mode)
                self.assertTrue(os.get_blocking(sock.fileno()))
            listener.set_blocking(handle, False)
            with self.assertRaises(ValueError):
                listener.set_blocking(handle, False)
            for token, mask in ((handle + 1, 1), (handle, 0), (handle, True), (handle, 2), (handle, 3)):
                with self.assertRaises(ValueError):
                    listener.watch(token, mask)
            sock.setblocking(True)
            with self.assertRaises(ValueError):
                listener.watch(handle, 1)
        with self.assertRaises(ValueError):
            listener.watch(handle, 1)


class HealthListenerTests(unittest.TestCase):
    RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nantimatter-next"

    def new_listener(self, clients=1, **options):
        sock = self.enterContext(socket.socket())
        sock.bind((HOST, 0))
        listener = HealthListener(sock, clients=clients, **options)
        self.addCleanup(listener.close)
        handle, _ = listener.listen(*sock.getsockname(), 512)
        listener.set_blocking(handle, False)
        listener.watch(handle, 1)
        return sock, listener, handle

    def receive(self, reservation=None, *, path="/healthz"):
        sock, listener, handle = reservation or self.new_listener()
        def call(name, first=0, second=0):
            value, error = listener.exchange("net." + name, first, second, b"")
            self.assertEqual(error, "")
            return value
        self.assertEqual(call("wait", 100), 1)
        self.assertEqual(call("next_ready"), handle * 8 + 1)
        peer = call("accept", handle)
        self.assertNotIn(peer, (0, handle, sock.fileno()))
        with self.assertRaises(ValueError):
            call("set_blocking", handle)
        self.assertEqual(call("set_blocking", peer), 0)
        self.assertEqual(call("set_no_delay", peer, 1), 1)
        self.assertEqual(call("peer_address", peer), "%s:%s" % listener._client.getsockname())
        self.assertEqual(call("watch", peer, 1), 2)
        self.assertEqual(call("accept", handle), 0)
        self.assertEqual(call("next_ready"), 0)
        self.assertEqual(call("wait", 100), 1)
        self.assertEqual(call("next_ready"), peer * 8 + 1)
        host, port = sock.getsockname()
        expected = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
        with self.assertRaises(ValueError):
            call("receive", peer, 128)
        self.assertEqual(call("receive", peer, 65536), len(expected))
        self.assertEqual(call("received"), expected)
        self.assertEqual(call("next_ready"), 0)
        return sock, listener, peer

    def test_repeat_uses_fresh_peers_on_one_listener_and_stops_after_two(self):
        reservation = self.new_listener(2)
        old_peer = None
        for exchange in (1, 2):
            sock, listener, peer = self.receive(reservation)
            self.assertIsNone(listener.response)
            self.assertFalse(listener.complete)
            if old_peer is not None:
                self.assertNotEqual(peer, old_peer)
                with self.assertRaises(ValueError):
                    listener.exchange("net.send_some", old_peer, 0, self.RESPONSE)
            self.assertEqual(listener.exchange("net.send_some", peer, 0, self.RESPONSE),
                             (len(self.RESPONSE), ""))
            self.assertEqual(listener.response["sha256"], sha256(self.RESPONSE).hexdigest())
            self.assertEqual(listener.exchange("net.unwatch", peer, 0, b""), (1, ""))
            with self.assertRaises(ValueError):
                listener.exchange("net.wait", 100, 0, b"")
            self.assertEqual(listener.exchange("net.close", peer, 0, b""), (1, ""))
            self.assertEqual((listener._peer.fileno(), listener._client.fileno()), (-1, -1))
            self.assertTrue(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
            self.assertEqual(listener.complete, exchange == 2)
            with self.assertRaises(ValueError):
                listener.exchange("net.close", peer, 0, b"")
            old_peer = peer
        for op, first, payload in (("net.wait", 100, b""), ("net.accept", listener.handle, b""),
                                   ("net.send_some", peer, self.RESPONSE)):
            with self.subTest(op=op), self.assertRaises(ValueError):
                listener.exchange(op, first, 0, payload)

    def test_repeat_cannot_rearm_after_failed_first_eof(self):
        _, listener, peer = self.receive(self.new_listener(2))
        listener.exchange("net.send_some", peer, 0, self.RESPONSE)
        listener._peer.sendall(b"x")
        listener.exchange("net.unwatch", peer, 0, b"")
        with self.assertRaises(ValueError):
            listener.exchange("net.close", peer, 0, b"")
        with self.assertRaises(ValueError):
            listener.exchange("net.wait", 100, 0, b"")
        self.assertFalse(listener.complete)

    def test_client_count_is_bounded(self):
        for clients in (0, 3, True, 2.0):
            with self.subTest(clients=clients), self.assertRaises(ValueError):
                self.new_listener(clients)

    def test_index_requires_one_client_and_bounded_immutable_bytes(self):
        for clients, index in ((2, b"x"), (1, b""), (1, b"x" * 2049), (1, "x"), (1, bytearray(b"x"))):
            with self.subTest(clients=clients, kind=type(index), size=len(index)), self.assertRaises(ValueError):
                self.new_listener(clients, index=index)

    @staticmethod
    def padded_reply(body, size):
        header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nX-Pad: ".encode()
        return header.ljust(size - len(body) - 4, b"x") + b"\r\n\r\n" + body

    def test_asset_response_crosses_socket_buffers_and_closes_at_eof(self):
        name = "assets/main-A3b57_1Z.js"
        body = bytes(range(256)) * 8192
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript; charset=utf-8\r\n"
                b"Content-Length: 2097152\r\nX-Pad: ")
        reply = head.ljust(1020, b"x") + b"\r\n\r\n" + body
        _, listener, peer = self.receive(self.new_listener(index=body, asset=name), path="/" + name)
        listener._peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
        self.assertEqual(listener.exchange("net.send_some", peer, 0, reply), (len(reply), ""))
        self.assertEqual(listener.response["sha256"], sha256(reply).hexdigest())
        self.assertEqual(listener.response["body_sha256"], sha256(body).hexdigest())
        listener.exchange("net.unwatch", peer, 0, b"")
        listener.exchange("net.close", peer, 0, b"")
        self.assertTrue(listener.complete)

    def test_asset_selection_and_mime_are_exact(self):
        name = "assets/main-A3b57_1Z.css"
        for target in ("../" + name, "/" + name, name + "?v=2", "assets/x.js", "assets/" + "x" * 50 + name[7:]):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.new_listener(index=b"x", asset=target)
        for body in (None, b"", b"x" * (2097152 + 1)):
            with self.assertRaises(ValueError):
                self.new_listener(index=body, asset=name)
        _, listener, peer = self.receive(self.new_listener(index=b"x", asset=name), path="/" + name)
        bad = (b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript; charset=utf-8\r\n"
               b"Content-Length: 1\r\n\r\nx")
        with self.assertRaisesRegex(ValueError, "content type"):
            listener.exchange("net.send_some", peer, 0, bad)
        with self.assertRaises(ValueError):
            listener.exchange("net.send_some", peer, 0, bad.replace(b"javascript", b"css"))

    def test_session_serves_frozen_index_and_assets_on_distinct_peers(self):
        files = {"assets/a-AbCd_123.js": b"script", "assets/b-DefGh_12.css": b"style"}
        targets = [(None, b"index"), *files.items()]
        reservation = self.new_listener(index=b"index", session=files)
        files.clear()
        peers = set()
        for position, (asset, body) in enumerate(targets):
            sock, listener, peer = self.receive(reservation, path="/" + (asset or ""))
            self.assertNotIn(peer, peers)
            self.assertTrue(listener.session)
            self.assertIsNone(listener.response)
            self.assertEqual((listener.asset, listener.index), (asset, body))
            mime = "html" if not asset else "javascript" if asset.endswith(".js") else "css"
            reply = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                     f"Content-Type: text/{mime}; charset=utf-8\r\n\r\n").encode() + body
            for previous in peers:
                with self.assertRaises(ValueError):
                    listener.exchange("net.send_some", previous, 0, reply)
            peers.add(peer)
            self.assertEqual(listener.exchange("net.send_some", peer, 0, reply), (len(reply), ""))
            self.assertEqual(listener.response["sha256"], sha256(reply).hexdigest())
            listener.exchange("net.unwatch", peer, 0, b"")
            self.assertEqual((listener.asset, listener.index), (asset, body))
            listener.exchange("net.close", peer, 0, b"")
            self.assertTrue(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
            self.assertEqual(listener.complete, position + 1 == len(targets))
        with self.assertRaises(ValueError):
            listener.exchange("net.wait", 100, 0, b"")

    def test_session_only_advances_after_verified_eof(self):
        files = {"assets/a-AbCd_123.js": b"script"}
        _, listener, peer = self.receive(self.new_listener(index=b"index", session=files), path="/")
        listener.exchange("net.send_some", peer, 0, self.padded_reply(b"index", 128))
        listener._peer.sendall(b"x")
        listener.exchange("net.unwatch", peer, 0, b"")
        with self.assertRaises(ValueError):
            listener.exchange("net.close", peer, 0, b"")
        self.assertEqual((listener.asset, listener.index), (None, b"index"))
        with self.assertRaises(ValueError):
            listener.exchange("net.wait", 100, 0, b"")

    def test_session_checks_count_order_and_aggregate_before_listen(self):
        a, b = "assets/a-AbCd_123.js", "assets/b-AbCd_123.js"
        full = b"x" * (2 << 20)
        largest = {f"assets/a{i:02d}-AbCd_123.js": b"x" for i in range(19)}
        self.new_listener(index=b"x", session=largest)
        self.new_listener(index=b"x", session={a: full, b: full[:-1]})
        bad = ({}, {a: b""}, {a: bytearray(b"x")}, {a: full + b"x"}, {a: full, b: full},
               {b: b"x", a: b"x"}, {"index.html": b"x"}, {"../" + a: b"x"}, {**largest, b: b"x"})
        for i, session in enumerate(bad):
            with self.subTest(i=i), self.assertRaises(ValueError):
                self.new_listener(index=b"x", session=session)
        for options in ({}, {"index": b"x", "asset": a}, {"index": b"x", "clients": 2}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.new_listener(session={a: b"x"}, **options)

    def test_index_inclusive_limits_and_close_after_one_client(self):
        for index, size in ((b"x", 128), (b"y" * 2048, 2816)):
            with self.subTest(size=size):
                _, listener, peer = self.receive(self.new_listener(index=index), path="/")
                reply = self.padded_reply(index, size)
                self.assertEqual(listener.exchange("net.send_some", peer, 0, reply), (size, ""))
                self.assertEqual(listener.response, dict(status=200, sha256=sha256(reply).hexdigest(),
                                                         body_sha256=sha256(index).hexdigest(), body_bytes=len(index)))
                self.assertFalse(listener.complete)
                self.assertEqual(listener.exchange("net.unwatch", peer, 0, b""), (1, ""))
                self.assertEqual(listener.exchange("net.close", peer, 0, b""), (1, ""))
                self.assertTrue(listener.complete)
                with self.assertRaises(ValueError):
                    listener.exchange("net.wait", 100, 0, b"")

    def test_index_refuses_wrong_body_framing_and_oversize_without_retry(self):
        index = b"x" * 1577
        reply = self.padded_reply(index, 2035)
        for bad in (self.RESPONSE, reply[:-1] + b"y", reply.replace(b"200", b"404"),
                    reply.replace(b"1577", b"1576"), reply.replace(b"X-Pad: ", b"Transfer-Encoding: "),
                    reply.replace(b"X-Pad:", b"Content-Length: 1577\r\nX-Pad:"), self.padded_reply(index, 2817)):
            with self.subTest(size=len(bad), header=bad[:60]):
                _, listener, peer = self.receive(self.new_listener(index=index), path="/")
                for attempt in (bad, reply):
                    with self.assertRaises(ValueError):
                        listener.exchange("net.send_some", peer, 0, attempt)
                self.assertIsNone(listener.response)
                self.assertFalse(listener.complete)

    def test_health_reads_real_response_and_requires_eof(self):
        sock, listener, peer = self.receive()
        self.assertIsNone(listener.response)
        self.assertEqual(listener.exchange("net.send_some", peer, 0, self.RESPONSE),
                         (len(self.RESPONSE), ""))
        self.assertEqual(listener.response["sha256"], sha256(self.RESPONSE).hexdigest())
        self.assertFalse(listener.complete)
        with self.assertRaises(ValueError):
            listener.exchange("net.close", peer, 0, b"")
        self.assertEqual(listener.exchange("net.unwatch", peer, 0, b""), (1, ""))
        self.assertEqual(listener.exchange("net.close", peer, 0, b""), (1, ""))
        self.assertTrue(listener.complete)
        with self.assertRaises(ValueError):
            listener.exchange("net.wait", 100, 0, b"")
        listener.close()
        self.assertNotEqual(sock.fileno(), -1)

    def test_bad_responses_are_terminal(self):
        for body in (b"", b"x" * 1025, self.padded_reply(b"antimatter-next", 1025),
                     self.RESPONSE[:-1], self.RESPONSE.replace(b"200", b"500"),
                     self.RESPONSE.replace(b"15", b"14"),
                     self.RESPONSE.replace(b"15", b"15\r\nContent-Length: 15"),
                     self.RESPONSE.replace(b"15", b"15\r\nTransfer-Encoding: chunked")):
            with self.subTest(body=body[:55]):
                _, listener, peer = self.receive()
                for attempt in (body, self.RESPONSE):
                    with self.assertRaises(ValueError):
                        listener.exchange("net.send_some", peer, 0, attempt)
                self.assertIsNone(listener.response)
                self.assertFalse(listener.complete)

    def test_only_the_fixed_client_is_accepted(self):
        sock, listener, handle = self.new_listener()
        with socket.create_connection(sock.getsockname(), timeout=2):
            listener.exchange("net.wait", 100, 0, b"")
            listener.exchange("net.next_ready", 0, 0, b"")
            with self.assertRaises(ValueError):
                listener.exchange("net.accept", handle, 0, b"")
            listener.close()
            self.assertEqual((listener._peer.fileno(), listener._client.fileno()), (-1, -1))

    def test_extra_bytes_before_eof_are_refused(self):
        _, listener, peer = self.receive()
        listener.exchange("net.send_some", peer, 0, self.RESPONSE)
        listener._peer.sendall(b"x")
        listener.exchange("net.unwatch", peer, 0, b"")
        with self.assertRaises(ValueError):
            listener.exchange("net.close", peer, 0, b"")
        self.assertFalse(listener.complete)

    def test_invalid_messages_never_connect(self):
        _, listener, _ = self.new_listener()
        for args in (("net.next_ready", 0, 0, b""), ("net.wait", 100.0, 0, b""),
                     ("net.wait", 100, False, b""), ("net.wait", 99, 0, b""),
                     ("net.wait", 100, 0, b"x"), ("net.wait", 100, 0, "")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                listener.exchange(*args)
            self.assertIsNone(listener._client)

    def test_close_on_abandoned_exchange_preserves_reservation(self):
        sock, listener, _ = self.receive()
        listener.close()
        listener.close()
        self.assertEqual((listener._peer.fileno(), listener._client.fileno()), (-1, -1))
        self.assertFalse(listener.complete)
        self.assertEqual(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)
