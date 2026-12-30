# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""One loopback listen on a socket owned and closed by the Linux probe."""

from hashlib import sha256
from itertools import count
import os
import re
import select
import socket
import time


# Keep guest handles distinct from Linux file descriptors and state lock tokens.
_handles = count(1 << 32)


class Listener:
    """Activate the caller's reserved IPv4 port without ever accepting a peer."""

    def __init__(self, reservation):
        if (not isinstance(reservation, socket.socket) or reservation.fileno() < 0
                or reservation.family != socket.AF_INET
                or reservation.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                or reservation.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP
                or reservation.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise ValueError("expected an unactivated IPv4 TCP reservation")
        self._endpoint = reservation.getsockname()
        if self._endpoint[0] != "127.0.0.1" or not self._endpoint[1]:
            raise ValueError("expected a bound loopback port")
        self._socket = reservation
        self.handle = None
        self._nonblocking = False
        self._watch = None
        self._waited = False
        self._drained = False

    @property
    def watching(self):
        return self._watch is not None and self._socket.fileno() >= 0

    def listen(self, host, port, backlog):
        sock = self._socket
        if (self.handle is not None or type(host) is not str or type(port) is not int
                or type(backlog) is not int or backlog != 512 or (host, port) != self._endpoint
                or sock.fileno() < 0 or sock.getsockname() != self._endpoint
                or sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise ValueError("unexpected or repeated loopback listen")
        sock.listen(backlog)
        if not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
            raise ValueError("loopback socket did not enter listening state")
        self.handle = next(_handles)
        return self.handle, ""

    def _check(self, handle):
        if (type(handle) is not int or handle != self.handle or self._socket.fileno() < 0
                or self._socket.getsockname() != self._endpoint
                or not self._socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise ValueError("unbound loopback listener")

    def set_blocking(self, handle, blocking):
        self._check(handle)
        if self._nonblocking or blocking is not False:
            raise ValueError("expected one nonblocking transition")
        self._socket.setblocking(False)
        if os.get_blocking(self._socket.fileno()):
            raise ValueError("listener is still blocking")
        self._nonblocking = True
        return 0, ""  # The SDK returns the selected blocking mode.

    def watch(self, handle, mask):
        self._check(handle)
        if (not self._nonblocking or os.get_blocking(self._socket.fileno())
                or type(mask) is not int or mask != 1 or self._watch is not None):
            raise ValueError("expected one readable watch on a nonblocking listener")
        self._watch = select.poll()
        self._watch.register(self._socket, select.POLLIN)
        return 1, ""  # One handle in this task's watch set.

    def wait_idle(self, timeout_ms):
        """Wait once on the private nonblocking listener without accepting a peer."""
        if (not self.watching or self._waited or type(timeout_ms) is not int
                or timeout_ms != 100 or os.get_blocking(self._socket.fileno())):
            raise ValueError("unexpected idle listener wait")
        self._check(self.handle)
        self._waited = True
        if self._watch.poll(timeout_ms):
            raise ValueError("expected an idle loopback listener")
        self._drained = True
        return 0, ""

    def next_ready(self):
        """An idle wait leaves an empty ready set. Do not poll the socket again."""
        if not self.watching or not self._drained:
            raise ValueError("no pending idle wait result")
        self._check(self.handle)
        self._drained = False
        return 0, ""


def _asset_name(name, *, live=False):
    return (type(name) is str and len(name) <= 68 and
            re.fullmatch(r"assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8}\.(?:js|css|ttf)", name) and
            (live or not name.endswith(".ttf")))


def session_members(names, *, live=False):
    """Freeze the signed order before the listener or state grant can be used."""
    if (type(names) not in (list, tuple) or not 1 <= len(names) <= 19 or
            not all(_asset_name(name, live=live) for name in names) or list(names) != sorted(set(names))):
        raise ValueError("invalid renderer session members")
    return tuple(names)


class HealthListener(Listener):
    """Serve a bounded sequence of fixed requests on the same private listener."""

    live = False

    def __init__(self, reservation, *, clients=1, index=None, asset=None, session=None):
        super().__init__(reservation)
        if type(clients) is not int or clients not in (1, 2):
            raise ValueError("invalid health client count")
        if asset is not None and (index is None or not _asset_name(asset)):
            raise ValueError("invalid renderer asset")
        maximum = 2 << 20 if asset else 2048
        if index is not None and (clients != 1 or type(index) is not bytes or not 0 < len(index) <= maximum):
            raise ValueError("invalid renderer index or asset")
        self.session = session is not None
        if self.session:
            if index is None or asset is not None or not isinstance(session, dict):
                raise ValueError("invalid renderer session")
            names = session_members(list(session), live=self.live)
            pending = tuple((name, session[name]) for name in names)
            if (any(type(body) is not bytes or not 0 < len(body) <= 2 << 20 for _, body in pending) or
                    len(index) + sum(len(body) for _, body in pending) > 4 << 20):
                raise ValueError("invalid renderer session data")
            self._pending = iter(pending)
            clients += len(pending)
        self._remaining = clients
        self._client = self._peer = self._token = self._received = None
        self._step = 0
        self.response = None
        self.complete = False
        self._select(asset, index)

    def _select(self, asset, index):
        self.index, self.asset = index, asset
        path = "/" + (asset or "") if index is not None else "/healthz"
        self._request = (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{self._endpoint[1]}\r\n"
                         "Connection: close\r\n\r\n").encode("ascii")

    def close(self):
        # The caller owns the reservation. Dispose of both ends on any exit.
        try:
            if self._peer is not None:
                self._peer.close()
        finally:
            if self._client is not None:
                self._client.close()

    def _poll_one(self, sock):
        if self._watch.poll(100) != [(sock.fileno(), select.POLLIN)]:
            raise ValueError("expected exactly one readable health socket")
        return 1

    def _connect(self):
        self._received = self.response = None
        self._client = socket.create_connection(self._endpoint, timeout=2)
        return self._poll_one(self._socket)

    def _accept(self):
        self._peer, address = self._socket.accept()
        if (address != self._client.getsockname() or self._peer.getsockname() != self._client.getpeername()
                or address[0] != "127.0.0.1"):
            raise ValueError("unexpected health client")
        self._token = next(_handles)
        return self._token

    def _nonblocking_peer(self):
        self._peer.setblocking(False)
        if os.get_blocking(self._peer.fileno()):
            raise ValueError("health connection is still blocking")
        return 0

    def _no_delay(self):
        self._peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self._peer.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 1:
            raise ValueError("health connection did not enable TCP_NODELAY")
        return 1

    def _address(self):
        address = self._peer.getpeername()
        if address != self._client.getsockname():
            raise ValueError("health peer changed")
        return "%s:%s" % address

    def _watch_peer(self):
        self._watch.register(self._peer, select.POLLIN)
        return 2

    def _empty_queue(self):
        try:
            extra, _ = self._socket.accept()
        except BlockingIOError:
            return 0
        extra.close()
        raise ValueError("unexpected concurrent health client")

    def _send_request(self):
        self._client.sendall(self._request)
        return self._poll_one(self._peer)

    def _receive(self):
        # The SDK asks for 65536 bytes. Only the fixed request may be delivered.
        data = self._peer.recv(len(self._request) + 1)
        if data != self._request:
            raise ValueError("unexpected health request bytes")
        self._received = data.decode("utf-8")
        return len(data)

    def _transfer_asset(self, payload):
        """Drain the private client between nonblocking writes of a single guest response."""
        data = bytearray()
        remaining = memoryview(payload)
        deadline = time.monotonic() + 3
        while remaining:
            if time.monotonic() >= deadline:
                raise ValueError("renderer response timed out")
            # Drain each accepted prefix before offering more. Neither endpoint
            # needs enough kernel buffer space for the entire response.
            try:
                written = self._peer.send(remaining[:65536])
            except BlockingIOError:
                select.select([], [self._peer], [], 0.05)
                continue
            if written <= 0:
                raise ValueError("renderer write made no progress")
            remaining = remaining[written:]
            while written:
                chunk = self._client.recv(written)
                if not chunk or time.monotonic() >= deadline:
                    raise ValueError("incomplete renderer response")
                data.extend(chunk)
                written -= len(chunk)
        return data

    def _response_limit(self):
        return (2 << 20) + 1024 if self.asset else 1024 if self.index is None else 2816

    def _send_response(self, payload):
        expected = b"antimatter-next" if self.index is None else self.index
        if not 0 < len(payload) <= self._response_limit():
            raise ValueError("invalid or partial health response")
        if self.asset:
            data = self._transfer_asset(payload)
        else:
            if self._peer.send(payload) != len(payload):
                raise ValueError("invalid or partial health response")
            data = bytearray()
        while len(data) < len(payload):
            chunk = self._client.recv(len(payload) - len(data))
            if not chunk:
                raise ValueError("incomplete health response")
            data.extend(chunk)
        if data != payload:
            raise ValueError("unexpected health response")
        return self._validate_response(data, expected)

    def _validate_response(self, data, expected):
        head, separator, body = data.partition(b"\r\n\r\n")
        status, *headers = head.split(b"\r\n")
        lengths = [h.partition(b":")[2].strip() for h in headers
                   if h.partition(b":")[0].lower() == b"content-length"]
        if (not separator or status != b"HTTP/1.1 200 OK"
                or lengths != [str(len(expected)).encode("ascii")] or body != expected
                or any(h.lower().startswith(b"transfer-encoding:") for h in headers)):
            raise ValueError("unexpected health response")
        if self.asset:
            mime = b"text/javascript" if self.asset.endswith(".js") else b"text/css"
            types = [h.partition(b":")[2].strip() for h in headers if h.partition(b":")[0].lower() == b"content-type"]
            kind = b"font/ttf" if self.asset.endswith(".ttf") else mime + b"; charset=utf-8"
            if types != [kind]:
                raise ValueError("wrong renderer content type")
        self.response = dict(status=int(status.split()[1]), sha256=sha256(data).hexdigest(),
                             body_sha256=sha256(body).hexdigest(), body_bytes=len(body))
        return len(data)

    def _unwatch(self):
        self._watch.unregister(self._peer)
        return 1

    def _close_peer(self):
        self._peer.close()
        if self._client.recv(1) != b"" or self._watch.poll(0):
            raise ValueError("health client did not reach a clean close")
        self._client.close()
        self._remaining -= 1
        self.complete = self._remaining == 0
        # A failed close must not expose the next snapshot to the guest.
        if self.session and not self.complete:
            self._advance()
        return 1

    def _advance(self):
        self._select(*next(self._pending))

    def exchange(self, op, first, second, payload):
        """Check one network message after the listener's first watch."""
        if (not self.watching or os.get_blocking(self._socket.fileno()) or type(first) is not int
                or type(second) is not int or type(payload) is not bytes or self.complete):
            raise ValueError("inactive or invalid health exchange")
        self._check(self.handle)
        # The SDK packs the readable flag in the low three bits. A zero
        # after each token exhausts that poll's result without polling again.
        steps = (
            ("net.wait", 100, 0, self._connect),
            ("net.next_ready", 0, 0, lambda: self.handle * 8 + 1),
            ("net.accept", self.handle, 0, self._accept),
            ("net.set_blocking", self._token, 0, self._nonblocking_peer),
            ("net.set_no_delay", self._token, 1, self._no_delay),
            ("net.peer_address", self._token, 0, self._address),
            ("net.watch", self._token, 1, self._watch_peer),
            ("net.accept", self.handle, 0, self._empty_queue),
            ("net.next_ready", 0, 0, lambda: 0),
            ("net.wait", 100, 0, self._send_request),
            ("net.next_ready", 0, 0, lambda: self._token * 8 + 1),
            ("net.receive", self._token, 65536, self._receive),
            ("net.received", 0, 0, lambda: self._received),
            ("net.next_ready", 0, 0, lambda: 0),
            ("net.send_some", self._token, 0, lambda: self._send_response(payload)),
            ("net.unwatch", self._token, 0, self._unwatch),
            ("net.close", self._token, 0, self._close_peer),
        )
        index = self._step
        if index >= len(steps) or steps[index][:3] != (op, first, second):
            raise ValueError("unexpected health socket operation")
        if payload and op != "net.send_some":
            raise ValueError("unexpected health socket payload")
        # A failed operation is terminal. Never retry a partial transfer.
        self._step = len(steps)
        value = steps[index][3]()
        # Only a verified close and EOF can rearm the same listener. The
        # next accept assigns a new token even when Linux reuses the fd.
        self._step = 0 if op == "net.close" and not self.complete else index + 1
        return value, ""
