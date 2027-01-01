# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""One short-lived, loopback-only view of admitted renderer bytes.

The caller isolates the listener and WebView in the same private network.
No request names a file on disk or dispatches a general application command.
"""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import re
import select
import socket
from threading import Event, Lock, Thread
from time import monotonic


_PROFILE = object()
_HISTORY = object()
_HEADER = 8192
_BODY = 512
_CLIENTS = 24
_REQUESTS = 512
_OUTPUT = 64 << 20
_MIME = {"html": "text/html; charset=utf-8", "css": "text/css; charset=utf-8",
         "js": "text/javascript; charset=utf-8", "woff2": "font/woff2", "ttf": "font/ttf",
         "woff": "font/woff", "png": "image/png", "svg": "image/svg+xml"}
_SECURITY = (
    "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
    "Cross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: same-origin\r\n"
    "Permissions-Policy: camera=(), microphone=(), geolocation=()\r\n"
    "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'none'\r\n"
)
_REFUSED = b'{"ok":false,"error":"Unavailable in the renderer probe."}'


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


class _CheckpointMismatch(ValueError):
    """A framed save differed from the signed body. Retain only its size."""


def _read(client, host, setup, profile=None, guest_channels=(), history=None, *, checkpoint=None):
    """Accept a single bounded HTTP/1.1 request. Never decode or normalize a path."""
    deadline = monotonic() + 2

    def receive():
        left = deadline - monotonic()
        if left <= 0:
            raise ValueError("request timeout")
        client.settimeout(left)
        data = client.recv(2048)
        if not data:
            raise ValueError("incomplete request")
        return data

    raw = b""
    while b"\r\n\r\n" not in raw:
        if len(raw) >= _HEADER:
            raise ValueError("header limit")
        raw += receive()
    header, _, body = raw.partition(b"\r\n\r\n")
    if len(header) + 4 > _HEADER:
        raise ValueError("header limit")
    start, *lines = header.decode("ascii").split("\r\n")
    method, target, version = start.split(" ")
    fields = {}
    for line in lines:
        key, sep, value = line.partition(":")
        key = key.lower()
        if (not sep or not re.fullmatch("[a-z0-9-]+", key) or key in fields
                or not re.fullmatch(r"[\t -~]*", value)):
            raise ValueError("invalid header")
        fields[key] = value.strip()
    origin = "http://" + host
    if (version != "HTTP/1.1" or fields.get("host") != host
            or fields.get("origin", origin) != origin
            or any(k in fields for k in ("transfer-encoding", "expect", "upgrade", "content-encoding"))):
        raise ValueError("invalid origin or framing")
    if method == "GET" and not body and fields.get("content-length", "0") == "0":
        if target == "/":
            return "index.html"
        if target.startswith("/assets/"):
            return target[1:]
        raise ValueError("unknown resource")

    length = fields.get("content-length", "")
    # Only a verified, canonical checkpoint may use the signed 1 KiB save
    # allowance. Other bridge requests keep the ordinary 512-byte ceiling.
    if history is None or "conversations:save" not in guest_channels or not checkpoint or len(checkpoint) > 1024:
        checkpoint = None
    limit = 4096 if "surface:commit-layout" in guest_channels else max(_BODY, len(checkpoint or b""))
    if (method != "POST" or not setup or target != "/api/bridge" or fields.get("origin") != origin
            or fields.get("content-type", "").lower() != "application/json"
            or not re.fullmatch("[1-9][0-9]{0,3}", length) or int(length) > limit):
        raise ValueError("unavailable operation")
    while len(body) < int(length):
        body += receive()
    if len(body) != int(length):
        raise ValueError("unavailable bridge request")
    query = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    if ("surface:commit-layout" in guest_channels and type(query) is dict and
            set(query) == {"channel", "args"} and query["channel"] == "surface:commit-layout"):
        args = query["args"]
        if (type(args) is not list or len(args) != 2 or type(args[1]) is not int or args[1] != 0
                or type(args[0]) is not dict or set(args[0]) != {"antimatter.lambda.views"}
                or type(args[0]["antimatter.lambda.views"]) is not str):
            raise ValueError("unexpected initial layout")
        data = json.dumps(args[0], ensure_ascii=False, separators=(",", ":")).encode()
        if len(data) > 3072:
            raise ValueError("initial layout is too large")
        return "surface:commit-layout", data
    if checkpoint and type(query) is dict and query.get("channel") == "conversations:save":
        if body != checkpoint:
            raise _CheckpointMismatch(len(body))
        return "conversations:save", body
    if len(body) > _BODY:
        raise ValueError("unexpected bridge size")
    if query == {"channel": "setup:get", "args": []}:
        return None
    if profile is not None and query == {"channel": "user:get", "args": []}:
        return _PROFILE
    if history is not None and query == {"channel": "conversations:load", "args": []}:
        return _HISTORY
    for channel in guest_channels:
        if channel not in ("surface:commit-layout", "conversations:save") and query == {"channel": channel, "args": []}:
            return channel
    raise ValueError("unavailable bridge request")


class Renderer:
    """Serve only the main document, its assets and optional guest setup result."""

    def __init__(self, files, setup):
        self._files = {}
        total = 0
        for name, data in files.items():
            if name != "index.html" and not name.startswith("assets/"):
                continue
            mime = _MIME.get(name.rsplit(".", 1)[-1])
            if (not mime or len(name) > 512
                    or not all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part) for part in name.split("/"))):
                raise ValueError("unsupported renderer resource")
            total += memoryview(data).nbytes
            if total > _OUTPUT or len(self._files) >= 4096:
                raise ValueError("renderer size limit")
            body = bytes(data)
            self._files[name] = mime, body, sha256(body).hexdigest()
        if "index.html" not in self._files or not self._files["index.html"][1]:
            raise ValueError("missing renderer entry")
        self._setup = self._profile = None
        self._guest_channels = ()
        self._profile_requests = self._history_requests = 0
        self._history = self._checkpoint = None
        self._bridge_sha256 = {}
        if setup is not None:
            if not isinstance(setup, dict) or type(setup.get("showOnStartup")) is not bool:
                raise ValueError("invalid guest setup")
            self._setup = json.dumps({"ok": True, "result": setup}, separators=(",", ":"),
                                     allow_nan=False).encode()
            if len(self._setup) > 4096:
                raise ValueError("setup reply limit")
        self._lock = Lock()
        self._stop = Event()
        self._clients = set()
        self._served = {}
        self._requests = self._rejected = self._bytes = self._setup_requests = 0
        self._budget = _OUTPUT

    def __enter__(self):
        if hasattr(self, "_listener"):
            raise ValueError("renderer already used")
        listener = self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            self._host = "127.0.0.1:" + str(listener.getsockname()[1])
            self.address = "http://" + self._host + "/"
            listener.listen(_CLIENTS)
            listener.settimeout(0.05)
            self._start()
        except BaseException:
            listener.close()
            raise
        return self

    def _start(self):
        self._pool = ThreadPoolExecutor(max_workers=_CLIENTS, thread_name_prefix="renderer")
        self._thread = Thread(target=self._accept, name="renderer-listener")
        self._thread.start()

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join()
        self._listener.close()
        with self._lock:
            for client in self._clients:
                try:
                    client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        self._pool.shutdown(wait=True)

    def _accept(self):
        for _ in range(_REQUESTS):
            while not self._stop.is_set():
                try:
                    client, _ = self._listener.accept()
                    break
                except BlockingIOError:
                    # A guest listener must remain nonblocking.
                    select.select([self._listener], [], [], 0.05)
                except TimeoutError:
                    pass
            else:
                return
            with self._lock:
                self._requests += 1
                if len(self._clients) >= _CLIENTS:
                    self._rejected += 1
                    client.close()
                    continue
                self._clients.add(client)
            self._pool.submit(self._serve, client)
        self._listener.close()

    def _dispatch(self, client, name):
        return self._files[name]

    def _checkpoint_refused(self, size):
        """Live profiles may record a refused save under the renderer lock."""

    def _serve(self, client):
        status = None
        try:
            try:
                name = _read(client, self._host, self._setup, self._profile, self._guest_channels, self._history,
                             checkpoint=self._checkpoint[0] if self._checkpoint else None)
                if name is None:
                    mime, data = "application/json", self._setup
                elif name is _PROFILE:
                    mime, data = "application/json", self._profile
                elif name is _HISTORY:
                    with self._lock:
                        if "conversations:load" in self._bridge_sha256:
                            raise ValueError("duplicate history read")
                        # Reserve the single delivery before releasing the lock.
                        self._bridge_sha256["conversations:load"] = sha256(self._history).hexdigest()
                    mime, data = "application/json", self._history
                else:
                    resource = self._dispatch(client, name)
                    if resource is None:  # The live guest owned this response.
                        return
                    mime, data, digest = resource
                with self._lock:
                    if len(data) > self._budget:
                        raise ValueError("renderer transfer limit")
                    self._budget -= len(data)
                status = "200 OK"
            except (ValueError, KeyError, RecursionError) as error:
                status, mime, data = "403 Forbidden", "application/json", _REFUSED
                with self._lock:
                    self._rejected += 1
                    if isinstance(error, _CheckpointMismatch):
                        self._checkpoint_refused(error.args[0])
            client.settimeout(2)
            client.sendall((f"HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {len(data)}\r\n"
                            + _SECURITY + "\r\n").encode("ascii"))
            if status == "200 OK" and name is _HISTORY:
                # The browser may POST a checkpoint as soon as it receives
                # the last byte. Serialize this one bounded send with the
                # checkpoint check. A failed send must never enable a save.
                with self._lock:
                    client.sendall(data)
                    self._bytes += len(data)
                    self._history_requests += 1
                return
            client.sendall(data)
            if status == "403 Forbidden":
                # A bad header can arrive before its POST body. Signal EOF
                # on the reply before discarding any trailing data so close
                # does not reset the connection midway through the refusal.
                client.shutdown(socket.SHUT_WR)
                client.settimeout(0.05)
                client.recv(_HEADER)
            if status == "200 OK":
                with self._lock:
                    self._bytes += len(data)
                    if self._profile is not None and (name is None or name is _PROFILE):
                        channel = "user:get" if name is _PROFILE else "setup:get"
                        self._bridge_sha256[channel] = sha256(data).hexdigest()
                    if name is None:
                        self._setup_requests += 1
                    elif name is _PROFILE:
                        self._profile_requests += 1
                    else:
                        self._served[name] = digest
        except OSError:
            # Count abandoned connections without double-counting a 403
            # whose peer closed before reading the refusal.
            if status != "403 Forbidden":
                with self._lock:
                    self._rejected += 1
        finally:
            with self._lock:
                self._clients.remove(client)
            client.close()

    def receipt(self):
        with self._lock:
            return {"address": self.address, "files": dict(sorted(self._served.items())),
                    "setup_requests": self._setup_requests, "rejected": self._rejected,
                    "requests": self._requests, "bytes": self._bytes}
