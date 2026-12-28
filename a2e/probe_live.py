# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Hand real WebView connections to a bounded guest server on the same listener."""

from concurrent.futures import ThreadPoolExecutor
import json
from queue import Empty, Queue
import select
import socket
from threading import Event
from time import monotonic

if __package__:
    from .probe_listener import HealthListener, _handles
    from .probe_renderer import Renderer, _unique
else:
    from probe_listener import HealthListener, _handles
    from probe_renderer import Renderer, _unique


# These bytes are acceptance criteria only. The guest must generate and
# send each HTTP response on the same connection that requested it.
_SURFACE = {
    "surface:get": b'{"ok":true,"result":"lambda"}',
    "surface:open-layout": b'{"ok":true,"result":{"version":0,"values":{}}}',
}


def _bridge_request(channel, port):
    if channel not in _SURFACE:
        raise ValueError("unsupported live guest read")
    body = json.dumps({"channel": channel, "args": []}, separators=(",", ":")).encode("ascii")
    host = f"127.0.0.1:{port}"
    return (f"POST /api/bridge HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii") + body


class LiveListener(HealthListener):
    """Serialize admitted browser requests. The guest writes to the original peer."""

    live = True

    def __init__(self, reservation, browser, members):
        self.browser = browser
        self.names = ("index.html", *members, *browser._guest_reads)
        self.bridge_call = None
        self.slot = 0
        self.ready = Event()
        self._done = None
        super().__init__(reservation, index=browser.body("index.html"),
                         session={name: browser.body(name) for name in members})
        self._remaining += len(browser._guest_reads)

    @property
    def port(self):
        return self._endpoint[1]

    def _connect(self):
        # The SDK sees one ready peer per turn. Other parsed connections
        # remain in the bounded browser queue until the guest closes this one.
        self.ready.set()
        deadline = monotonic() + 12
        while not self.browser.cancelled.is_set() and monotonic() < deadline:
            try:
                name, self._peer, self._done = self.browser.pending.get(timeout=0.05)
                break
            except Empty:
                continue
        else:
            raise ValueError("live browser did not supply the next signed request")
        self.slot = self.names.index(name)
        self.bridge_call = name if name in self.browser._guest_reads else None
        if self.bridge_call:
            self.asset = None
            self.index = _SURFACE[name]
            self._request = _bridge_request(name, self.port)
        else:
            self._select(name if self.slot else None, self.browser.body(name))
        self._received = self.response = None
        return 1

    def _accept(self):
        if self._peer.getsockname() != self._endpoint or self._peer.getpeername()[0] != "127.0.0.1":
            raise ValueError("wrong live browser peer")
        self._token = next(_handles)
        return self._token

    def _address(self):
        return "%s:%s" % self._peer.getpeername()

    def _empty_queue(self):
        return 0  # Only the currently dispatched peer is visible to the guest.

    def _send_request(self):
        return 1  # The browser worker has already read and checked the request.

    def _receive(self):
        # Keep the browser-selected path and listener port. The application
        # gets a canonical request without cookies or extra browser headers.
        self._received = self._request.decode("ascii")
        return len(self._request)

    def _send_response(self, payload):
        limit = 1024 if self.bridge_call else (2 << 20) + 1024 if self.asset else 2816
        if not 0 < len(payload) <= limit:
            raise ValueError("invalid live response length")
        if self.bridge_call:
            headers = payload.partition(b"\r\n\r\n")[0].split(b"\r\n")[1:]
            types = [h.partition(b":")[2].strip() for h in headers if h.partition(b":")[0].lower() == b"content-type"]
            if types != [b"application/json"]:
                raise ValueError("wrong guest bridge content type")
        self._validate_response(payload, self.index)
        # Validate before releasing bytes to WebView. Never replace a guest
        # response with bytes from the package or a generated HTTP header.
        left = memoryview(payload)
        deadline = monotonic() + 3
        while left:
            if monotonic() >= deadline or self.browser.cancelled.is_set():
                raise ValueError("live browser response timed out")
            try:
                n = self._peer.send(left[:65536])
            except BlockingIOError:
                select.select([], [self._peer], [], 0.05)
                continue
            if not n:
                raise ValueError("live browser closed during response")
            left = left[n:]
        return len(payload)

    def _close_peer(self):
        self._peer.shutdown(socket.SHUT_WR)
        self._peer.close()
        self.browser.delivered(self.names[self.slot], self.response)
        self._remaining -= 1
        self.complete = self._remaining == 0
        self._done.set()
        return 1


class LiveRenderer(Renderer):
    """Share one private listener between WebView, the setup bridge and A2E."""

    def __init__(self, files, setup, members, launch, *, profile=None, lambda_desktop=False):
        super().__init__(files, setup)
        if profile is not None:
            # Only a fresh, empty profile can be served without a state read.
            value = json.loads(profile, object_pairs_hook=_unique)
            if (not setup or setup.get("showOnStartup") is not True or
                    value != {"name": "", "pronouns": "", "about": "", "updatedAt": 0} or
                    type(value["updatedAt"]) is not int):
                raise ValueError("unexpected first-run profile")
            self._profile = json.dumps({"ok": True, "result": value}, separators=(",", ":")).encode()
        if lambda_desktop:
            if not self._profile:
                raise ValueError("Lambda requires a fresh profile")
            self._guest_reads = tuple(_SURFACE)
        self._members = tuple(members)
        self._launch = launch
        self._unused = {"index.html", *members, *self._guest_reads}
        self.pending = Queue(maxsize=len(self._unused))
        self.cancelled = Event()
        self._order = []
        self.server = None

    def body(self, name):
        return self._files[name][1]

    def __enter__(self):
        if hasattr(self, "_listener"):
            raise ValueError("live renderer already used")
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="guest-server")
        try:
            self._listener.bind(("127.0.0.1", 0))
            self._host = "127.0.0.1:" + str(self._listener.getsockname()[1])
            self.address = "http://" + self._host + "/"
            listener = LiveListener(self._listener, self, self._members)
            self._task = self._worker.submit(self._launch, listener)
            self._task.add_done_callback(lambda _: listener.ready.set())
            if not listener.ready.wait(12):
                raise ValueError("guest listener startup timed out")
            if self._task.done():
                self._task.result()
                raise ValueError("guest listener stopped before navigation")
            self._start()
        except BaseException:
            self.cancelled.set()
            self._worker.shutdown(wait=True)
            self._listener.close()
            raise
        return self

    def __exit__(self, *exc):
        # The desktop has closed. A missing request must not strand either
        # the guest task or a browser worker waiting for its connection.
        # Keep the original desktop error if cancelling a waiting server
        # creates a second error. A server that failed first gets priority.
        stopped = self._task.done()
        self.cancelled.set()
        try:
            self._worker.shutdown(wait=True)
            if stopped or exc[0] is None:
                self.server = self._task.result()
        finally:
            super().__exit__(*exc)

    def _dispatch(self, client, name):
        with self._lock:
            if (name not in self._unused or (name != "index.html" and "index.html" in self._unused)
                    or (name == "surface:open-layout" and "surface:get" in self._unused)
                    or self.cancelled.is_set()):
                raise ValueError("live request outside renderer session")
            self._unused.remove(name)
            done = Event()
            self.pending.put_nowait((name, client, done))
        while not done.wait(0.05):
            if self.cancelled.is_set() or self._task.done():
                break
        return None

    def delivered(self, name, response):
        with self._lock:
            if (name in self._order or name in self._unused or response["body_bytes"] > self._budget):
                raise ValueError("unexpected live browser delivery")
            if name not in self._guest_reads:
                if name not in self._files or response["body_sha256"] != self._files[name][2]:
                    raise ValueError("wrong live renderer digest")
                self._served[name] = response["body_sha256"]
            self._order.append(name)
            self._bytes += response["body_bytes"]
            self._budget -= response["body_bytes"]

    def receipt(self):
        record = super().receipt()
        if self._profile is not None:
            if not self._profile_requests or not self.server or self.server.get("user_json_absent") is not True:
                raise ValueError("missing fresh profile evidence")
            record.update(profile_requests=self._profile_requests, bridge_sha256=dict(self._bridge_sha256))
        if (self._guest_reads and self.server.get("surface_files_absent") !=
                ["/state/desktop-surface.json", "/state/lambda-layout.json"]):
            raise ValueError("missing surface evidence")
        replies = len(self._order) + record["setup_requests"] + self._profile_requests
        if (not self.server or self._unused or set(record["files"]) != set(self._files)
                or not self._order or self._order[0] != "index.html" or not record["setup_requests"]
                or record["requests"] != replies + record["rejected"]):
            raise ValueError("incomplete live renderer delivery")
        return dict(record, order=self._order)
