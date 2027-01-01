# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Hand real WebView connections to a bounded guest server on the same listener."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from queue import Empty, Queue
import select
import socket
from threading import Event
from time import monotonic

if __package__:
    from .probe_listener import HealthListener, _handles
    from .probe_renderer import Renderer, _unique
    from .probe_state import (HISTORY_EDITS, SELECTION_PHASES, SWITCH_PHASES, bookmark_request, checkpoint_exchange,
                              clear_request, draft_request,
                              history_edit_patch, history_json, history_patch, rename_request,
                              revised_draft_request, selection_request, unpin_request)
else:
    from probe_listener import HealthListener, _handles
    from probe_renderer import Renderer, _unique
    from probe_state import (HISTORY_EDITS, SELECTION_PHASES, SWITCH_PHASES, bookmark_request, checkpoint_exchange,
                             clear_request, draft_request,
                             history_edit_patch, history_json, history_patch, rename_request,
                             revised_draft_request, selection_request, unpin_request)


# These bytes are acceptance criteria only. The guest must generate and
# send each HTTP response on the same connection that requested it.
_SURFACE = {
    "surface:get": b'{"ok":true,"result":"lambda"}',
    "surface:open-layout": b'{"ok":true,"result":{"version":0,"values":{}}}',
}


_CHECKPOINT = "conversations:save"
_COMMIT = "surface:commit-layout"
_COMMITTED = b'{"ok":true,"result":1}'


def _bridge_request(channel, port, layout=None, *, version=0, edit_slot=None):
    if channel == _COMMIT and layout:
        if version not in (0, 1):
            raise ValueError("unexpected commit version")
        body = b'{"channel":"surface:commit-layout","args":[' + layout + b',%d]}' % version
    elif channel == "user:set" and layout is None:
        body = b'{"channel":"user:set","args":[{"name":"Ada"}]}'
    elif channel == "conversations:save" and layout is None:
        patch = history_patch() if edit_slot is None else history_edit_patch(stale=edit_slot == 3)
        body = json.dumps({"channel": channel, "args": [patch]}, separators=(",", ":")).encode("ascii")
    elif channel in (*_SURFACE, "setup:complete", "user:get", "setup:get", "conversations:load") and layout is None:
        body = json.dumps({"channel": channel, "args": []}, separators=(",", ":")).encode("ascii")
    else:
        raise ValueError("unsupported live guest channel")
    return _post(port, body)


def _post(port, body):
    host = f"127.0.0.1:{port}"
    return (f"POST /api/bridge HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii") + body


def _opened(layout, version):
    return (b'{"ok":true,"result":{"version":' + str(version).encode("ascii")
            + b',"values":' + layout + b'}}')


def _check_json(payload):
    headers = payload.partition(b"\r\n\r\n")[0].split(b"\r\n")[1:]
    types = [h.partition(b":")[2].strip() for h in headers if h.partition(b":")[0].lower() == b"content-type"]
    if types != [b"application/json"]:
        raise ValueError("wrong guest bridge content type")


class EditListener(HealthListener):
    """A scripted client on a new guest server between two WebView launches."""

    live = True

    def __init__(self, reservation, files, member, restored, edits):
        self.names = ["index.html", member, *_SURFACE, _COMMIT, _COMMIT]
        self.slot = 0
        self.restoring = False
        self.bridge_call = self.layout = None
        self._posts = iter(((None, _SURFACE["surface:get"]), (None, _opened(restored, 1)),
                            (edits[0], b'{"ok":true,"result":2}'), (edits[1], b'{"ok":true,"result":null}')))
        super().__init__(reservation, index=bytes(files["index.html"]), session={member: bytes(files[member])})
        self._remaining = len(self.names)

    @property
    def port(self):
        return self._endpoint[1]

    def _advance(self):
        self.slot += 1
        if self.slot == 1:
            return super()._advance()
        self.asset = None
        self.bridge_call = self.names[self.slot]
        self.restoring = self.bridge_call == "surface:open-layout"
        self.layout, self.index = next(self._posts)
        self._request = _bridge_request(self.bridge_call, self.port, self.layout, version=1)
        if len(self._request) > (4096 if self.layout else 256):
            raise ValueError("oversized edit request")

    def _response_limit(self):
        return 4096 if self.restoring else 1024 if self.bridge_call else super()._response_limit()

    def _validate_response(self, data, expected):
        if self.bridge_call:
            _check_json(data)
        return super()._validate_response(data, expected)


class SetupListener(HealthListener):
    """Run the signed POSTs after loading the index and one real asset."""

    live = True
    layout = bridge_call = None

    def __init__(self, reservation, files, state, policy, *, unicode_escapes=False):
        if type(unicode_escapes) is not bool or (unicode_escapes and
                (state.setup_phase != "history_fresh" or not state.multiline_draft)):
            raise ValueError("Unicode escapes require the fresh multiline edit")
        self._unicode_escapes = unicode_escapes
        self.state = state
        member = policy["member"]
        self._history = state.setup_phase in ("history_save", *HISTORY_EDITS, "history_read", "history_fallback_read")
        self._phase = state.setup_phase
        operation = "save" if state.setup_phase in HISTORY_EDITS else state.setup_phase.removeprefix("history_")
        if self._phase == "history_fallback_read":
            operation = "read"
        self.names = ["index.html", member, *policy[operation]]
        self.slot = 0
        super().__init__(reservation, index=bytes(files["index.html"]), session={member: bytes(files[member])})
        self._remaining = len(self.names)

    @property
    def port(self):
        return self._endpoint[1]

    def _advance(self):
        self.slot += 1
        if self.slot == 1:
            return super()._advance()
        self.asset, self.index = None, b""
        self.bridge_call = self.names[self.slot]
        if self._phase == "history_clear":
            self._request = _post(self.port, clear_request())
        elif self._phase == "history_bookmark" and self.slot == 2:
            self._request = _post(self.port, bookmark_request())
        elif self._phase == "history_unpin" and self.slot == 2:
            self._request = _post(self.port, unpin_request())
        elif self._phase in (*SELECTION_PHASES, *SWITCH_PHASES) and self.slot == 2:
            body = selection_request(self._phase, empty_selection=self.state.empty_selection,
                                     selection_fallback=self.state.selection_fallback,
                                     selection_switch=self.state.selection_switch)
            self._request = _post(self.port, body)
        elif self._phase == "history_rename_replay" and self.slot == 2:
            delayed, _ = checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=True)
            self._request = _post(self.port, delayed)
        elif self._phase == "history_rename" and self.slot == 2:
            self._request = _post(self.port, rename_request())
        elif self._phase in ("history_newer", "history_fresh") and self.slot == 2:
            base = 3 if self._phase == "history_newer" else 4
            body = revised_draft_request(base, multiline_draft=self.state.multiline_draft,
                                         unicode_escapes=self._unicode_escapes)
            self._request = _post(self.port, body)
        elif (self._phase in ("history_bookmark", "history_unpin", "history_newer", "history_stale")
              and self.bridge_call == "conversations:save"):
            # Only the removal profile replays a pinned checkpoint.
            pinned = self.state.remove_bookmark
            delayed, _ = checkpoint_exchange(revision=4 if pinned else 3, message_bookmark=pinned)
            self._request = _post(self.port, delayed)
        elif self._phase == "history_draft" and self.slot == 2:
            self._request = _post(self.port, draft_request())
        else:
            edit_slot = self.slot if self._phase == "history_edit" else None
            self._request = _bridge_request(self.bridge_call, self.port, edit_slot=edit_slot)
        if len(self._request) > (1024 if self._history else 256):
            raise ValueError("oversized setup request")

    def _response_limit(self):
        return 1024 if self.bridge_call else super()._response_limit()

    def _validate_response(self, data, expected):
        if not self.bridge_call:
            return super()._validate_response(data, expected)
        _check_json(data)
        check = self.state.history_response if self._history else self.state.preference_response
        size = super()._validate_response(data, check(self.bridge_call))
        if self.state.setup_phase in ("read", "history_read", "history_fallback_read"):
            self.state.readback[self.bridge_call] = bytes(data.partition(b"\r\n\r\n")[2])
        return size


class LiveListener(HealthListener):
    """Serialize admitted browser requests. The guest writes to the original peer."""

    live = True

    def __init__(self, reservation, browser, members):
        self.browser = browser
        self.names = ("index.html", *members, *browser._guest_channels)
        self.bridge_call = self.layout = None
        self.restoring = False
        self.slot = 0
        self.ready = Event()
        self._done = None
        super().__init__(reservation, index=browser.body("index.html"),
                         session={name: browser.body(name) for name in members})
        self._remaining += len(browser._guest_channels)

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
                name, payload, self._peer, self._done = self.browser.pending.get(timeout=0.05)
                break
            except Empty:
                if self.browser.checkpoint_error:
                    raise ValueError(self.browser.checkpoint_error)
        else:
            raise ValueError(self.browser.checkpoint_error or "live browser did not supply the next signed request")
        self.slot = self.names.index(name)
        self.layout = payload if name == _COMMIT else None
        self.bridge_call = name if name in self.browser._guest_channels else None
        self.restoring = self.bridge_call == "surface:open-layout" and self.browser._restored is not None
        if self.bridge_call == _CHECKPOINT:
            self.asset = None
            if payload != self.browser._checkpoint[0]:
                raise ValueError("wrong renderer checkpoint")
            self.index = self.browser._checkpoint[1]
            self._request = _post(self.port, payload)
        elif self.bridge_call:
            self.asset = None
            if self.restoring:
                self.index = _opened(self.browser._restored, self.browser._version)
            else:
                self.index = _COMMITTED if self.layout else _SURFACE[name]
            self._request = _bridge_request(name, self.port, self.layout)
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
        self._received = self._request.decode("utf-8")
        return len(self._request)

    def _send_response(self, payload):
        limit = (4096 if self.restoring else 1024 if self.bridge_call
                 else (2 << 20) + 1024 if self.asset else 2816)
        if not 0 < len(payload) <= limit:
            raise ValueError("invalid live response length")
        if self.bridge_call:
            _check_json(payload)
        self._validate_response(payload, self.index)
        # Validate before releasing bytes to WebView. Never replace a guest
        # response with bytes from the package or a generated HTTP header.
        if self.restoring and self.browser._checkpoint:
            # WebView can send a checkpoint as soon as the last layout
            # byte arrives, before the guest unwatches and closes its peer.
            # Only a successful bounded send can make the save eligible.
            with self.browser._lock:
                self._send_all(payload)
                self.browser._layout_sent = True
        else:
            self._send_all(payload)
        return len(payload)

    def _send_all(self, payload):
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

    def __init__(self, files, setup, members, launch, *, profile=None, lambda_desktop=False,
                 lambda_layout=False, restored_layout=None, layout_version=1, readback=None, history=False,
                 checkpoint_revision=None, message_bookmark=False, draft_revisions=False, multiline_draft=False,
                 thread_rename=False, stale_selection=False, empty_selection=False, selection_fallback=False,
                 selection_switch=False):
        super().__init__(files, setup)
        if profile is not None:
            # Only a fresh, empty profile can be served without a state read.
            value = json.loads(profile, object_pairs_hook=_unique)
            if (not setup or setup.get("showOnStartup") is not True or
                    value != {"name": "", "pronouns": "", "about": "", "updatedAt": 0} or
                    type(value["updatedAt"]) is not int):
                raise ValueError("unexpected first-run profile")
            self._profile = json.dumps({"ok": True, "result": value}, separators=(",", ":")).encode()
        self._completed = readback is not None
        if history and not self._completed:
            raise ValueError("missing history read-back")
        if self._completed:
            channels = {"setup:get", "user:get"}
            if history:
                channels.add("conversations:load")
            if (restored_layout is None or not self._profile or set(readback) != channels
                    or json.loads(readback["setup:get"])["result"]["showOnStartup"] is not False):
                raise ValueError("missing completed profile")
            self._setup, self._profile = readback["setup:get"], readback["user:get"]
            if history:
                self._history = readback["conversations:load"]
        if restored_layout is not None and (not lambda_layout or not 0 < len(restored_layout) <= 3072):
            raise ValueError("invalid reopened layout")
        self._version = layout_version
        self._restored = restored_layout
        self._layout = restored_layout
        if lambda_desktop or lambda_layout:
            if not self._profile:
                raise ValueError("Lambda requires a fresh profile")
            self._guest_channels = tuple(_SURFACE) + ((_COMMIT,) if lambda_layout and restored_layout is None else ())
        self._layout_sent = False
        if type(selection_fallback) is not bool or (selection_fallback and (not stale_selection or empty_selection)):
            raise ValueError("fallback requires a populated selection checkpoint")
        if (type(selection_switch) is not bool or
                (selection_switch and (checkpoint_revision != 8 or empty_selection or selection_fallback))):
            raise ValueError("invalid selection switch")
        self._selection_switch = selection_switch
        self._selection_fallback = selection_fallback
        self._empty_selection = empty_selection
        self.checkpoint_error = None
        if type(draft_revisions) is not bool or type(multiline_draft) is not bool:
            raise ValueError("invalid draft revision flags")
        if type(empty_selection) is not bool or (empty_selection and not stale_selection):
            raise ValueError("empty selection requires a selection checkpoint")
        if type(stale_selection) is not bool or (stale_selection and not thread_rename):
            raise ValueError("selection requires a renamed thread")
        if type(thread_rename) is not bool or (thread_rename and not multiline_draft):
            raise ValueError("thread rename requires a multiline draft")
        if multiline_draft and not draft_revisions:
            raise ValueError("multiline draft requires draft revisions")
        if draft_revisions and checkpoint_revision is None:
            raise ValueError("draft revisions require a renderer checkpoint")
        if message_bookmark and checkpoint_revision is None:
            raise ValueError("bookmark requires a renderer checkpoint")
        if checkpoint_revision is not None:
            if not history or not self._guest_channels or layout_version != 1:
                raise ValueError("checkpoint requires a reopened conversation")
            self._checkpoint = checkpoint_exchange(self._history, revision=checkpoint_revision,
                                                   message_bookmark=message_bookmark, draft_revisions=draft_revisions,
                                                   multiline_draft=multiline_draft, thread_rename=thread_rename,
                                                   stale_selection=stale_selection, empty_selection=empty_selection,
                                                   selection_fallback=selection_fallback,
                                                   selection_switch=selection_switch)
            self._guest_channels += (_CHECKPOINT,)
        self._members = tuple(members)
        self._launch = launch
        self._unused = {"index.html", *members, *self._guest_channels}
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

    def _checkpoint_refused(self, size):
        # A later retry can put a dropped row back. Once layout and history
        # have been delivered, check the very first save for these selection cases.
        if ((self._empty_selection or self._selection_fallback or self._selection_switch)
                and self._layout_sent and self._history_requests == 1
                and _CHECKPOINT in self._unused and self.checkpoint_error is None):
            case = ("selection switch" if self._selection_switch else
                    "selection fallback" if self._selection_fallback else "empty chat")
            self.checkpoint_error = (f"first WebView save differed from the signed {case} "
                                     f"({size} bytes received, {len(self._checkpoint[0])} expected)")

    def _dispatch(self, client, name):
        name, payload = name if isinstance(name, tuple) else (name, None)
        with self._lock:
            if (name not in self._unused or (name != "index.html" and "index.html" in self._unused)
                    or (name == "surface:open-layout" and "surface:get" in self._unused)
                    or (name == _COMMIT and ("surface:open-layout" in self._unused or not payload))
                    or self.cancelled.is_set()):
                raise ValueError("live request outside renderer session")
            if name == _CHECKPOINT:
                if (self.checkpoint_error or not self._checkpoint or payload != self._checkpoint[0]
                        or self._history_requests != 1
                        or not self._layout_sent):
                    raise ValueError("unexpected renderer checkpoint")
            if name == _COMMIT:
                self._layout = payload
            self._unused.remove(name)
            done = Event()
            self.pending.put_nowait((name, payload, client, done))
        while not done.wait(0.05):
            if self.cancelled.is_set() or self._task.done():
                break
        return None

    def delivered(self, name, response):
        with self._lock:
            if (name in self._order or name in self._unused or response["body_bytes"] > self._budget):
                raise ValueError("unexpected live browser delivery")
            if name not in self._guest_channels:
                if name not in self._files or response["body_sha256"] != self._files[name][2]:
                    raise ValueError("wrong live renderer digest")
                self._served[name] = response["body_sha256"]
            if name == _CHECKPOINT:
                self._bridge_sha256[name] = response["body_sha256"]
            self._order.append(name)
            self._bytes += response["body_bytes"]
            self._budget -= response["body_bytes"]

    def receipt(self):
        record = super().receipt()
        if self._profile is not None:
            if (not self.server or not self._profile_requests or
                    self.server.get("user_json_absent") is not (not self._completed)):
                raise ValueError("missing saved profile evidence" if self._completed else "missing fresh profile evidence")
            if self._completed:
                for kind, body in (("setup", self._setup), ("user", self._profile)):
                    evidence = self.server.get("preferences", {}).get(kind, {})
                    encoded = body[len(b'{"ok":true,"result":'):-1] + (b"\n" if kind == "setup" else b"")
                    if evidence.get("sha256") != sha256(encoded).hexdigest():
                        raise ValueError("saved profile differs from WebView bridge")
            record.update(profile_requests=self._profile_requests, bridge_sha256=dict(self._bridge_sha256))
        if (self._guest_channels and self.server.get("surface_files_absent") !=
                ["/state/desktop-surface.json", "/state/lambda-layout.json"]):
            raise ValueError("missing surface evidence")
        if self._layout is not None:
            evidence = self.server.get("layout", {})
            if (evidence.get("sha256") != sha256(self._layout).hexdigest()
                    or evidence.get("bytes") != len(self._layout) or evidence.get("version") != self._version):
                raise ValueError("missing live layout evidence")
        if self._history is not None:
            snapshot = self.server.get("history", {})
            data = history_json(snapshot.get("value"))
            # Only the fallback checkpoint changes what the browser originally read.
            loaded = data
            if self._selection_fallback:
                before = json.loads(self._history)["result"]
                loaded = history_json(before)
                expected = dict(before, activeThreadId=before["threads"][0]["id"], revision=8)
                if history_json(expected) != data:
                    raise ValueError("wrong selection after WebView fallback")
            if (self._history_requests != 1 or self._history != b'{"ok":true,"result":' + loaded + b'}'
                    or snapshot.get("sha256") != sha256(data).hexdigest()):
                raise ValueError("missing or incorrect WebView history read")
            record["history_requests"] = self._history_requests
        if self._checkpoint:
            if (self._order.count(_CHECKPOINT) != 1 or
                    self._bridge_sha256.get(_CHECKPOINT) != sha256(self._checkpoint[1]).hexdigest()):
                raise ValueError("missing or incorrect WebView checkpoint")
            record["checkpoint_requests"] = 1
        replies = len(self._order) + record["setup_requests"] + self._profile_requests + self._history_requests
        if (not self.server or self._unused or set(record["files"]) != set(self._files)
                or not self._order or self._order[0] != "index.html" or not record["setup_requests"]
                or record["requests"] != replies + record["rejected"]):
            raise ValueError("incomplete live renderer delivery")
        return dict(record, order=self._order)
