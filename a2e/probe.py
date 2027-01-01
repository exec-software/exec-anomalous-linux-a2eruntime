# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Task-local Linux controller for explicit, disposable service probes only."""

from contextlib import closing, contextmanager, ExitStack
import fcntl
import errno
from hashlib import sha256
import json
import mmap
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import tempfile
import time

if __package__:
    from .probe_listener import HealthListener, Listener, session_members
    from .probe_renderer import Renderer
    from .probe_state import (HISTORY_EDITS, SELECTION_PHASES, SWITCH_PHASES, StateGrant, bookmark_request, checkpoint_exchange,
                              clear_request, draft_request, message_bookmark, rename_request,
                              revised_draft_request, selection_request, unpin_request)
else:
    from probe_listener import HealthListener, Listener, session_members
    from probe_renderer import Renderer
    from probe_state import (HISTORY_EDITS, SELECTION_PHASES, SWITCH_PHASES, StateGrant, bookmark_request, checkpoint_exchange,
                             clear_request, draft_request, message_bookmark, rename_request,
                             revised_draft_request, selection_request, unpin_request)


# This is a private exchange with the A2E interpreter, outside the ANPG ABI.
# On x86-64 the aligned single-byte state is published last by the controller.
# Each task has a distinct, zeroed, size-sealed page. No service descriptor
# or host pointer is sent to an application.
WIRE = struct.Struct("<IIIqq")  # sequence, operation, length, first, second
WRITE, REGULAR, READ, HELD = SETTINGS_ONLY = ("file.write_bytes_durable", "file.is_private_regular_file",
                                             "file.read_regular_bytes", "file.file_lock_is_held")
SEARCH = "regex.search"
INDEX_READ = "file.read_rooted_snapshot"
LAYOUT_CREATE = "file.create_verified_rooted_file"
LAYOUT_READ = "file.read_verified_rooted_snapshot_with_permissions"
REMOVE_OPEN, REMOVE_UNLINK = RETIRE = ("file.rooted_stage_removal_open", "file.rooted_stage_unlink_file")
# This region holds the clock extension only after the guest exits.
BULK = 1208
ASSET_OFFSET = 4096
ASSET_LIMIT = 2 << 20
ASSET_CHANNEL = ASSET_OFFSET + ASSET_LIMIT + 4096
SESSION_NAME_BYTES = 69
SESSION_CLIENTS = 20
LIVE_SLOT = 2600
HEALTH_ONLY = ("net.accept", "net.set_no_delay", "net.peer_address", "net.receive",
               "net.received", "net.send_some", "net.unwatch", "net.close")
VERSION_READ, VERSION_REPLACE = VERSIONED = ("file.read_versioned_rooted_snapshot",
                                              "file.replace_versioned_owned_rooted_file")
OPERATIONS = ("", "file.exists", "file.create_private_directory", "file.is_private_directory",
              "file.acquire_file_lock", "webview.v1.configure", "webview.v1.window",
              "webview.v1.show", "webview.v1.close", "std_time.now", "webview.v1.poll",
              "webview.v1.event_number", "webview.v1.event_text", "webview.v1.release_event",
              "webview.v1.set_minimum_window_size", "net.listen", "net.set_blocking", "net.watch",
              "webview.v1.navigate", "webview.v1.evaluate_function", "TIME_SLEEP", "random.hex",
              "file.is_executable", "file.inspect_rooted_directory",
              "file.probe_verified_rooted_path", "file.create_verified_rooted_private_directory",
              "file.list_verified_rooted_directory", "file.inspect_verified_rooted_directory",
              "file.read_owned_rooted_snapshot", "random.bytes", "checksum.sha256_hex", *SETTINGS_ONLY, SEARCH,
              "net.wait", "net.next_ready", *HEALTH_ONLY, INDEX_READ, LAYOUT_CREATE, LAYOUT_READ, *RETIRE, *VERSIONED)
CATALOG = ("file.probe_verified_rooted_path", "file.create_verified_rooted_private_directory")
STARTUP_ONLY = ("random.hex", "file.is_executable", "file.inspect_rooted_directory", *CATALOG)
LIST, INSPECT, SNAPSHOT = ("file.list_verified_rooted_directory", "file.inspect_verified_rooted_directory",
                           "file.read_owned_rooted_snapshot")
CATALOG_ONLY = (LIST, INSPECT, SNAPSHOT, "random.bytes", "checksum.sha256_hex")
ENTRY = struct.Struct("<BBqq")
NUMBERS = ("window", "kind", "sequence", "operation", "value_kind", "source_kind", "frame_kind", "failure_kind")
TEXTS = ("payload_json", "source_url", "source_origin", "detail")
SEALS = fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
PROVIDER = "/provider/libnilwebview.so"
ADDRESS = "http://127.0.0.1:47156/"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def private_loopback():
    # Only the single-use probe CLI enters this namespace, before it starts
    # any helper or HTTP thread. Keep our uid/gid when crossing the boundary.
    require(hasattr(os, "unshare"), "loopback probes require Python 3.12 and Linux namespaces")
    uid, gid = os.getuid(), os.getgid()
    try:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
        for name, value in (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1"),
                            ("gid_map", f"{gid} {gid} 1")):
            Path("/proc/self", name).write_text(value + "\n")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            # SIOCSIFFLAGS, struct ifreq on Linux x86-64, IFF_UP.
            fcntl.ioctl(control, 0x8914, struct.pack("16sH22x", b"lo", 1))
        require([name for _, name in socket.if_nameindex()] == ["lo"], "expected loopback only")
    except OSError as exc:
        raise ValueError(f"cannot isolate Linux loopback: {exc}") from exc


@contextmanager
def memory_file(name, data=None, *, asset=False):
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        if data is None:
            os.ftruncate(fd, ASSET_CHANNEL if asset else 4096)
        else:
            require(os.write(fd, data) == len(data), "short provider copy")
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS | (fcntl.F_SEAL_WRITE if data is not None else 0))
        yield fd
    finally:
        os.close(fd)


@contextmanager
def webview(bundle, report, scratch, snapshot):
    # Both binaries are read once, verified and executed from sealed bytes.
    # A guest path never reaches dlopen. The provider has an isolated profile.
    provider = snapshot(bundle / "lib/libnilwebview.so", 128 << 20)
    helper = snapshot(bundle / "libexec/probe-webview", 4 << 20)
    require(sha256(provider).hexdigest() == report["runtime"]["lib/libnilwebview.so"]
            and sha256(helper).hexdigest() == report["linux_probe"]["adapter_sha256"],
            "probe adapter or WebView provider identity mismatch")
    env = {name: os.environ[name] for name in
           ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
           if name in os.environ}
    if os.environ.get("A2E_CAPTURE_FRAME") == "1":
        env["A2E_CAPTURE_FRAME"] = "1"
    env.update(HOME=str(scratch), TMPDIR=str(scratch), PATH=os.defpath, LANG="C.UTF-8",
               MESA_SHADER_CACHE_DISABLE="true", GIO_USE_VFS="local", GTK_A11Y="none",
               XDG_DATA_HOME=str(scratch / "data"), XDG_CONFIG_HOME=str(scratch / "config"),
               XDG_CACHE_HOME=str(scratch / "cache"), XDG_STATE_HOME=str(scratch / "state"))
    with ExitStack() as files:
        # X11 and headless runs need no access to the caller's runtime
        # directory. WebKit creates Unix sockets with a short path budget
        # even when the enclosing build and TMPDIR have long paths.
        if not env.get("WAYLAND_DISPLAY"):
            env["XDG_RUNTIME_DIR"] = files.enter_context(
                tempfile.TemporaryDirectory(prefix="a2ew-", dir="/tmp"))
        lib = files.enter_context(memory_file("a2e-webview", provider))
        exe = files.enter_context(memory_file("a2e-adapter", helper))
        with subprocess.Popen([f"/proc/self/fd/{exe}", f"/proc/self/fd/{lib}"], pass_fds=(exe, lib),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=scratch,
                              stderr=subprocess.DEVNULL) as process:
            try:
                yield process
            finally:
                process.stdin.close()
                try:
                    require(process.wait(timeout=5) == 0, "WebView probe teardown failed")
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise


class Desktop:
    def __init__(self, process, address=None, smoke=None, *, history=False):
        self.history = history
        self.process = process
        self.window = None
        self.configured = False
        self.event = None
        self.released = False
        self.address = address
        self.smoke = smoke
        self.phase = "ready"
        self.pending = None
        self.fields = {}

    def request(self, op, text, first, second, third=0):
        require(not third or op == "webview.v1.set_minimum_window_size", "unexpected third argument")
        if op == "TIME_SLEEP":
            require(self.smoke and self.phase == "retry" and not text and not second
                    and first == self.smoke["sleep_ms"], "unexpected desktop sleep")
            time.sleep(first / 1000)
            self.phase = "shown"
            return 0, ""
        if op == "webview.v1.configure":
            require(not self.configured and text == PROVIDER and not first and not second, "provider denied")
            line = "configure"
        elif op == "webview.v1.window":
            require(self.configured and self.window is None and text == "Antimatter"
                    and (first, second) == (1200, 800), "unexpected window request")
            line = f"window {first} {second} {text}"
        elif op == "webview.v1.poll":
            require(self.window == first and not second and not text and self.event is None
                    and not self.released, "invalid WebView poll")
            line = "poll"
        elif op in ("webview.v1.event_number", "webview.v1.event_text"):
            fields = NUMBERS if op.endswith("number") else TEXTS
            require(self.event == first and not second and text in fields, "unknown WebView event field")
            line = f"{op.rsplit('.', 1)[1]} {first} {text}"
        elif op == "webview.v1.release_event":
            require(self.event == first and not second and not text, "invalid WebView release")
            line = f"release_event {first}"
        elif op == "webview.v1.set_minimum_window_size":
            require(self.window == first and self.released and self.phase == "ready"
                    and not text and (second, third) == (640, 480),
                    "invalid minimum window size")
            line = "set_minimum_window_size 640 480"
        elif op == "webview.v1.navigate":
            require(self.smoke and self.phase == "minimum" and self.window == first and not second
                    and text == self.address, "unbound WebView navigation")
            line = f"navigate {text}"
        elif op == "webview.v1.evaluate_function":
            require(self.smoke and self.phase == "shown" and self.window == first and not second
                    and sha256(text.encode()).hexdigest() == self.smoke["script_sha256"],
                    "unexpected WebView script")
            line = "evaluate_function " + text.encode().hex()
        else:
            require(op in ("webview.v1.show", "webview.v1.close") and self.window is not None
                    and not text and first == self.window and not second, "unbound window")
            line = op.rsplit(".", 1)[1]
            if self.smoke and line == "show":
                require(self.phase == "navigated", "navigation incomplete")
            if self.history and line == "close":
                require(self.phase == "retry" and self.released and self.fields.get("payload_json") == '"ready"',
                        "history requires a ready WebView")
                line = "close_after_history"
        self.process.stdin.write((line + "\n").encode())
        self.process.stdin.flush()
        require(select.select([self.process.stdout], [], [], 12)[0], "WebView adapter timed out")
        reply = self.process.stdout.readline(1025)
        require(reply.endswith(b"\n") and len(reply) <= 1024, "bad WebView reply")
        kind, sep, result = reply[:-1].decode().partition(" ")
        require(sep and result and kind in ("ok", "error"), "bad WebView response")
        if kind == "error":
            return 0, result
        if op == "webview.v1.event_text":
            require(re.fullmatch(r"text:(?:[0-9a-fA-F]{2}){0,480}", result), "bad WebView event text")
            self.fields[text] = bytes.fromhex(result[5:]).decode()
            return self.fields[text], ""
        value = int(result)
        if line == "configure":
            self.configured = True
        elif op == "webview.v1.window":
            require(value > 0, "bad WebView handle")
            self.window = value
        elif line == "poll":
            require(value > 0, "missing WebView snapshot")
            self.event = value
            self.fields.clear()
        elif op == "webview.v1.event_number":
            self.fields[text] = value
        elif op == "webview.v1.release_event":
            self.event, self.released = None, True
            if self.pending is not None:
                require(self.fields.get("window") == self.window and self.fields.get("operation") == self.pending,
                        "wrong WebView completion")
                kind = self.fields.get("kind")
                if self.phase == "navigation" and kind == 3:
                    require(json.loads(self.fields["payload_json"]) == self.address, "unexpected final URL")
                    self.phase = "navigated"
                elif self.phase == "script" and kind == 5:
                    self.phase = "retry"
                else:
                    self.phase = "failed"
                self.pending = None
        elif op == "webview.v1.set_minimum_window_size":
            self.phase = "minimum"
        elif op in ("webview.v1.navigate", "webview.v1.evaluate_function"):
            require(value > 0, "bad WebView operation")
            self.pending, self.released = value, False
            self.phase = "navigation" if op.endswith(".navigate") else "script"
        elif line == "show":
            self.phase = "shown"
        elif line in ("close", "close_after_history"):
            self.window = None
        return value, ""


def occupied_error(reservation, host, port, backlog):
    # The reserved socket never listens. The second bind must encounter it.
    # Do not let the application choose an actual network destination.
    require(reservation is not None and host == "127.0.0.1"
            and (host, port) == reservation.getsockname() and backlog == 512, "unbound endpoint")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as attempt:
        attempt.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            attempt.bind((host, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                return 0, "net: Address already in use"
            raise
        raise ValueError("lost occupied port reservation")


def pack_directory(entries):
    # The SDK's limit counts entries. The separate wire bound counts bytes.
    # Refuse a result that does not fit instead of silently truncating it.
    data = bytearray()
    rows = []
    for name, kind, size, modified in entries:
        raw = name.encode()
        require(0 < len(raw) <= 255 and kind in ("directory", "file")
                and 0 <= size < (1 << 63) and (kind == "file" or not size)
                and -(1 << 63) <= modified < (1 << 63), "invalid catalog entry")
        require(len(data) + ENTRY.size + len(raw) <= 1024, "excessive catalog reply")
        data.extend(ENTRY.pack(len(raw), kind == "directory", size, modified))
        data.extend(raw)
        rows.append(dict(name=name, kind=kind, size=size, modified_ms=modified))
    return rows, data


def pattern_search(fd, raw, split, start, full):
    """Translate one binary SDK request. Neither text argument goes into the receipt."""
    require(fd is not None and 0 <= split <= len(raw) <= 1024 and full in (0, 1),
            "invalid pattern request")
    size = len(raw) - split
    packet = struct.pack("<4q", split, size, start, full) + raw
    result = subprocess.run([f"/proc/self/fd/{fd}"], pass_fds=(fd,), input=packet,
                            capture_output=True, env={}, timeout=3)
    data = result.stdout
    require(not result.returncode and not result.stderr and len(data) <= 1024
            and len(data) % 16 == 8, "invalid pattern response")
    words = struct.unpack(f"<{len(data)//8}q", data)
    require(0 <= words[0] <= 5 and (words[0] == 1) == (len(words) > 1), "invalid pattern status")
    for i in range(1, len(words), 2):
        begin, count = words[i:i+2]
        require((i > 1 and begin == count == -1) or (0 <= begin <= size and 0 <= count <= size - begin),
                "invalid pattern span")
    return data, list(words)


def serve(channel, controller, allowed, events, reservation=None, listener=None, pattern_fd=None):
    number, code, size, first, second = WIRE.unpack_from(channel, 4)
    limit = 256 if "TIME_SLEEP" in allowed or "random.hex" in allowed else 32 if "webview.v1.poll" in allowed else 16
    session = isinstance(listener, HealthListener) and listener.session
    if session:
        limit = 1024
    require(number == len(events) + 1 and number <= limit and 0 < code < len(OPERATIONS),
            "bad probe request or sequence")
    op = OPERATIONS[code]
    require(op in allowed, "probe operation denied")
    index = isinstance(listener, HealthListener) and listener.index is not None and INDEX_READ in allowed
    asset = listener.asset if index else None
    bulk_start = ASSET_OFFSET if asset or session else BULK
    if asset or session:
        require(len(channel) == ASSET_CHANNEL, "invalid asset channel size")
    bulk = index and op == "net.send_some"
    layout = session and listener.live and getattr(listener, "layout", None) is not None
    restored = session and listener.live and getattr(listener, "restoring", False)
    preference = session and listener.live and isinstance(controller, StateGrant) and controller.short_setup
    history = (session and listener.live and isinstance(controller, StateGrant)
               and (controller.short_history or controller.checkpoint))
    recovering = (session and listener.live and isinstance(controller, StateGrant)
                  and controller.recovery_pending)
    maximum = 4096 if restored else ASSET_LIMIT + 1024 if asset else 2816
    if op == LAYOUT_CREATE or (op == "checksum.sha256_hex" and size > 1024):
        require(layout and LAYOUT_CREATE in allowed, "missing layout grant")
        bulk = True
        maximum = 4096 if op == LAYOUT_CREATE else 3072
    require(size <= (maximum if bulk else 1024), "bad probe request or sequence")
    offset = bulk_start if bulk else 32
    raw = bytes(channel[offset:offset+size])
    text = "" if op in (WRITE, "checksum.sha256_hex", SEARCH, "net.send_some", LAYOUT_CREATE) else raw.decode()
    third, = struct.unpack_from("<q", channel, 1192)
    if isinstance(controller, StateGrant):
        require((not third or op in (LIST, SNAPSHOT, SEARCH, LAYOUT_CREATE, LAYOUT_READ, REMOVE_OPEN, *VERSIONED)) and
                (op.startswith("net.") or op in ("random.hex", SEARCH, INDEX_READ, LAYOUT_CREATE, LAYOUT_READ, *RETIRE, *VERSIONED) or
                 op in CATALOG or op in CATALOG_ONLY or op in SETTINGS_ONLY or
                 (not second and (first == 0 or (code == 4 and first == 1)))), "bad state arguments")
        if isinstance(listener, HealthListener) and listener.watching and op.startswith("net."):
            controller.movie_event(op)
            value, error = listener.exchange(op, first, second, raw)
            if listener.live and op == "net.received":
                if listener.bridge_call:
                    controller.surface_request(listener.bridge_call, listener.layout)
                channel[LIVE_SLOT] = listener.slot
        elif op == REMOVE_UNLINK:
            require(layout and first > 0 and not second and not size, "bad layout removal handle")
            text = controller.unlink_layout(first)
            value, error = 1, ""
        elif op in (LAYOUT_READ, REMOVE_OPEN):
            require((restored if op == LAYOUT_READ else layout) and first > 0 and second > 0
                    and first + second < size, "bad rooted layout request")
            root = raw[:first].decode()
            identity = raw[first:first+second].decode()
            name = raw[first+second:].decode()
            if op == REMOVE_OPEN:
                value = controller.open_removal(root, identity, name, third)
            else:
                payload, value = controller.read_layout(root, identity, name, third)
                digest = sha256(payload).hexdigest()
            text, error = root + "/" + name, ""
        elif op == LAYOUT_CREATE:
            require(first > 0 and second > 0 and third > 0 and first + second + third < size,
                    "bad rooted layout creation")
            root = raw[:first].decode()
            identity = raw[first:first+second].decode()
            begin = first + second
            name = raw[begin:begin+third].decode()
            payload = raw[begin+third:]
            text = root + "/" + name
            value, error = controller.create_layout(root, identity, name, payload)
        elif op in VERSIONED:
            require(preference and listener.watching and listener.bridge_call == "setup:complete"
                    and first > 0 and second > 0 and third == 32768 and first + second < size,
                    "invalid versioned setup request")
            root, identity, tail = text[:first], text[first:first+second], raw[first+second:]
            name = "setup.json"
            controller.check_setup_target(root, identity, tail[:len(name)].decode(), third)
            tail = tail[len(name):]
            text = "/state/" + name
            if op == VERSION_READ:
                require(not tail, "bad setup read")
                payload, value, revision = controller.preference_snapshot("setup.json", third, versioned=True)
                digest, error = sha256(payload).hexdigest(), ""
            else:
                require(len(tail) > 128, "missing setup edit")
                previous = tail[:64].decode("ascii"), tail[64:128].decode("ascii")
                payload = tail[128:]
                value, error = controller.replace_setup(payload, previous), ""
        elif op == INDEX_READ and preference and listener.bridge_call:
            require(index and listener.watching and not second, "invalid profile read")
            payload, value, _ = controller.preference_snapshot(text, first)
            text = "/state/" + text
            digest, error = sha256(payload).hexdigest(), ""
        elif op == INDEX_READ:
            require(index and listener.watching and not (listener.live and listener.bridge_call)
                    and not second and text == (asset or "index.html"),
                    "no admitted renderer index or asset")
            controller.index_snapshot(text, first)
            text, payload = "/renderer/" + text, listener.index
            digest = sha256(payload).hexdigest()
            value, error = 1700000000000, ""
        elif op in HEALTH_ONLY:
            raise ValueError("health operation requires a watched test listener")
        elif recovering and controller.locked and op in ("file.exists", REGULAR, READ):
            require(not second and listener.handle is None, "invalid conversation recovery")
            value, error = controller.recover_history(op, text, first)
        elif op == "net.listen":
            require(not recovering, "missing conversation recovery")
            require(controller.locked, "listen requires locked private state")
            if listener is not None:
                value, error = listener.listen(text, first, second)
            else:
                value, error = occupied_error(reservation, text, first, second)
        elif op in ("net.wait", "net.next_ready"):
            require(not text and not second and first == (100 if op == "net.wait" else 0)
                    and listener is not None and listener.watching,
                    "bad idle wait arguments")
            controller.movie_event(op)
            value, error = listener.wait_idle(first) if op == "net.wait" else listener.next_ready()
        elif op in ("net.set_blocking", "net.watch"):
            require(controller.locked and listener is not None and not text, "no active listener")
            if op == "net.set_blocking":
                require(second == 0, "expected nonblocking listener")
                value, error = listener.set_blocking(first, False)
            else:
                value, error = listener.watch(first, second)
        elif op == SEARCH:
            require(listener is not None and listener.watching and pattern_fd is not None,
                    "no active relay pattern adapter")
            controller.relay_search()
            value, words = pattern_search(pattern_fd, raw, first, second, third)
            error = ""
        elif op in SETTINGS_ONLY:
            require(controller.starting and controller.settings_locked and listener is not None
                    and listener.watching, "settings require locked startup")
            if op == WRITE:
                require(0 < first < size and second in (0, 1), "bad settings publication")
                text = raw[:first].decode()
                payload = raw[first:]
                if history:
                    value, error = controller.write_history(text, payload, bool(second))
                elif preference:
                    value, error = controller.write_preference(text, payload, bool(second))
                else:
                    value, error = controller.write_settings(text, payload, bool(second))
            elif op == HELD:
                require(not size and not second, "bad settings lock query")
                value, error = controller.settings_lock_held(first)
            elif op == REGULAR:
                require(not first and not second, "bad settings inspection")
                if ((preference and text in ("/state/user.json", "/state/setup.json")) or
                        (history and text == "/state/conversations.json")):
                    value, error = controller.request(op, text)
                else:
                    value, error = controller.private_settings(text)
            else:
                require(not second, "bad settings read")
                if history and text == "/state/conversations.json":
                    value, error = controller.read_history(text, first), ""
                elif controller.engine_active is True and not layout:
                    value, error = controller.engine_manifest(text, first)
                else:
                    value, error = controller.read_settings(text, first), ""
        elif op == "checksum.sha256_hex" and HELD in allowed:
            require(listener is not None and listener.watching and not first and not second,
                    "unexpected settings checksum")
            value, error = controller.settings_digest(raw), ""
        elif op == "checksum.sha256_hex":
            require(controller.starting and controller.settings_locked and listener is not None
                    and listener.watching and not first and not second and raw == b"ADKS1\0"
                    and not any(row["operation"] == op for row in events), "unexpected settings checksum")
            value, error = sha256(raw).hexdigest(), ""
        elif op == "random.bytes":
            require(controller.starting and listener is not None and listener.watching
                    and not text and not second and first == 16
                    and not any(row["operation"] == op for row in events)
                    and events and events[-1].get("path") == "/state/impulse-schedule.json",
                    "unexpected journal entropy request")
            # NIL text holds arbitrary bytes, including NUL and non-UTF-8.
            controller.journal_ready()
            value, error = os.urandom(first), ""
            require(len(value) == first, "incomplete operating system entropy")
        elif op == "random.hex":
            require(controller.starting and listener is not None and listener.watching
                    and not text and not second, "unexpected startup entropy request")
            if first == 8:
                require([row["bytes"] for row in events if row["operation"] in (op, "random.bytes")] == [24, 16]
                        and events[-1]["operation"] == HELD and events[-1]["value"] == 1,
                        "unexpected relay entropy request")
                controller.relay_ready()
            else:
                require(first == 24 and not any(row["operation"] == op for row in events),
                        "unexpected startup entropy request")
            # Match the SDK's lowercase hex from the operating system. Return
            # the bytes only to this task. Keep just the count in evidence.
            value, error = os.urandom(first).hex(), ""
            require(len(value) == first * 2, "incomplete operating system entropy")
        elif op in STARTUP_ONLY or op in CATALOG_ONLY:
            require(controller.starting and listener is not None and listener.watching
                    and any(row["operation"] == "random.hex" for row in events), "expected server startup")
            if op in CATALOG or op in CATALOG_ONLY:
                require(first > 0 and second > 0 and first + second <= size
                        and (op == LIST or first + second < size), "invalid catalog spans")
                root = channel[32:32+first].decode()
                identity = channel[32+first:32+first+second].decode()
                child = channel[32+first+second:32+size].decode()
                text = root + "/" + child if child else root
                if op == LIST:
                    value, error = controller.list_catalog(root, identity, child, third), ""
                elif op == INSPECT and child == "pensieve":
                    value, error = 0, controller.inspect_pensieve(root, identity, child)
                elif op == SNAPSHOT:
                    value, error = 0, controller.read_idle(root, identity, child, third)
                else:
                    value, error = controller.catalog(op, root, identity, child), ""
            else:
                value, error = controller.request(op, text)
        elif op == "std_time.now":
            require(controller.locked and not text, "wall clock requires locked private state")
            if controller.engine_active:
                controller.movie_event(op)
            value, error = time.time_ns() // 1_000_000, ""
            if preference:
                controller.preference_time(value)
        else:
            value, error = controller.request(op, text, bool(first))
    else:
        value, error = controller.request(op, text, first, second, third)
    data = (value if isinstance(value, str) else error).encode()
    reply = 0 if isinstance(value, str) else value
    if op in ("random.bytes", READ, SEARCH) and not error:
        reply, data = 0, value
    if op == LIST:
        value, data = pack_directory(value)
        reply = len(value)
    if op in ("file.inspect_rooted_directory", "file.create_verified_rooted_private_directory", INSPECT) and not error:
        path = text.encode()
        reply, data = len(path), path + data
    if op in (INDEX_READ, LAYOUT_READ, VERSION_READ):
        data = payload + digest.encode("ascii")
        if op == VERSION_READ:
            data += revision.encode("ascii")
    long_request = op == "net.received" and len(data) > 1024
    if long_request:
        require(listener.live and LAYOUT_CREATE in allowed and listener.layout, "unexpected long POST")
    require(len(data) <= ((ASSET_LIMIT if asset else 2048) + 64 if op == INDEX_READ
                          else 3072 + 64 if op == LAYOUT_READ else 4096 if long_request else 1024),
            "excessive service reply")
    row = {"operation": op, "value": value, "error": error}
    if op == SEARCH:
        row = {"operation": op, "pattern_bytes": first, "input_bytes": size - first,
               "start": second, "full": bool(third), "result": words, "error": error}
    elif op in ("random.hex", "random.bytes"):
        row = {"operation": op, "bytes": first, "error": error}
    elif op == "checksum.sha256_hex":
        row["bytes"] = size
    elif op == HELD:
        row["handle"] = first
    elif op == LAYOUT_READ:
        row = dict(operation=op, path=text, limit=third, modified_ms=value, mode=0o600,
                   bytes=len(payload), sha256=digest, error="")
    elif op in RETIRE:
        row = dict(operation=op, path=text, error="")
        if op == REMOVE_OPEN:
            row["limit"] = third
    elif op == LAYOUT_CREATE:
        row.update(path=text, bytes=len(payload), sha256=sha256(payload).hexdigest(), mode=0o600)
    elif op == WRITE:
        row.update(path=text, replace=bool(second), bytes=len(payload), sha256=sha256(payload).hexdigest())
    elif op == READ:
        row = {"operation": op, "path": text, "limit": first, "error": error}
        if not error:
            row.update(bytes=len(data), sha256=sha256(data).hexdigest())
    elif op in (INDEX_READ, VERSION_READ):
        row = dict(operation=op, path=text, limit=first if op == INDEX_READ else third,
                   modified_ms=value, bytes=len(payload), sha256=digest, error="")
        if op == VERSION_READ:
            row["revision"] = revision
    elif op == VERSION_REPLACE:
        row = dict(operation=op, path=text, limit=third, bytes=len(payload), sha256=sha256(payload).hexdigest(),
                   previous_sha256=previous[0], previous_revision=previous[1], revision=value, error="")
    elif ((op == REGULAR and preference) or
          (text == "/state/conversations.json" and (recovering or (history and op == REGULAR)))):
        row["path"] = text
    elif op == "net.wait":
        row["timeout_ms"] = first
    elif op == "net.send_some":
        row.update(listener.response)
    elif op in ("file.exists", "file.is_private_directory") and controller.engine_active:
        row["path"] = text
    elif op in STARTUP_ONLY or op in CATALOG_ONLY or (LIST in allowed and
            (text in ("/state/impulse-schedule.json", "/state/model-downloads", "/runtime",
                      "/state/model-download-location", "/state/goetic-preferences.json") or
             text.startswith("/state/dimension-settings"))):
        row["path"] = text
    if op in (LIST, SNAPSHOT):
        row["limit"] = third
    if op == "net.listen":
        row["port"] = first
    if op in ("net.set_blocking", "net.watch", "net.accept", "net.set_no_delay", "net.peer_address",
              "net.receive", "net.unwatch", "net.close"):
        row.update(handle=first, argument=second)
    if op == "webview.v1.navigate":
        row["address"] = text
    if op == "webview.v1.evaluate_function":
        row["script_sha256"] = sha256(text.encode()).hexdigest()
    if op == "TIME_SLEEP":
        row["ms"] = first
    if op in ("webview.v1.event_number", "webview.v1.event_text"):
        row["field"] = text
    events.append(row)
    WIRE.pack_into(channel, 4, number, code, len(data), reply, 0)
    offset = bulk_start if op in (INDEX_READ, LAYOUT_READ, VERSION_READ) or long_request else 32
    channel[offset:offset+len(data)] = data
    channel[0] = 3 if error else 2


def guest_setup(command, report, root, env, *, index=False, profile=False):
    # Use the untouched server edition's own fresh-state default. This function
    # has neither a service channel nor a clock grant. Bind it to the same image.
    policy = report["linux_probe"]
    if profile:
        function = policy["live"]["profile_function"]
    else:
        function = policy["index"]["setup"]["function"] if index else policy["smoke"]["setup_function"]
    data = command[3].parent
    result = subprocess.run([*command[:2], "server", data / "server.nil.lz4", data / "server.anpg", function],
                            cwd=root, env=env, capture_output=True, timeout=15)
    require(result.returncode == 0 and not result.stderr, f"guest default failed for {function}")
    reply = json.loads(result.stdout)
    require(reply["execution"] == "anpg-native-nil" and reply["role"] == "server"
            and reply["function"] == function and reply["sha256"] == report["roles"]["server"]["sha256"]
            and isinstance(reply["value"], str), "wrong setup function or edition")
    return reply


def _server_command(command):
    data = command[3].parent
    return [*command[:2], "server", data / "server.nil.lz4", data / "server-listener.anpg", "main"]


def probe(bundle, root, receipt, report, role, scenario, command, snapshot, files=None):
    version = _VERSIONS.get(report["linux_probe"].get("schema"), 0)
    if role == "desktop" and scenario == "live" and version >= 19:
        # Finish both roles and close their descriptors before restarting.
        fresh = StateGrant(root / "live-server", "live", conversation_restart=version >= 22,
                           conversation_edit=version >= 23, renderer_checkpoint=version >= 24,
                           conversation_draft=version >= 25, clear_draft=26 <= version <= 28,
                           stale_draft=version in (27, 28), preserve_clear=version == 28,
                           message_bookmark=version in (29, 30), remove_bookmark=version == 30,
                           draft_revisions=version >= 31, multiline_draft=version >= 32,
                           thread_rename=version >= 34, stale_rename=version >= 35,
                           stale_selection=version >= 36, empty_selection=version == 37,
                           selection_fallback=version == 38, selection_switch=version == 39)
        first = _launch(bundle, root, receipt, report, role, scenario, command.copy(), snapshot, files, fresh)
        previous = first["live_server"]
        if version == 20:
            if __package__:
                from .probe_live import EditListener
            else:
                from probe_live import EditListener
            # Both edits use the same base version under fresh locks.
            fresh = fresh.reopen(edit=True)
            member = report["linux_probe"]["live"]["edit"]["member"]
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                reservation.bind(("127.0.0.1", 0))
                client = EditListener(reservation, files, member, fresh.restored_layout, fresh.edit_layouts)
                with closing(client):
                    previous = _launch(bundle, root / "live-server", receipt, report, "server", scenario,
                                       _server_command(command), snapshot, files, fresh, live_listener=client)
            first["edit"] = dict(previous, order=client.names)
        elif version >= 21:
            if __package__:
                from .probe_live import SetupListener
            else:
                from probe_live import SetupListener
            live = report["linux_probe"]["live"]
            phases = ["setup_save", "setup_read"]
            if version >= 22:
                phases.append("history_save")
                if version >= 23:
                    phases.append("history_edit")
                if version >= 25:
                    phases.append("history_draft")
                if version in (29, 30):
                    phases.append("history_bookmark")
                    if version == 30:
                        phases.append("history_unpin")
                elif version >= 31:
                    phases.append("history_newer")
                elif version >= 26:
                    phases.append("history_clear")
                if version >= 27:
                    phases.append("history_stale")
                if version >= 31:
                    phases.append("history_fresh")
                if version >= 34:
                    phases.append("history_rename")
                if version >= 35:
                    phases.append("history_rename_replay")
                if version >= 36:
                    phases.extend(SELECTION_PHASES)
                if version == 39:
                    phases.extend(SWITCH_PHASES)
                phases.append("history_read")

            def run_server(grant, policy, *, escaped=False):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    with closing(SetupListener(reservation, files, grant, policy, unicode_escapes=escaped)) as client:
                        result = _launch(bundle, root / "live-server", receipt, report, "server", scenario,
                                         _server_command(command), snapshot, files, grant, live_listener=client)
                        return dict(result, order=client.names)

            for phase in phases:
                policy = live[phase if phase in HISTORY_EDITS else
                              "history" if phase.startswith("history_") else "completion"]
                fresh = fresh.reopen(completion=phase == "setup_save")
                result = run_server(fresh, policy, escaped=version >= 33 and phase == "history_fresh")
                for key in ("layout", "settings", "preferences", "history"):
                    if key in previous:
                        if key == "history" and phase in HISTORY_EDITS and not fresh.replay_read_only:
                            # A delayed request intentionally has an older
                            # base than the file the application must read.
                            current = policy.get("current_revision", policy["base_revision"])
                            require(previous[key]["value"]["revision"] == current
                                    and result[key]["value"]["revision"] == current + 1,
                                    "conversation did not advance exactly once")
                        else:
                            require(previous[key] == result[key], "unexpected state change during completion")
                first[phase] = result
                previous = result
        restored = fresh.reopen()
        second = _launch(bundle, root, receipt, report, role, scenario, command.copy(), snapshot, files, restored)
        after = second["live_server"]
        for key in ("layout", "settings", "preferences", "history"):
            if key == "history" and version == 38:
                before = previous[key]["value"]
                require(before["revision"] == 7 and before["activeThreadId"] is None
                        and after[key]["value"] == dict(before, revision=8, activeThreadId=before["threads"][0]["id"]),
                        "unexpected selection change on restart")
            elif key in previous:
                require(previous[key] == after[key], "live state changed on restart")
        first["reopen"] = second
        if version == 38:
            # Reacquire both locks in a separate, read-only server after the WebView closes.
            final = run_server(restored.reopen(), live["history"])
            for key in ("layout", "settings", "preferences", "history"):
                require(final[key] == after[key], "selection fallback did not survive restart")
            first["history_fallback_read"] = final
        return first
    if role != "server" or scenario not in REOPEN:
        return _launch(bundle, root, receipt, report, role, scenario, command, snapshot, files)

    # Two independent processes, one disposable profile. Close the first
    # listener, channel and locks before reacquiring any resource by name.
    policy = report["linux_probe"]
    family = scenario.removesuffix("-reopen")
    _check_fixture(policy, family, scenario)
    fresh = StateGrant(root, family)
    first = _launch(bundle, root, receipt, report, role, family, command.copy(), snapshot, files, fresh)
    require(first.get("settings", {}).get("published_sha256") == policy["settings"]["replace_sha256"],
            "settings migration did not complete")
    second = _launch(bundle, root, receipt, report, role, scenario, command, snapshot, files, fresh.reopen())
    require(second.get("settings") == first["settings"], "reopened settings do not match")
    second["first_launch"] = first
    return second


REOPEN = ("settings-reopen", "relay-reopen", "engine-reopen", "movie-reopen", "health-reopen",
          "repeat-reopen", "index-reopen", "asset-reopen", "session-reopen")
_VERSIONS = {f"a2e.linux.probe.v{n}": n for n in range(1, 40)}


def _check_fixture(policy, family, scenario):
    minimum = {"settings": 6, "relay": 7, "engine": 8, "movie": 9, "health": 10, "repeat": 12,
               "index": 13, "asset": 14, "session": 15, "live": 16}[family]
    require(_VERSIONS.get(policy.get("schema"), 0) >= minimum
            and scenario in policy.get(family, {}).get("fixtures", []),
            f"no signed {family} scenario")


def _check_http_stop(output, listener, phase):
    # A failed save can leave startup evidence incomplete. Report the guest
    # stop before collecting the evidence that depends on a completed turn.
    blocked = output.get("blocked")
    if blocked and blocked["interop"] != "net.wait":
        raise ValueError(f"{phase} stopped at {blocked['interop']} in {blocked['function']} line {blocked['line']}")
    require(listener.complete and blocked, f"incomplete HTTP exchange or unexpected stop during {phase}")


def _launch(bundle, root, receipt, report, role, scenario, command, snapshot, files, state=None,
            *, live_listener=None):
    policy = report["linux_probe"]
    allowed = policy["operations"][role]
    require(allowed, "no Linux probe authorized for this role")
    env = {"HOME": str(root), "PATH": os.defpath, "TMPDIR": str(root)}
    events = []
    output = {"event": "linux.probe", "role": role, "scenario": scenario, "services": events,
              "execution": "anpg-native-nil", "reliquary_sha256": receipt["sha256"],
              "sha256": report["roles"][role]["sha256"]}
    version = _VERSIONS.get(policy.get("schema"), 0)
    repeat = role == "server" and scenario in ("repeat", "repeat-reopen")
    live = scenario == "live"
    live_server = live_listener is not None
    fresh_profile = live and version >= 17
    lambda_desktop = live and version >= 18
    lambda_layout = live and version >= 19
    editing = live_server and version == 20 and state is not None and bool(state.edit_layouts)
    phase = state.setup_phase if live and version >= 21 and state is not None else None
    short_setup = live_server and state is not None and (state.short_setup or state.short_history)
    restoring_history = version >= 22 and phase == "complete"
    checkpoint = version >= 24 and restoring_history
    if not short_setup or phase != "save":
        allowed = [op for op in allowed if op not in VERSIONED]
    if not editing:
        allowed = [op for op in allowed if op not in RETIRE]
    restored_layout = state.restored_layout if lambda_layout and state else None
    if not (lambda_layout and live_server and (not restored_layout or editing)):
        allowed = [op for op in allowed if op != LAYOUT_CREATE]
    if short_setup or not (restored_layout and live_server):
        allowed = [op for op in allowed if op != LAYOUT_READ]
    require((not live and not live_server) or (live and role == ("server" if live_server else "desktop")),
            "live renderer must start from the desktop")
    session = live_server or (role == "server" and scenario in ("session", "session-reopen"))
    if session or live:
        family = "live" if live else "session"
        _check_fixture(policy, family, scenario)
        limits = policy[family]
        members = limits.get("members")
        session_members(members, live=live)
        if live:
            guest_bridge = {
                "channels": ["surface:get", "surface:open-layout"], "method": "POST",
                "path": "/api/bridge", "max_bytes": 256, "response_limit": 1024,
                "missing": ["/state/desktop-surface.json", "/state/lambda-layout.json"],
            } if lambda_desktop else None
            if lambda_layout:
                guest_bridge["channels"].append("surface:commit-layout")
                guest_bridge["max_bytes"] = 4096
                require(all(op in policy["operations"]["server"] for op in (LAYOUT_CREATE, LAYOUT_READ)),
                        "missing layout operation")
            reopen_clients = len(members) + 3 + int(version >= 24)
            layout = {
                "expected_version": 0, "max_bytes": 3072, "commits": 1,
                "reopen": {"clients": reopen_clients, "waits": 2 * reopen_clients,
                           "response_limit": 4096, "read_limit": 921600},
            } if lambda_layout else None
            require(limits.get("guest_bridge") == guest_bridge and
                    json.dumps(limits.get("layout"), sort_keys=True) == json.dumps(layout, sort_keys=True),
                    "invalid live guest bridge")
            if version == 20:
                edit = {"clients": 6, "waits": 12, "member": members[0], "expected_version": 1,
                        "commits": 2, "name": "Plan", "stale_name": "Old!"}
                require(limits.get("edit") == edit and type(limits["edit"]["expected_version"]) is int
                        and all(op in policy["operations"]["server"] for op in RETIRE),
                        "invalid live layout edit")
            if version >= 21:
                completion = {"clients": 4, "waits": 8, "member": members[0],
                              "save": ["user:set", "setup:complete"], "read": ["user:get", "setup:get"],
                              "name": "Ada", "read_limit": 32768, "max_bytes": 768,
                              "request_limit": 256, "response_limit": 1024}
                require(json.dumps(limits.get("completion"), sort_keys=True) == json.dumps(completion, sort_keys=True)
                        and all(op in policy["operations"]["server"] for op in VERSIONED)
                        and "edit" not in limits and not set(RETIRE).intersection(policy["operations"]["server"]),
                        "invalid setup completion")
            if version >= 22:
                history = {
                    "member": members[0], "save": ["conversations:load", "conversations:save"],
                    "read": ["conversations:load"], "save_clients": 4, "read_clients": 3,
                    "save_waits": 8, "read_waits": 6, "request_limit": 1024, "response_limit": 1024,
                    "max_bytes": 768, "read_limit": 32505856, "drain_ms": 10000,
                    "thread": {"id": "desk-1", "title": "A2E notebook", "messages": [],
                               "createdAt": 1700000000000, "pinnedAt": 1700000000001},
                }
                require(json.dumps(limits.get("history"), sort_keys=True) == json.dumps(history, sort_keys=True)
                        and all(op in policy["operations"]["server"] for op in (WRITE, READ, REGULAR)),
                        "invalid conversation restart")
            if version >= 23:
                history_edit = {
                    "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                    "member": members[0], "base_revision": 1, "request_limit": 1024, "response_limit": 1024,
                    "message": {"id": "note-1", "role": "user", "content": "Keep this note after restart."},
                    "stale_content": "Replace this with a stale note.",
                }
                require(json.dumps(limits.get("history_edit"), sort_keys=True) == json.dumps(history_edit, sort_keys=True),
                        "invalid conversation edit")
            else:
                require("history_edit" not in limits, "unsigned conversation edit")
            if version >= 25:
                draft = {
                    "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
                    "member": members[0], "base_revision": 2, "thread_revision": 2, "mode": "receipt",
                    "request_limit": 1024, "response_limit": 1024,
                    "draft": {"text": "Keep this draft.", "attachments": []},
                    "body_sha256": sha256(draft_request()).hexdigest(),
                }
                require(json.dumps(limits.get("history_draft"), sort_keys=True) == json.dumps(draft, sort_keys=True),
                        "invalid conversation draft")
            else:
                require("history_draft" not in limits, "unsigned conversation draft")
            if version >= 27:
                removal = version == 30
                base = 4 if removal else 3
                delayed = sha256(checkpoint_exchange(revision=base, message_bookmark=removal)[0]).hexdigest()
            if version in (29, 30):
                bookmark = {
                    "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                    "member": members[0], "base_revision": 3, "thread_revision": 2, "mode": "receipt",
                    "request_limit": 1024, "response_limit": 1024, "bookmark": message_bookmark(),
                    "body_sha256": sha256(bookmark_request()).hexdigest(),
                }
                if removal:
                    bookmark["save"][1] = "conversations:load"
                else:
                    bookmark["delayed_sha256"] = delayed
                require(json.dumps(limits.get("history_bookmark"), sort_keys=True) == json.dumps(bookmark, sort_keys=True),
                        "invalid message bookmark")
            else:
                require("history_bookmark" not in limits, "unsigned message bookmark")
            if version == 30:
                unpin = {
                    "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                    "member": members[0], "base_revision": 4, "thread_revision": 2, "mode": "receipt",
                    "request_limit": 1024, "response_limit": 1024, "pinned": [],
                    "body_sha256": sha256(unpin_request()).hexdigest(), "delayed_sha256": delayed,
                }
                require(json.dumps(limits.get("history_unpin"), sort_keys=True) == json.dumps(unpin, sort_keys=True),
                        "invalid bookmark removal")
            else:
                require("history_unpin" not in limits, "unsigned bookmark removal")
            if version >= 31:
                for turn, prior in (("history_newer", 3), ("history_fresh", 4)):
                    body = revised_draft_request(prior, multiline_draft=version >= 32,
                                                 unicode_escapes=version >= 33 and turn == "history_fresh")
                    change = dict(draft, base_revision=prior, body_sha256=sha256(body).hexdigest(),
                                  draft=json.loads(body)["args"][0]["drafts"]["desk-1"])
                    if turn == "history_newer":
                        change.update(save=["conversations:save"] * 2, delayed_sha256=delayed)
                    require(json.dumps(limits.get(turn), sort_keys=True) == json.dumps(change, sort_keys=True),
                            "invalid draft revision")
            else:
                require("history_newer" not in limits and "history_fresh" not in limits, "unsigned draft revision")
            if version >= 34:
                body = rename_request()
                rename = dict(draft, base_revision=5, title=json.loads(body)["args"][0]["threads"][0]["title"],
                              body_sha256=sha256(body).hexdigest())
                del rename["draft"]
                require(json.dumps(limits.get("history_rename"), sort_keys=True) == json.dumps(rename, sort_keys=True),
                        "invalid thread rename")
            else:
                require("history_rename" not in limits, "unsigned thread rename")
            if 26 <= version <= 28:
                clear = {
                    "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                    "member": members[0], "base_revision": 3, "thread_revision": 2, "mode": "receipt",
                    "request_limit": 1024, "response_limit": 1024, "drafts": {},
                    "body_sha256": sha256(clear_request()).hexdigest(),
                }
                require(json.dumps(limits.get("history_clear"), sort_keys=True) == json.dumps(clear, sort_keys=True),
                        "invalid draft clear")
            else:
                require("history_clear" not in limits, "unsigned draft clear")
            if version >= 27:
                stale = {
                    "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
                    "member": members[0], "base_revision": base, "current_revision": base + 1, "thread_revision": 2,
                    "mode": "receipt", "request_limit": 1024, "response_limit": 1024,
                    "body_sha256": delayed,
                }
                if version >= 28:
                    stale["allow_replace"] = False
                require(json.dumps(limits.get("history_stale"), sort_keys=True) == json.dumps(stale, sort_keys=True),
                        "invalid stale draft")
            else:
                require("history_stale" not in limits, "unsigned stale draft")
            if version >= 35:
                old, _ = checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=True)
                replay = dict(stale, base_revision=5, current_revision=6, current_thread_revision=3,
                              body_sha256=sha256(old).hexdigest())
                require(json.dumps(limits.get("history_rename_replay"), sort_keys=True)
                        == json.dumps(replay, sort_keys=True), "invalid stale rename")
            else:
                require("history_rename_replay" not in limits, "unsigned stale rename")
            for turn in SELECTION_PHASES:
                if version < 36:
                    require(turn not in limits, "unsigned selection test")
                    continue
                select = turn == "history_select"
                body = selection_request(turn, empty_selection=version == 37, selection_fallback=version == 38)
                expected_turn = dict(replay, base_revision=6 if select else 5,
                                     current_revision=6 if select else 7, allow_replace=select,
                                     active_thread_id=None if version == 38 else "desk-2",
                                     body_sha256=sha256(body).hexdigest())
                del expected_turn["thread_revision"], expected_turn["current_thread_revision"]
                require(json.dumps(limits.get(turn), sort_keys=True) == json.dumps(expected_turn, sort_keys=True),
                        "invalid selection test")
            for turn in SWITCH_PHASES:
                if version != 39:
                    require(turn not in limits, "unsigned selection switch")
                    continue
                switch = turn == "history_switch"
                body = selection_request(turn, selection_switch=True)
                expected_turn = dict(limits["history_selection_only"], base_revision=7,
                                     current_revision=7 if switch else 8, allow_replace=switch,
                                     active_thread_id="desk-1", body_sha256=sha256(body).hexdigest())
                require(json.dumps(limits.get(turn), sort_keys=True) == json.dumps(expected_turn, sort_keys=True),
                        "invalid selection switch")
            if version >= 24:
                revision = {24: 2, 25: 3, 26: 4, 27: 5, 28: 4, 29: 4, 30: 5,
                            31: 5, 32: 5, 33: 5, 34: 6, 35: 6, 36: 7, 37: 7, 38: 7, 39: 8}[version]
                request_body, reply_body = checkpoint_exchange(revision=revision, message_bookmark=version == 29,
                                                               draft_revisions=version >= 31,
                                                               multiline_draft=version >= 32,
                                                               thread_rename=version >= 34, stale_selection=version >= 36,
                                                               empty_selection=version == 37,
                                                               selection_fallback=version == 38,
                                                               selection_switch=version == 39)
                expected = {
                    "channel": "conversations:save", "mode": "receipt", "revision": revision,
                    "requests": 1,
                    "request_limit": 1024, "response_limit": 1024,
                    "body_sha256": sha256(request_body).hexdigest(), "reply_sha256": sha256(reply_body).hexdigest(),
                }
                if version == 38:
                    expected.update(allow_replace=True, result_revision=8, active_thread_id="desk-2")
                require(json.dumps(limits.get("checkpoint"), sort_keys=True) == json.dumps(expected, sort_keys=True),
                        "invalid renderer checkpoint")
            else:
                require("checkpoint" not in limits, "unsigned renderer checkpoint")
            bridge = ["setup:get", "user:get"] if fresh_profile else ["setup:get"]
            profile_function = "antimatter__preferences__default_profile" if fresh_profile else None
            require(limits.get("order") == "index-then-browser" and limits.get("bridge") == bridge
                    and limits.get("profile_function") == profile_function and limits.get("ready") == "ready",
                    "invalid live renderer contract")
        require([name for name in members if not name.endswith(".ttf")] == policy.get("asset", {}).get("members")
                and files and
                set(files) == {"index.html", *members} and 0 < len(files["index.html"]) <= 2048 and
                all(0 < len(files[name]) <= ASSET_LIMIT for name in members) and
                sum(map(len, files.values())) <= 4 << 20, "invalid renderer session projection")
        require(limits.get("total_bytes") == 4 << 20 and limits.get("service_limit") == 1024,
                "wrong session size or service limit")
        if session:
            if editing:
                members = [edit["member"]]
            if short_setup:
                members = [completion["member"]]
            output.update(members=members, service_limit=limits["service_limit"])
    asset = None
    if role == "server" and scenario in ("asset", "asset-reopen"):
        _check_fixture(policy, "asset", scenario)
        require(files and len(files) == 1, "expected one renderer asset")
        asset = next(iter(files))
        require(asset in policy["asset"]["members"] and 0 < len(files[asset]) <= ASSET_LIMIT,
                "missing signed renderer asset")
        output["asset"] = asset
    index = session or asset is not None or (role == "server" and scenario in ("index", "index-reopen"))
    if not index:
        allowed = [op for op in allowed if op != INDEX_READ]
    health = index or repeat or (role == "server" and scenario in ("health", "health-reopen"))
    movie = health or (role == "server" and scenario in ("movie", "movie-reopen"))
    engine = movie or (role == "server" and scenario in ("engine", "engine-reopen"))
    relay = engine or (role == "server" and scenario in ("relay", "relay-reopen"))
    reopen = role == "server" and (scenario in REOPEN or restored_layout is not None)
    settings = relay or reopen or (role == "server" and scenario == "settings")
    if not relay:
        allowed = [op for op in allowed if op != SEARCH]
    if not movie:
        allowed = [op for op in allowed if op not in ("net.wait", "net.next_ready")]
    if not health:
        allowed = [op for op in allowed if op not in HEALTH_ONLY]
    catalog = settings or (role == "server" and scenario in ("catalog", "catalog-seeded"))
    startup = catalog or (role == "server" and scenario == "startup")
    paired = role == "desktop" and scenario == "paired"
    loopback = startup or paired or live or (role, scenario) in (("server", "listener"), ("desktop", "smoke"))
    if startup or paired:
        require(version >= 4 and
                ("startup" if startup else "paired_server") in policy, "no signed startup or paired scenario")
    if settings:
        _check_fixture(policy, scenario.removesuffix("-reopen"), scenario)
        if engine:
            require(SEARCH in allowed and policy.get("pattern_sha256"), "engine requires signed search")
            output.update(keyring=policy["engine"]["keyring"], search_path=policy["engine"]["search_path"])
        if movie:
            require("net.wait" in allowed and "net.next_ready" in allowed, "missing signed wait operations")
            if health:
                require(all(op in allowed for op in HEALTH_ONLY), "missing signed health operations")
            limits = policy[scenario.removesuffix("-reopen")]
            require(limits["local_limit"] == (288 if version >= 11 else 256), "unexpected local limit")
            if index:
                require(INDEX_READ in allowed and limits.get("cell_limit") == (32768 if session else 10240),
                        "missing signed renderer index policy")
                if session:
                    output["cell_limit"] = limits["cell_limit"]
                if session or asset is not None:
                    require(limits.get("text_limit") == (9 << 20 if session else 6 << 20), "wrong asset text limit")
                    output["text_limit"] = limits["text_limit"]
                else:
                    require(files and set(files) == {"index.html"} and 0 < len(files["index.html"]) <= 2048,
                            "missing signed renderer index")
            if repeat or index:
                clients = 1 + len(limits["members"]) if session else 2 if repeat else 1
                if lambda_desktop:
                    clients += len(guest_bridge["channels"])
                budgets = (3276800, 51200, 1920) if session else (327680, 10240, 192)
                actual = tuple(limits.get(k) for k in ("step_limit", "call_limit", "clock_limit"))
                require(limits.get("clients") == clients and
                        limits.get("wait") == {"timeout_ms": 100, "count": 2 * clients, "ready": 1}
                        and actual == budgets, f"unexpected {scenario} limits")
                output["step_limit"] = limits["step_limit"]
            output.update(call_limit=limits["call_limit"], clock_limit=limits["clock_limit"])
        if reopen:
            require(state is not None, "missing original settings grant")
            fallback = version == 38 and checkpoint and state.fallback_checkpoint
            if state.replay_read_only or (not editing and not fallback
                                          and phase not in ("save", "history_save", *HISTORY_EDITS)):
                allowed = [op for op in allowed if op != WRITE]
    else:
        allowed = [op for op in allowed if op not in SETTINGS_ONLY]
    if catalog and not settings:
        require(version >= 5 and
                scenario in policy.get("catalog", {}).get("fixtures", []), "no signed catalog scenario")
    if not catalog:
        allowed = [op for op in allowed if op not in CATALOG_ONLY]
    if role == "server" and not startup:
        allowed = [op for op in allowed if op not in STARTUP_ONLY]
    if loopback:
        require(version >= 3,
                "no signed loopback scenario")
        if not reopen and not live_server and restored_layout is None:
            private_loopback()
        output["network"] = "private-loopback"
    with ExitStack() as resources:
        reservation = listener = renderer = pattern_fd = None
        if relay and SEARCH in allowed:
            helper = snapshot(bundle / "libexec/probe-pattern", 4 << 20)
            require(sha256(helper).hexdigest() == policy.get("pattern_sha256"),
                    "pattern adapter identity mismatch")
            pattern_fd = resources.enter_context(memory_file("a2e-pattern", helper))
        if role == "server":
            if live_server:
                require("net.listen" in allowed and live_listener.live, "missing live listener")
                listener = live_listener
                env["ANTIMATTER_PORT"] = str(listener.port)
            elif scenario == "occupied" or loopback:
                require("net.listen" in allowed, "no signed occupied port scenario")
                reservation = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                reservation.bind(("127.0.0.1", 0))
                if health:
                    listener = HealthListener(reservation, clients=2 if repeat else 1,
                                              index=bytes(files[asset or "index.html"]) if index else None,
                                              asset=asset, session={name: bytes(files[name]) for name in members}
                                              if session else None)
                    resources.callback(listener.close)
                elif loopback:
                    listener = Listener(reservation)
                env["ANTIMATTER_PORT"] = str(reservation.getsockname()[1])
            controller = resources.enter_context(state or StateGrant(root, "fresh" if scenario == "occupied" else scenario))
            if index:
                default = guest_setup(command, report, root, env, index=True)
                setup = (default["value"] + "\n").encode()
                if fresh_profile:
                    controller.prepare_index(setup, session=members, fresh_profile=True,
                                             lambda_desktop=lambda_desktop, lambda_layout=lambda_layout)
                elif session:
                    controller.prepare_index(setup, session=members)
                else:
                    controller.prepare_index(setup, asset=asset)
                output["setup"] = dict(bytes=len(setup), sha256=sha256(setup).hexdigest())
            env.update(ANTIMATTER_STATE_DIR="/state", ANTIMATTER_RENDERER_DIR="/renderer")
        else:
            require(scenario in ("window", "smoke", "paired", "live"), "unexpected desktop probe")
            if loopback:
                require(files and policy.get("smoke"), "no signed renderer smoke test")
                if paired:
                    if __package__:
                        from .probe_hosted import HostedServer
                    else:
                        from probe_hosted import HostedServer
                    renderer = resources.enter_context(HostedServer(bundle, root, report, files, snapshot))
                else:
                    output["setup"] = guest_setup(command, report, root, env)
                    setup = json.loads(output["setup"]["value"])
                    if live:
                        if __package__:
                            from .probe_live import LiveRenderer
                        else:
                            from probe_live import LiveRenderer
                        server_root = root / "live-server"
                        if restored_layout is None:
                            server_root.mkdir(mode=0o700)
                        server_command = _server_command(command)

                        def launch(listener):
                            return _launch(bundle, server_root, receipt, report, "server", scenario,
                                           server_command, snapshot, files, state, live_listener=listener)

                        profile = None
                        if fresh_profile:
                            output["profile"] = guest_setup(command, report, root, env, profile=True)
                            profile = output["profile"]["value"]
                        renderer = resources.enter_context(
                            LiveRenderer(files, setup, members, launch, profile=profile,
                                         lambda_desktop=lambda_desktop, lambda_layout=lambda_layout,
                                         restored_layout=restored_layout,
                                         readback=state.readback if phase == "complete" else None,
                                         history=restoring_history,
                                         checkpoint_revision=revision if checkpoint else None,
                                         message_bookmark=checkpoint and version == 29,
                                         draft_revisions=checkpoint and version >= 31,
                                         multiline_draft=checkpoint and version >= 32,
                                         thread_rename=checkpoint and version >= 34,
                                         stale_selection=checkpoint and version >= 36,
                                         empty_selection=checkpoint and version == 37,
                                         selection_fallback=checkpoint and version == 38,
                                         selection_switch=checkpoint and version == 39,
                                         layout_version=2 if restored_layout and version == 20 else 1))
                    else:
                        renderer = resources.enter_context(Renderer(files, setup))
                allowed = [*allowed, "TIME_SLEEP"]
            process = resources.enter_context(webview(bundle, report, root, snapshot))
            controller = (Desktop(process, renderer.address, policy["smoke"], history=restoring_history)
                          if renderer else Desktop(process))
            command.extend([PROVIDER, renderer.address if renderer else ADDRESS, "--smoke"])
        transfer = session or asset is not None
        fd = resources.enter_context(memory_file("a2e-probe", asset=transfer))
        channel = resources.enter_context(mmap.mmap(fd, ASSET_CHANNEL if transfer else 4096))
        if session:
            for i, name in enumerate(("index.html", *members)):
                start = BULK + i * SESSION_NAME_BYTES
                channel[start:start+len(name)] = name.encode("ascii")
            channel[BULK + SESSION_CLIENTS * SESSION_NAME_BYTES] = 1 + len(members)
        elif asset:
            channel[BULK:BULK+len(asset)] = asset.encode("ascii")
        timed = version >= 2
        switch = "--loopback-probe-fd" if loopback else "--timed-probe-fd" if timed else "--probe-fd"
        if session:
            switch = ("--history-save-probe-fd" if phase == "history_save"
                      else "--history-replay-probe-fd" if phase in HISTORY_EDITS and state.replay_read_only
                      else "--history-edit-probe-fd" if phase in HISTORY_EDITS
                      else "--history-read-probe-fd" if phase in ("history_read", "history_fallback_read")
                      else "--setup-save-probe-fd" if phase == "save" else "--setup-read-probe-fd" if phase == "read"
                      else "--fallback-probe-fd" if checkpoint and version == 38
                      else "--checkpoint-probe-fd" if checkpoint
                      else "--layout-edit-probe-fd" if editing else "--layout-reopen-probe-fd" if restored_layout
                      else "--layout-probe-fd" if lambda_layout
                      else "--lambda-probe-fd" if lambda_desktop
                      else "--live-probe-fd" if live_server else "--session-probe-fd")
        elif index:
            switch = "--asset-probe-fd" if asset else "--index-probe-fd"
        elif repeat:
            switch = "--repeat-probe-fd"
        elif movie:
            width = "wide-" if version >= 11 else ""
            family = "health" if health else "movie"
            switch = f"--{width}{family}-probe-fd"
        elif engine:
            switch = "--engine-probe-fd"
        elif relay:
            switch = "--relay-pattern-probe-fd" if pattern_fd is not None else "--relay-probe-fd"
        elif settings:
            switch = "--settings-probe-fd"
        elif startup:
            switch = "--catalog-probe-fd" if catalog else "--startup-probe-fd"
        command[1:1] = [switch, str(fd)]
        with subprocess.Popen(command, pass_fds=(fd,), cwd=root, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as task:
            try:
                deadline = time.monotonic() + 28
                while task.poll() is None:
                    require(time.monotonic() < deadline, "Linux service probe timeout")
                    if channel[0] == 1:
                        serve(channel, controller, allowed, events, reservation, listener, pattern_fd)
                    else:
                        time.sleep(0.0005)
                stdout, stderr = task.communicate(timeout=2)
            finally:
                if task.poll() is None:
                    task.kill()
        if role == "server":
            output["locked"] = controller.locked
        if catalog and any(row["operation"] == "random.bytes" for row in events):
            steps, calls = struct.unpack_from("<II", channel, 1200)
            require(steps and calls, "missing pre-journal counters")
            output["before_journal"] = {"steps": steps, "calls": calls}
        if timed:
            count, reserved = struct.unpack_from("<II", channel, 1056)
            clock = role == "desktop" or loopback
            limit = 1920 if session else 192 if repeat or index else 128 if health else 96 if movie else 16
            require(not reserved and count <= limit and (not count or clock), "bad clock receipt")
            samples = list(struct.unpack_from(f"<{min(count, 16)}q", channel, 1064))
            if count > 16:
                samples.extend(struct.unpack_from(f"<{count-16}q", channel, ASSET_OFFSET if session else BULK))
            require(all(t >= 0 for t in samples) and samples == sorted(samples), "bad monotonic time")
            output["anpg"] = {"grants": ["edition_read"] + (["clock_read"] if clock else []),
                              "monotonic_ms": samples}
        if task.returncode:
            match = re.fullmatch(r"a2e: unavailable interop \(guest status 15\) at (\S+) line (\d+), "
                                 r"INTEROP_CALL (\S+), (\d+) steps, (\d+) calls\n", stderr.decode())
            require(task.returncode == 1 and not stdout and match, stderr.decode().strip() or "probe failed")
            symbol, line, target, steps, calls = match.groups()
            output.update(status="blocked", blocked={"function": symbol, "line": int(line), "interop": target},
                          steps=int(steps), calls=int(calls))
        else:
            reply = json.loads(stdout)
            require(not stderr and reply["role"] == role and reply["function"] == "main"
                    and reply["sha256"] == output["sha256"] and reply["execution"] == output["execution"],
                    "probe returned a different edition")
            output.update(status="returned", **{k: reply[k] for k in
                          ("steps", "calls", "globals", "patterns", "value", "stdout")})
        if health:
            _check_http_stop(output, listener, phase or scenario)
        if settings and any(row["operation"] == (READ if reopen else WRITE) and not row["error"] for row in events):
            output["settings"] = controller.settings_evidence()
            if fresh_profile:
                # Recheck file generations or absence under both locks.
                output["user_json_absent"] = phase is None
                if phase:
                    output["preferences"] = controller.preferences_evidence()
                    if controller.short_history or restoring_history:
                        output["history"] = controller.history_evidence()
                if lambda_desktop:
                    output["surface_files_absent"] = guest_bridge["missing"]
                if lambda_layout:
                    output["layout"] = controller.layout_evidence()
        if repeat or index:
            require(0 < output["steps"] <= output["step_limit"] and 0 < output["calls"] <= output["call_limit"],
                    "HTTP probe exceeded execution limits")
        if session:
            cells, used = struct.unpack_from("<II", channel, 2592)
            require(0 < cells <= output["cell_limit"] and 0 < used <= output["text_limit"],
                    "invalid session memory accounting")
            output.update(cells_used=cells, text_bytes=used)
        if repeat:
            replies = [event for event in events if event["operation"] == "net.send_some"]
            require(len(replies) == 2 and replies[0] == replies[1], "missing or differing health responses")
    if paired:
        output["paired_server"] = renderer.receipt()
        if output.get("value") == 0:
            require(controller.window is None and controller.phase == "retry"
                    and json.loads(controller.fields["payload_json"]) == "ready"
                    and events[-1]["operation"] == "webview.v1.close" and not events[-1]["error"],
                    "missing paired desktop completion")
    elif renderer:
        output["renderer"] = renderer.receipt()
        if live:
            output["live_server"] = renderer.server
            default = (output["setup"]["value"] + "\n").encode()
            require(renderer.server["setup"] == dict(bytes=len(default), sha256=sha256(default).hexdigest()),
                    "live server and setup bridge disagree")
            require(output.get("value") == 0 and controller.window is None and controller.phase == "retry"
                    and json.loads(controller.fields["payload_json"]) == policy["live"]["ready"]
                    and events[-1]["operation"] == "webview.v1.close" and not events[-1]["error"],
                    "missing live desktop completion")
        if output.get("value") == 0:
            require(output["renderer"]["setup_requests"] and "index.html" in output["renderer"]["files"]
                    and any(row["operation"] == "webview.v1.evaluate_function" for row in events),
                    "missing guest smoke evidence")
    return output
