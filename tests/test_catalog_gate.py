# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exchange startup messages with a freestanding guest."""

from dataclasses import dataclass, replace
from hashlib import sha256
import json
import mmap
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from a2e import probe
from a2e.package import build_loader, compress, deployment, descriptor
from test_inspect_nil import function, image, instruction as op, text, word


ROOT = b"/state/model-downloads"
IDENTITY = b"9:413"
ARRAY = "array<nil::std::io::RootedDirectoryEntry>"
RESULT = f"nil::std::core::Result<{ARRAY},text>"
TEXT_RESULT = "nil::std::core::Result<text,text>"
INT_RESULT = "nil::std::core::Result<i64,text>"
LISTENER = 1 << 32
PEER = (1 << 60) - 1  # Largest handle whose readable bit fits in signed i64.

SETTINGS = b"/state/dimension-settings/settings.bin"
MANIFEST = b"/state/vendor/beholdd/manifest.json"
BINARY = b"ADKS1\0\xff/\x80\x00"
BOOL_RESULT = "nil::std::core::Result<bool,text>"
BYTES_RESULT = "nil::std::core::Result<array<u8>,text>"
SNAPSHOT = "nil::std::io::FileSnapshot"
SNAPSHOT_RESULT = f"nil::std::core::Result<{SNAPSHOT},text>"
PERMISSIONS = "nil::std::io::FileSnapshotWithPermissions"
PERMISSIONS_RESULT = f"nil::std::core::Result<{PERMISSIONS},text>"
LAYOUT_NAME = b"lambda-layout.json"
REMOVE_OPEN = "file.rooted_stage_removal_open"
UNLINK = "file.rooted_stage_unlink_file"
REMOVAL_TOKEN = (1 << 50) + 7
VERSIONED_READ = "file.read_versioned_rooted_snapshot"
OWNED_REPLACE = "file.replace_versioned_owned_rooted_file"
VERSIONED = "nil::std::io::VersionedFileSnapshot"
VERSIONED_RESULT = f"nil::std::core::Result<{VERSIONED},text>"
SAVED_SETUP = b'{"completedAt":null}\n'
SETUP_DIGEST = sha256(SAVED_SETUP).hexdigest().encode()
REVISION = b"0123456789abcdef" * 4
USER_PATH = b"/state/user.json"
HISTORY_PATH = b"/state/conversations.json"
HISTORY_RESTART_MODES = ("history-save", "history-read")
CHECKPOINT_MODES = ("checkpoint", "fallback")
HISTORY_MODES = (*CHECKPOINT_MODES, *HISTORY_RESTART_MODES, "history-edit", "history-replay")
CHECKPOINT = (
    b'{"channel":"conversations:save","args":[{"revision":2,"threads":[{"createdAt":1700000000000,'
    b'"id":"desk-1","messages":[{"content":"Keep this note after restart.","id":"note-1","role":"user"}],'
    b'"pinnedAt":1700000000001,"revision":2,"title":"A2E notebook"}],"activeThreadId":"desk-1",'
    b'"pinned":[],"drafts":{}},"receipt"]}'
)
# The scripted save and the WebView checkpoint have different object
# ordering and different store revisions. Preserve both byte streams.
DRAFT_SAVE = (
    b'{"channel":"conversations:save","args":[{"revision":2,"threads":[{"id":"desk-1","title":"A2E notebook",'
    b'"messages":[{"id":"note-1","role":"user","content":"Keep this note after restart."}],'
    b'"createdAt":1700000000000,"pinnedAt":1700000000001,"revision":2}],"activeThreadId":"desk-1",'
    b'"pinned":[],"drafts":{"desk-1":{"text":"Keep this draft.","attachments":[]}}},"receipt"]}'
)
DRAFT_RECEIPT = b'{"ok":true,"result":{"revision":3,"threads":[{"id":"desk-1","revision":2,"title":"A2E notebook"}]}}'


def draft_records():
    def snapshot(patch):
        return json.dumps(dict(patch, version=1), sort_keys=True, separators=(",", ":")).encode()

    browser = json.loads(CHECKPOINT)
    current = browser["args"][0]
    before = snapshot(current)
    current.update(revision=3, drafts=json.loads(DRAFT_SAVE)["args"][0]["drafts"])
    return before, snapshot(current), json.dumps(browser, separators=(",", ":")).encode()


DRAFT_BASE, DRAFT_FILE, DRAFT_CHECKPOINT = draft_records()
# The clear request uses the restored thread's field order from CHECKPOINT.
# Only the first revision is the store revision. The thread stays at 2.
CLEAR_SAVE = CHECKPOINT.replace(b'"revision":2', b'"revision":3', 1)
CLEAR_FILE = DRAFT_BASE.replace(b'"revision":2', b'"revision":4', 1)
CLEAR_RECEIPT = DRAFT_RECEIPT.replace(b'"revision":3', b'"revision":4', 1)
CLEAR_CHECKPOINT = CHECKPOINT.replace(b'"revision":2', b'"revision":4', 1)
# The stale writer submits the old WebView request unchanged. Linux restores
# the draft at revision 5 even though revision 4 had already cleared it.
STALE_FILE = DRAFT_FILE.replace(b'"revision":3', b'"revision":5', 1)
STALE_RECEIPT = DRAFT_RECEIPT.replace(b'"revision":3', b'"revision":5', 1)
STALE_CHECKPOINT = DRAFT_CHECKPOINT.replace(b'"revision":3', b'"revision":5', 1)


@dataclass(frozen=True)
class DraftCase:
    name: str
    revision: int
    prior: bytes
    save: bytes
    record: bytes
    receipt: bytes
    checkpoint: bytes
    second_save: bytes | None = None

    @property
    def load(self):
        return b'{"ok":true,"result":' + self.record + b'}'


DRAFT = DraftCase("draft", 3, DRAFT_BASE, DRAFT_SAVE, DRAFT_FILE, DRAFT_RECEIPT, DRAFT_CHECKPOINT)
CLEAR = DraftCase("clear", 4, DRAFT_FILE, CLEAR_SAVE, CLEAR_FILE, CLEAR_RECEIPT, CLEAR_CHECKPOINT, CLEAR_SAVE)
STALE = DraftCase("stale", 5, CLEAR_FILE, DRAFT_CHECKPOINT, STALE_FILE, STALE_RECEIPT, STALE_CHECKPOINT)
PRESERVE = replace(CLEAR, prior=CLEAR_FILE, save=DRAFT_CHECKPOINT, second_save=None)


def bookmark_case():
    save = json.loads(DRAFT_CHECKPOINT)
    patch = save["args"][0]
    patch["pinned"] = [dict(id="pin-note-1", threadId="desk-1", messageId="note-1", createdAt=1700000000002,
                            snippet="Keep this note after restart.", sourceName="Ada")]
    first = json.dumps(save, separators=(",", ":")).encode()
    record = json.dumps(dict(patch, version=1, revision=4), sort_keys=True, separators=(",", ":")).encode()
    patch.update(revision=4, pinned=json.loads(record)["pinned"])
    checkpoint = json.dumps(save, separators=(",", ":")).encode()
    return DraftCase("bookmark", 4, DRAFT_FILE, first, record, CLEAR_RECEIPT, checkpoint, DRAFT_CHECKPOINT)


BOOKMARK = bookmark_case()
# Revisions and resulting bytes match v27. The prior record and both requests differ.
UNPIN = replace(STALE, name="unpin", prior=BOOKMARK.record,
                save=DRAFT_CHECKPOINT.replace(b'"revision":3', b'"revision":4', 1),
                second_save=BOOKMARK.checkpoint)
NEWER_SAVE = DRAFT_CHECKPOINT.replace(b"Keep this draft.", b"This is a newer unsent message.")
NEWER = DraftCase("newer", 4, DRAFT_FILE, NEWER_SAVE,
                  DRAFT_FILE.replace(b"Keep this draft.", b"This is a newer unsent message.").replace(
                      b'"revision":3', b'"revision":4', 1),
                  CLEAR_RECEIPT, NEWER_SAVE.replace(b'"revision":3', b'"revision":4', 1), DRAFT_CHECKPOINT)
FRESH = replace(STALE, name="fresh", prior=NEWER.record,
                save=NEWER.checkpoint.replace(b"This is a newer unsent message.", b"Fresh edit after restart."),
                record=STALE_FILE.replace(b"Keep this draft.", b"Fresh edit after restart."),
                checkpoint=STALE_CHECKPOINT.replace(b"Keep this draft.", b"Fresh edit after restart."))
# The browser sends a short LF escape. NILData stores a lowercase Unicode
# escape, preserving the decomposed accent and the backslash before "notes".
MULTILINE_BROWSER = json.dumps('Café 東京 📝\nSave "cafe\u0301" in C:\\notes', ensure_ascii=False).encode()
MULTILINE_STORED = MULTILINE_BROWSER.replace(rb"\nSave", rb"\u000aSave")
MULTILINE = replace(FRESH, name="multiline",
                    save=FRESH.save.replace(b'"Fresh edit after restart."', MULTILINE_BROWSER),
                    record=FRESH.record.replace(b'"Fresh edit after restart."', MULTILINE_STORED),
                    checkpoint=FRESH.checkpoint.replace(b'"Fresh edit after restart."', MULTILINE_BROWSER))
ESCAPED = replace(MULTILINE, name="escaped",
                  save=json.dumps(json.loads(MULTILINE.save), ensure_ascii=True, separators=(",", ":")).encode())


def rename_case():
    # Retain the exact browser and NILData escape spellings of the draft.
    title = "Café 東京 📝".encode()
    save = ESCAPED.checkpoint.replace(b"A2E notebook", title)

    def published(raw):
        return (raw.replace(b"A2E notebook", title)
                   .replace(b'"revision":5', b'"revision":6')
                   .replace(b'"revision":2', b'"revision":3'))

    return DraftCase("rename", 6, ESCAPED.record, save, published(ESCAPED.record),
                     published(ESCAPED.receipt), published(ESCAPED.checkpoint))


RENAME = rename_case()


def selection_case(*, empty=False):
    def compact(value, *, sort=False):
        return json.dumps(value, ensure_ascii=False, sort_keys=sort, separators=(",", ":")).encode()

    request = json.loads(RENAME.checkpoint)
    patch = request["args"][0]
    patch["activeThreadId"] = "desk-2"
    messages = [] if empty else [dict(content="A second note.", id="note-2", role="user")]
    patch["threads"].insert(0, dict(id="desk-2", title="Second notebook", messages=messages,
                                    createdAt=1700000000002, revision=0))
    create = compact(request)
    patch["threads"][0]["revision"] = 1
    patch["revision"] = 7
    record = compact(dict(patch, version=1), sort=True).replace(MULTILINE_BROWSER, MULTILINE_STORED)
    stored = json.loads(record)
    patch.update(threads=stored["threads"], drafts=stored["drafts"])
    receipt = json.loads(RENAME.receipt)
    receipt["result"]["revision"] = 7
    receipt["result"]["threads"].insert(0, dict(id="desk-2", revision=1, title="Second notebook"))
    selected = DraftCase("empty_selection" if empty else "selection", 7, RENAME.record, create, record,
                         compact(receipt), compact(request))

    omitted = json.loads(ESCAPED.checkpoint)
    del omitted["args"][0]["activeThreadId"]
    only = dict(revision=5, activeThreadId="desk-1")
    ordered = dict(revision=5, threads=stored["threads"], activeThreadId="desk-1")
    return selected, (ESCAPED.checkpoint, compact(omitted),
                      compact(dict(channel="conversations:save", args=[only, "receipt"])),
                      compact(dict(channel="conversations:save", args=[ordered, "receipt"])))


SELECTED, SELECTION_REPLAYS = selection_case()
EMPTY_SELECTED, EMPTY_SELECTION_REPLAYS = selection_case(empty=True)
# The first WebView save selects the first stored row. Only the store advances.
FALLBACK = DraftCase("fallback", 8, SELECTED.record.replace(b'"activeThreadId":"desk-2"', b'"activeThreadId":null'),
                     SELECTED.checkpoint, SELECTED.record.replace(b'"revision":7', b'"revision":8'),
                     SELECTED.receipt.replace(b'"revision":7', b'"revision":8'),
                     SELECTED.checkpoint.replace(b'"revision":7', b'"revision":8'))
INDEX = bytes(range(256)) * 8
HEADER = b"h" * 768
ASSET_NAME = b"assets/main-AbCd_123.js"
FONT_NAME = b"assets/z-12345678.ttf"
MAX_ASSETS = {f"name{i}": f"assets/file-{i:08d}.js".encode() for i in range(19)}
ASSET = bytes(range(256)) * 8192


@dataclass(frozen=True)
class Exchange:
    """Expected outgoing fields followed by the reply from the test controller."""
    target: str
    payload: bytes = b""
    first: int = 0
    second: int = 0
    third: int = 0
    value: int = 0
    data: bytes = b""
    status: int = 2


def directory_reply(count, data, status=2):
    return Exchange(probe.LIST, ROOT + IDENTITY, len(ROOT), len(IDENTITY), 4096, count, data, status)


def service(target, arity, result=BOOL_RESULT):
    return op("INTEROP_CALL", "intrinsic", target, str(arity), result)


def net_call(target, *args, result=INT_RESULT):
    body = []
    for arg in args:
        if isinstance(arg, str):
            body.append(op("PUSH_CONST_STR", arg))
        else:
            body.append(op("PUSH_CONST", str(int(arg))))
            if type(arg) is bool:
                body.append(op("CAST", "bool"))
    return [*body, service("net." + target, len(args), result)]


def health_turn(peer=PEER):
    """A complete socket transcript, at the request and response byte limits."""
    return [
        (net_call("listen", "host", 34567, 512), Exchange("net.listen", b"127.0.0.1", 34567, 512, value=LISTENER)),
        (net_call("set_blocking", LISTENER, False), Exchange("net.set_blocking", first=LISTENER)),
        (net_call("watch", LISTENER, 1), Exchange("net.watch", first=LISTENER, second=1, value=1)),
        (net_call("wait", 100), Exchange("net.wait", first=100, value=1)),
        (net_call("next_ready"), Exchange("net.next_ready", value=LISTENER * 8 + 1)),
        (net_call("accept", LISTENER), Exchange("net.accept", first=LISTENER, value=peer)),
        (net_call("set_blocking", peer, False), Exchange("net.set_blocking", first=peer)),
        (net_call("set_no_delay", peer, True), Exchange("net.set_no_delay", first=peer, second=1, value=1)),
        (net_call("peer_address", peer, result=TEXT_RESULT),
         Exchange("net.peer_address", first=peer, data=b"127.0.0.1:65535")),
        (net_call("watch", peer, 1), Exchange("net.watch", first=peer, second=1, value=2)),
        (net_call("accept", LISTENER), Exchange("net.accept", first=LISTENER)),
        (net_call("next_ready"), Exchange("net.next_ready")),
        (net_call("wait", 100), Exchange("net.wait", first=100, value=1)),
        (net_call("next_ready"), Exchange("net.next_ready", value=peer * 8 + 1)),
        (net_call("receive", peer, 65536), Exchange("net.receive", first=peer, second=65536, value=128)),
        (net_call("received", result=TEXT_RESULT), Exchange("net.received", data=b"r" * 128)),
        (net_call("next_ready"), Exchange("net.next_ready")),
        (net_call("send_some", peer, "large", 0), Exchange("net.send_some", b"x" * 1024, first=peer, value=1024)),
        (net_call("unwatch", peer), Exchange("net.unwatch", first=peer, value=1)),
        (net_call("close", peer), Exchange("net.close", first=peer, value=1)),
    ]


def browser_turn(turn, request, snapshot=None):
    """One guest peer, optionally reading a single signed static file."""
    events = health_turn(PEER - turn)
    events[14] = events[14][0], replace(events[14][1], value=len(request))
    events[15] = events[15][0], replace(events[15][1], data=request)
    if snapshot:
        key, name = snapshot
        events.insert(17, (index_read(name=key), replace(index_reply(), payload=name)))
    return events[3:] if turn else events


def bridge_post(name="surface:get", size=256, *, body=None):
    if body is None:
        body = json.dumps({"channel": name, "args": []}, separators=(",", ":")).encode()
    header = b"POST /api/bridge HTTP/1.1\r\nHost: 127.0.0.1:34567\r\nX-Test: "
    tail = f"\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
    return header.ljust(size-len(tail), b"x") + tail


def layout_turns(size=4096):
    return (browser_turn(0, b"GET /", ("index", b"index.html")) +
            browser_turn(1, bridge_post()) +
            browser_turn(2, bridge_post("surface:open-layout")) +
            browser_turn(3, bridge_post("surface:commit-layout", size)))


def array_bytes(size):
    return [op("PUSH_CONST", str(size)), op("PUSH_CONST", "255"),
            op("INTEROP_CALL", "intrinsic", "array.new_u8", "2", "array<u8>", "u8")]


def layout_create(size, parents=False):
    return [op("PUSH_CONST_STR", key) for key in ("root", "id", "layout")] + [
        *array_bytes(size), op("PUSH_CONST", str(int(parents))), op("CAST", "bool"), service(probe.LAYOUT_CREATE, 5)]


def layout_creation(size):
    return Exchange(probe.LAYOUT_CREATE, ROOT + IDENTITY + LAYOUT_NAME + b"\xff" * size,
                    len(ROOT), len(IDENTITY), len(LAYOUT_NAME), value=1)


def committed_turns(size=4096):
    events = layout_turns(size)
    events.insert(-3, (layout_create(1), layout_creation(1)))
    return events


def layout_read(limit=921600, result=PERMISSIONS_RESULT):
    return [op("PUSH_CONST_STR", key) for key in ("root", "id", "layout")] + [
        op("PUSH_CONST", str(limit)), service(probe.LAYOUT_READ, 4, result)]


def layout_snapshot(data):
    return Exchange(probe.LAYOUT_READ, ROOT + IDENTITY + LAYOUT_NAME, len(ROOT), len(IDENTITY), 921600,
                    1701234567890, data + sha256(data).hexdigest().encode())


def removal_open(limit=921600, result=INT_RESULT):
    return [*layout_read(limit)[:-1], service(REMOVE_OPEN, 4, result)]


def unlink(token=REMOVAL_TOKEN):
    return [op("PUSH_CONST", str(token)), service(UNLINK, 1)]


def edit_turns():
    """A read, one replacement and a conflicting large POST on the same listener."""
    restore = browser_turn(3, bridge_post("surface:open-layout"))
    restore.insert(-3, (layout_read(), layout_snapshot(b"{}")))
    edit = browser_turn(4, bridge_post("surface:commit-layout", 4096))
    edit[-3:-3] = [
        (layout_create(1), layout_creation(1)),
        (write(True), Exchange(probe.WRITE, SETTINGS + BINARY, len(SETTINGS), 1, value=1)),
        (removal_open(), Exchange(REMOVE_OPEN, ROOT + IDENTITY + LAYOUT_NAME, len(ROOT), len(IDENTITY),
                                  921600, REMOVAL_TOKEN)),
        (unlink(), Exchange(UNLINK, first=REMOVAL_TOKEN, value=1)),
    ]
    return (browser_turn(0, b"GET /", ("index", b"index.html")) +
            browser_turn(1, b"GET /" + ASSET_NAME, ("asset", ASSET_NAME)) +
            browser_turn(2, bridge_post()) + restore + edit +
            browser_turn(5, bridge_post("surface:commit-layout", 4096)))


def user_write():
    return [op("PUSH_CONST_STR", "user_path"), *write(True)[1:]]


def versioned_read(limit=32768, result=VERSIONED_RESULT):
    return [op("PUSH_CONST_STR", key) for key in ("state", "id", "setup")] + [
        op("PUSH_CONST", str(limit)), service(VERSIONED_READ, 4, result)]


def owned_replace(digest="digest", revision="revision", limit=32768, *, identity="id", size=1):
    return [op("PUSH_CONST_STR", key) for key in ("state", identity, "setup", digest, revision)] + [
        *array_bytes(size), op("PUSH_CONST", str(limit)), service(OWNED_REPLACE, 7, TEXT_RESULT)]


def setup_turns(save):
    """User and wizard exchanges, including the versioned replacement on save."""
    user = browser_turn(2, bridge_post("user:set" if save else "user:get"))
    setup = browser_turn(3, bridge_post("setup:complete" if save else "setup:get"))
    if save:
        user.insert(-3, (user_write(), Exchange(probe.WRITE, USER_PATH + BINARY, len(USER_PATH), 1, value=1)))
    else:
        user.insert(-3, (index_read("state", "user", 32768), Exchange(probe.INDEX_READ, b"user.json", 32768,
                         value=1701111111111, data=BINARY + sha256(BINARY).hexdigest().encode())))
    setup.insert(-3, (index_read("state", "setup", 32768), Exchange(probe.INDEX_READ, b"setup.json", 32768,
                      value=1702222222222, data=SAVED_SETUP + SETUP_DIGEST)))
    if save:
        target = b"/state" + IDENTITY + b"setup.json"
        setup[-3:-3] = [
            (versioned_read(), Exchange(VERSIONED_READ, target, 6, len(IDENTITY), 32768,
                                        1702222222222, SAVED_SETUP + SETUP_DIGEST + REVISION)),
            (owned_replace(), Exchange(OWNED_REPLACE, target + SETUP_DIGEST + REVISION + b"\xff",
                                       6, len(IDENTITY), 32768, data=b"d" * 64)),
        ]
    return (browser_turn(0, b"GET /", ("index", b"index.html")) +
            browser_turn(1, b"GET /" + ASSET_NAME, ("asset", ASSET_NAME)) + user + setup)


def history_write(size=768, replace=False):
    return [op("PUSH_CONST_STR", "history"), *array_bytes(size), *write(replace)[3:]]


def history_read(limit=32505856):
    return [op("PUSH_CONST_STR", "history"), *read(limit)[1:]]


def history_turns(save):
    """Fresh load, then create. A new server loads the bounded record once."""
    load = browser_turn(2, bridge_post("conversations:load"))
    if save:
        update = browser_turn(3, bridge_post("conversations:save", 1024))
        update.insert(-3, (history_write(), Exchange(probe.WRITE, HISTORY_PATH + b"\xff" * 768,
                                                    len(HISTORY_PATH), value=1)))
        load += update
    else:
        load.insert(-3, (history_read(), Exchange(probe.READ, HISTORY_PATH, 32505856, data=b"\xff" * 768)))
    return (browser_turn(0, b"GET /", ("index", b"index.html")) +
            browser_turn(1, b"GET /" + ASSET_NAME, ("asset", ASSET_NAME)) + load)


def history_edit_turns():
    """Recover, replace once, then read the replacement during a stale save."""
    original = Exchange(probe.READ, HISTORY_PATH, 32505856, data=b"x" * 768)
    updated = b"\xff" * 768
    events = [(history_read(), original)]
    events += browser_turn(0, b"GET /", ("index", b"index.html"))
    events += browser_turn(1, b"GET /" + ASSET_NAME, ("asset", ASSET_NAME))
    first = browser_turn(2, bridge_post("conversations:save", 1024))
    first[-3:-3] = [
        (history_read(), original),
        (history_write(replace=True), Exchange(probe.WRITE, HISTORY_PATH + updated, len(HISTORY_PATH), 1, value=1)),
    ]
    stale = browser_turn(3, bridge_post("conversations:save", 1024))
    stale.insert(-3, (history_read(), replace(original, data=updated)))
    return events + first + stale


def checkpoint_turns():
    """Recovery, index, surface read, layout reopen and one unchanged checkpoint."""
    record = Exchange(probe.READ, HISTORY_PATH, 32505856, data=b"x" * 768)
    events = [(history_read(), record)]
    events += browser_turn(0, b"GET /", ("index", b"index.html"))
    events += browser_turn(1, bridge_post())
    layout = browser_turn(2, bridge_post("surface:open-layout"))
    layout.insert(-3, (layout_read(), layout_snapshot(b"{}")))
    save = browser_turn(3, bridge_post(size=1024, body=CHECKPOINT))
    save.insert(-3, (history_read(), record))
    return events + layout + save


def draft_turns(mode, case):
    """Publish, clear or replay a draft and use the same snapshot across restarts."""
    def read_record(data):
        call = [*history_read(), op("UNWRAP_VARIANT", "1", BYTES_RESULT, "array<u8>"),
                service("text.from_bytes", 1, "i64"), op("STORE_LOCAL", "record"), op("LOAD_LOCAL", "record")]
        return call, Exchange(probe.READ, HISTORY_PATH, 32505856, data=data)

    def post(turn, request, key, reply):
        events = browser_turn(turn, request)
        peer = PEER - turn
        events[-3] = net_call("send_some", peer, key, 0), Exchange("net.send_some", reply, first=peer, value=len(reply))
        return events

    def publication():
        write_call = [op("PUSH_CONST_STR", "history"), op("PUSH_CONST_STR", case.name + "_file"),
                      service("text.to_bytes", 1, "array<u8>"), *write(True)[3:]]
        return write_call, Exchange(probe.WRITE, HISTORY_PATH + case.record, len(HISTORY_PATH), 1, value=1)

    saving = mode in ("history-edit", "history-replay")
    events = [read_record(case.prior if saving or mode == "fallback" else case.record)]
    events += browser_turn(0, b"GET /", ("index", b"index.html"))
    events += browser_turn(1, b"GET /" + ASSET_NAME, ("asset", ASSET_NAME))
    if mode in CHECKPOINT_MODES:
        events += browser_turn(2, bridge_post())
        layout = browser_turn(3, bridge_post("surface:open-layout"))
        layout.insert(-3, (layout_read(), layout_snapshot(b"{}")))
        events += layout
        request = bridge_post(size=1024, body=case.save if mode == "fallback" else case.checkpoint)
        last = post(4, request, case.name + "_receipt", case.receipt)
    else:
        if saving:
            request = bridge_post(size=1024, body=case.save)
            save = post(2, request, case.name + "_receipt", case.receipt)
            save.insert(-3, read_record(case.prior))
            if mode == "history-edit":
                save.insert(-3, publication())
            events += save
        if saving and case.second_save:
            request = bridge_post(size=1024, body=case.second_save)
            last = post(3, request, case.name + "_receipt", case.receipt)
        else:
            last = post(3 if saving else 2, bridge_post("conversations:load"), case.name + "_load", case.load)
    last.insert(-3, read_record(case.prior if mode == "fallback" else case.record))
    if mode == "fallback":
        last.insert(-3, publication())
    return events + last


def health_program(turn):
    body, replies = [], []
    for instructions, exchange in turn:
        body.extend(instructions)
        if exchange.target in ("net.peer_address", "net.received"):
            body.extend([op("UNWRAP_VARIANT", "1", TEXT_RESULT, "text"), op("STORE_LOCAL", exchange.target)])
        else:
            body.append(op("POP"))
        replies.append(exchange)
    return body, replies


def index_read(root="renderer", name="index", limit=2097152, result=SNAPSHOT_RESULT):
    return [op("PUSH_CONST_STR", root), op("PUSH_CONST_STR", name), op("PUSH_CONST", str(limit)),
            service(probe.INDEX_READ, 3, result)]


def index_reply():
    return Exchange(probe.INDEX_READ, b"index.html", first=2097152, value=1700000000000,
                    data=INDEX + sha256(INDEX).hexdigest().encode())


def asset_reply():
    return Exchange(probe.INDEX_READ, ASSET_NAME, first=2097152, value=1700000000000,
                    data=ASSET + sha256(ASSET).hexdigest().encode())


def choose_slots(*slots):
    """Only the selector accompanying net.received may affect this turn."""
    choices = iter(slots)

    def select(page):
        code = probe.WIRE.unpack_from(page, 4)[1]
        page[2600] = next(choices) if probe.OPERATIONS[code] == "net.received" else 255

    return select


def entropy(size):
    return [op("PUSH_CONST", str(size)), service("random.hex", 1, TEXT_RESULT)]


def search(start=0, full=False):
    return [op("PUSH_CONST_STR", "pattern"), op("PUSH_CONST_STR", "subject"),
            op("PUSH_CONST", str(start)), op("PUSH_CONST", str(int(full))), op("CAST", "bool"),
            service("regex.search", 4, "array<i64>")]


def write(replace=False):
    return [op("PUSH_CONST_STR", "path"), op("PUSH_CONST_STR", "binary"),
            service("text.to_bytes", 1, "i64"), op("PUSH_CONST", str(int(replace))), op("CAST", "bool"),
            service(probe.WRITE, 3)]


def read(limit=262144):
    return [op("PUSH_CONST_STR", "path"), op("PUSH_CONST", str(limit)), service(probe.READ, 2, BYTES_RESULT)]


def listing(arity="4", result=RESULT):
    return [op("PUSH_CONST_STR", key) for key in ("root", "id", "relative")] + [
        op("PUSH_CONST", "4096"), op("INTEROP_CALL", "intrinsic", probe.LIST, arity, result)]


def edition(body, kind, *, types=None, helpers=()):
    main = (text("main") + word(0) + word(0) + text(kind) + word(0) + word(1)
            + word(0) + word(len(body) + 1) + b"".join(body) + op("RET"))
    values = {"duration": b"30", "root": ROOT, "id": IDENTITY, "relative": b"", "path": SETTINGS, "binary": BINARY,
              "runtime": b"XDG_RUNTIME_DIR", "home": b"HOME", "unmapped": b"XDG_RUNTIME_DIR_EXTRA",
              "keyring": b"ANTIMATTER_KEYRING", "search_path": b"PATH", "manifest": MANIFEST,
              "mixed": rb"\srv//apps\..\bin/service", "trailing": b"bin///", "slash": b"/",
              "bare": b"beholdd", "literal": b"a/./..", "dotfile": b".beholdd/config.v2.yaml",
              "host": b"127.0.0.1", "pattern": b"(a)?b", "subject": b"b", "large": b"x" * 1024,
              "layout": LAYOUT_NAME, "state": b"/state", "user": b"user.json", "setup": b"setup.json",
              "user_path": USER_PATH, "history": HISTORY_PATH, "digest": SETUP_DIGEST, "revision": REVISION,
              "json_op": b"from_json", "checkpoint": CHECKPOINT, "deeper": b"[" + CHECKPOINT + b"]",
              "framed": "π\0π".encode(), "pi": "π".encode(), "nul": b"\x00",
              "reopened": b"z" * 4096, "too_long": b"z" * 4097,
              "renderer": b"/renderer", "index": b"index.html", "header": HEADER, "asset": ASSET_NAME,
              **MAX_ASSETS, "font": FONT_NAME, "oversize": b"y" * 1025, "captures": b"()" * 62 + b"b"}
    for case in (DRAFT, CLEAR, STALE, BOOKMARK, UNPIN, NEWER, FRESH, MULTILINE, ESCAPED, RENAME, SELECTED,
                 EMPTY_SELECTED, FALLBACK):
        values.update({case.name + "_save": case.save, case.name + "_checkpoint": case.checkpoint,
                       case.name + "_file": case.record, case.name + "_receipt": case.receipt,
                       case.name + "_load": case.load})
    constants = word(len(values)) + b"".join(text(k) + text(v) for k, v in values.items())
    parts = {2: word(1 + len(helpers)) + main + b"".join(helpers), 3: constants}
    if types is not None:
        parts[1] = types
    return image(4, 2, parts)


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64",
                     "the native host requires x86-64 Linux")
class CatalogGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = root = Path(tmp.name)
        (root / "bin").mkdir()
        # Compile once. Each generated edition gets its own delivery records.
        build_loader(root, root, bytes(160))
        cls.loader = (root / "guest.rx").read_bytes()
        build_loader(root, root, bytes(160), vm=True)

    def invoke(self, body, *replies, kind="i64", mode="catalog", failure=None, role="server",
               denied=None, corrupt=None, types=None, helpers=(), clocks=None, asset_name=ASSET_NAME,
               session_names=(b"index.html", ASSET_NAME)):
        root = self.root
        raw = edition(body, kind, types=types, helpers=helpers)
        packed = compress(raw)
        record = struct.pack("<QQ32s32s", len(packed), len(raw), sha256(packed).digest(), sha256(raw).digest())
        (root / "test.an").write_bytes(deployment(self.loader, record * 2))
        (root / "input").write_bytes(packed)
        desc = bytearray(descriptor(role, len(packed)))
        if mode not in (None, "basic", "timed") or (mode == "timed" and role == "desktop"):
            struct.pack_into("<Q", desc, 48, 6)
        (root / "test.anpg").write_bytes(desc)
        session = mode in ("session", "live", "lambda", "layout", "layout-reopen", "layout-edit",
                           "setup-save", "setup-read", *HISTORY_MODES)
        asset = (mode == "asset" or session) and asset_name is not None
        length = probe.ASSET_CHANNEL if asset else 4096
        bulk = probe.ASSET_OFFSET if asset else probe.BULK
        with probe.memory_file("catalog-test", asset=asset) as fd, mmap.mmap(fd, length) as page:
            if asset and session:
                for i, name in enumerate(session_names[:20]):
                    start = 1208 + i * 69
                    page[start:start+len(name)] = name
                page[2588] = len(session_names)
            elif asset:
                page[probe.BULK:probe.BULK + len(asset_name) + 1] = asset_name + b"\0"
            cmd = [root / "bin/a2e-nil"]
            if mode:
                cmd.extend(("--probe-fd" if mode == "basic" else f"--{mode}-probe-fd", str(fd)))
            cmd.extend((root / "test.an", role, root / "input", root / "test.anpg", "main"))
            env = {"XDG_RUNTIME_DIR": "/host/runtime", "HOME": "/host/home", "XDG_RUNTIME_DIR_EXTRA": "/unmapped",
                   "ANTIMATTER_KEYRING": "auto", "PATH": "/host/bin"}
            if session or mode in ("health", "wide-health", "repeat", "index", "asset"):
                env["ANTIMATTER_PORT"] = "34567"
            with subprocess.Popen(cmd, env=env, pass_fds=(fd,) if mode else (), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) as task:
                deadline = time.monotonic() + 10
                seen = 0
                try:
                    while task.poll() is None:
                        self.assertLess(time.monotonic(), deadline, "catalog probe timed out")
                        if page[0] != 1:
                            time.sleep(.001)
                            continue
                        self.assertLess(seen, len(replies), "unexpected guest request")
                        exchange = replies[seen]
                        seen += 1
                        code = probe.OPERATIONS.index(exchange.target)
                        size = len(exchange.payload)
                        self.assertEqual(probe.WIRE.unpack_from(page, 4),
                                         (seen, code, size, exchange.first, exchange.second))
                        extended = exchange.target == probe.LAYOUT_CREATE or (
                            exchange.target == "checksum.sha256_hex" and size > 1024)
                        start = bulk if extended or ((asset or mode == "index") and exchange.target == "net.send_some") else 32
                        self.assertEqual(page[start:start+size], exchange.payload)
                        self.assertEqual(struct.unpack_from("<q", page, 1192), (exchange.third,))
                        data = exchange.data
                        long_request = exchange.target == "net.received" and len(data) > 1024
                        use_bulk = exchange.target in (probe.INDEX_READ, probe.LAYOUT_READ, VERSIONED_READ) or long_request
                        start = bulk if use_bulk else 32
                        self.assertLessEqual(len(data), length - bulk if start == bulk else 1024)
                        probe.WIRE.pack_into(page, 4, seen, code, len(data), exchange.value, 0)
                        page[start:start+len(data)] = data
                        if corrupt:
                            corrupt(page)
                        page[0] = exchange.status
                    stdout, stderr = task.communicate(timeout=2)
                finally:
                    if task.poll() is None:
                        task.kill()
                self.assertEqual(seen, len(replies), stderr)
                if clocks is not None:
                    self.assertEqual(struct.unpack_from("<II", page, 1056), (clocks, 0))
                    samples = struct.unpack_from("<16q", page, 1064)
                    samples += struct.unpack_from(f"<{clocks - 16}q", page, 4096 if session else 1208)
                    self.assertGreater(samples[0], 0)
                    self.assertEqual(samples, tuple(sorted(samples)))
                if denied:
                    self.assertEqual((task.returncode, stdout, page[0]), (1, "", 0), stderr)
                    self.assertIn(denied, stderr)
                    return
                if failure:
                    self.assertEqual((task.returncode, stdout), (1, ""), stderr)
                    self.assertIn(f"guest status {failure}", stderr)
                    return
                self.assertEqual((task.returncode, stderr, page[0]), (0, "", 0), stderr)
                result = json.loads(stdout)
                self.assertEqual(result["sha256"], sha256(raw).hexdigest())
                return result["value"]

    def test_interpreter_fits_separate_executable_and_read_only_regions(self):
        for name, limit in (("guest.rx", 32768), ("guest.ro", 8192)):
            size = (self.root / name).stat().st_size
            self.assertGreater(size, 0)
            self.assertLessEqual(size, limit)

    def test_idle_wait_requires_one_exact_timeout_and_one_empty_ready_set(self):
        result = "nil::std::core::Result<i64,text>"
        wait = [op("PUSH_CONST", "100"), service("net.wait", 1, result)]
        ready = service("net.next_ready", 0, result)
        first, second = Exchange("net.wait", first=100), Exchange("net.next_ready")
        self.assertEqual(self.invoke([*wait, op("POP"), ready, op("UNWRAP_VARIANT", "1", result, "i64")],
                                     first, second, mode="movie"), 0)
        for body in ([ready], [op("PUSH_CONST", "99"), wait[1]], [wait[0], service("net.wait", 1)],
                     [op("PUSH_CONST_STR", "duration"), wait[1]]):
            self.invoke(body, mode="movie", failure=15)
        self.invoke(wait, mode="engine", failure=15)
        for invalid in (Exchange("net.wait", first=100, value=1), Exchange("net.wait", first=100, data=b"x")):
            self.invoke(wait, invalid, mode="movie", failure=15)
        for repeat in (wait, [ready]):
            self.invoke([*wait, op("POP"), ready, op("POP"), *repeat],
                        first, second, mode="movie", failure=15)

    def test_health_transfers_one_bounded_request_and_closes_only_the_peer(self):
        turn = health_turn()
        body, replies = health_program(turn)
        for name, expected in (("net.received", "r" * 128), ("net.peer_address", "127.0.0.1:65535")):
            # Save both text results across reuse of the controller page.
            self.assertEqual(self.invoke([*body, op("LOAD_LOCAL", name)], *replies, mode="health", kind="text"),
                             expected)
        self.invoke([*body, *net_call("wait", 100)], *replies, mode="health", failure=15)
        self.invoke(body, mode="health", role="desktop", denied="startup requires server role")
        for call, response in turn:
            if response.target in ("net.accept", "net.set_no_delay", "net.peer_address", "net.receive",
                                   "net.received", "net.send_some", "net.unwatch", "net.close"):
                self.invoke(call, mode="movie", failure=15)

    def test_repeat_serves_two_distinct_peers_without_rebinding(self):
        first = health_turn()
        second = health_turn(PEER - 1)[3:]  # Same listener, new connected socket.
        body, replies = health_program(first + second)
        self.assertEqual(self.invoke([*body, op("LOAD_LOCAL", "net.received")], *replies,
                                     mode="repeat", kind="text"), "r" * 128)
        self.invoke([*body, *net_call("wait", 100)], *replies, mode="repeat", failure=15)
        self.invoke(body, mode="repeat", role="desktop", denied="startup requires server role")
        before, replies = health_program(first)
        for mode in ("health", "wide-health"):
            self.invoke([*before, *second[0][0]], *replies, mode=mode, failure=15)
        for wrong in (first[0][0], net_call("accept", LISTENER), net_call("close", PEER)):
            self.invoke([*before, *wrong], *replies, mode="repeat", failure=15)

    def test_repeat_rejects_closed_peer_token_and_stale_readiness(self):
        first, second = health_turn(), health_turn(PEER - 1)
        # A completed close cannot authorize the old handle again, whether
        # it comes from the controller at accept or from the guest later.
        body, replies = health_program(first + second[3:6])
        self.invoke(body, *replies[:-1], replace(replies[-1], value=PEER), mode="repeat", failure=15)
        self.invoke([*body, *net_call("set_blocking", PEER, False)], *replies, mode="repeat", failure=15)
        body, replies = health_program(first + second[3:14])
        self.invoke(body, *replies[:-1], replace(replies[-1], value=PEER * 8 + 1), mode="repeat", failure=15)
        self.invoke([*body, *net_call("receive", PEER, 65536)], *replies, mode="repeat", failure=15)

    def test_index_copies_snapshot_before_reusing_bulk_storage_for_send_and_clocks(self):
        turn = health_turn()
        before, replies = health_program(turn[:17])
        after, closed = health_program(turn[18:])
        clock = op("INTEROP_CALL", "std_time", "monotonic_milliseconds", "0", "i64")
        # The outgoing message consumes all 2816 bytes, overwriting the original
        # snapshot and digest. Clock samples are published here only on exit.
        body = [clock, op("POP")] * 192 + [
            *before, *index_read(), op("UNWRAP_VARIANT", "1", SNAPSHOT_RESULT, SNAPSHOT),
            op("STORE_LOCAL", "snapshot"), op("PUSH_CONST", str(PEER)), op("PUSH_CONST_STR", "header"),
            op("LOAD_LOCAL", "snapshot"), op("GET_FIELD", "content"), service("text.from_bytes", 1, "i64"),
            op("STR_CONCAT"), op("PUSH_CONST", "0"), service("net.send_some", 3, INT_RESULT), op("POP"), *after]
        sent = Exchange("net.send_some", HEADER + INDEX, first=PEER, value=2816)
        transcript = [*replies, index_reply(), sent, *closed]
        for field, extra, expected in (("sha256", [], sha256(INDEX).hexdigest()),
                                       ("modified_ms", [], 1700000000000),
                                       ("content", [op("PUSH_CONST", "1"), op("GET_INDEX")], 1)):
            with self.subTest(field=field):
                check = [op("LOAD_LOCAL", "snapshot"), op("GET_FIELD", field), *extra]
                self.assertEqual(self.invoke([*body, *check], *transcript, mode="index", clocks=192,
                                             kind="text" if field == "sha256" else "i64"), expected)
        self.invoke([*body, *net_call("wait", 100)], *transcript, mode="index", failure=15)
        self.invoke(body, *replies, index_reply(), replace(sent, value=2815), mode="index", failure=15)

    def test_asset_copies_full_snapshot_before_reusing_transfer_area_for_send(self):
        turn = health_turn()
        before, replies = health_program(turn[:17])
        after, closed = health_program(turn[18:])
        clock = op("INTEROP_CALL", "std_time", "monotonic_milliseconds", "0", "i64")
        # A full 2 MiB snapshot includes all byte values. The outgoing header
        # overwrites its first 1024 bytes, and body bytes overwrite the digest.
        read = [*before, *index_read(name="asset"), op("UNWRAP_VARIANT", "1", SNAPSHOT_RESULT, SNAPSHOT),
                op("STORE_LOCAL", "snapshot")]
        content = [op("LOAD_LOCAL", "snapshot"), op("GET_FIELD", "content"), service("text.from_bytes", 1, "i64")]
        send = [*content, op("STR_CONCAT"), op("PUSH_CONST", "0"), service("net.send_some", 3, INT_RESULT)]
        body = [clock, op("POP")] * 192 + [
            *read, op("PUSH_CONST", str(PEER)), op("PUSH_CONST_STR", "large"), *send, op("POP"), *after]
        sent = Exchange("net.send_some", b"x" * 1024 + ASSET, first=PEER, value=2098176)
        transcript = [*replies, asset_reply(), sent, *closed]
        self.assertEqual(self.invoke([*body, *content, op("PUSH_CONST", "255"), service("text.byte_at", 2, "i64")],
                                     *transcript, mode="asset", clocks=192), 255)
        self.assertEqual(self.invoke([*body, op("LOAD_LOCAL", "snapshot"), op("GET_FIELD", "sha256")],
                                     *transcript, mode="asset", kind="text"), sha256(ASSET).hexdigest())
        self.invoke([*body, *net_call("wait", 100)], *transcript, mode="asset", failure=15)
        self.invoke(body, *replies, asset_reply(), replace(sent, value=sent.value - 1), mode="asset", failure=15)
        self.invoke([*read, op("PUSH_CONST", str(PEER)), op("PUSH_CONST_STR", "oversize"), *send],
                    *replies, asset_reply(), mode="asset", failure=15)

    def test_session_each_turn_requires_its_bound_snapshot_and_another_peer(self):
        first, second = health_turn(), health_turn(PEER - 1)
        before, replies = health_program(first[:17])
        self.invoke([*before, *index_read(name="asset")], *replies, mode="session", failure=15)
        self.invoke([*before, *index_read()], *replies, replace(index_reply(), data=b"x" + index_reply().data),
                    mode="session", failure=15)
        turn = first[:17] + [(index_read(), index_reply())] + first[17:] + second[3:17]
        body, responses = health_program(turn)
        for wrong in (index_read(), second[17][0], net_call("close", PEER)):
            self.invoke([*body, *wrong], *responses, mode="session", failure=15)
        turn += [(index_read(name="asset"), asset_reply())] + second[17:]
        body, responses = health_program(turn)
        # The VM refuses the first wait after the signed client count.
        self.assertEqual(self.invoke([*body, op("LOAD_LOCAL", "net.received")], *responses,
                                     mode="session", kind="text"), "r" * 128)
        self.invoke([*body, *net_call("wait", 100)], *responses, mode="session", failure=15)

    def test_session_rejects_a_peer_from_two_turns_ago(self):
        first, second, third = health_turn(), health_turn(PEER - 1), health_turn(PEER - 2)
        names = (b"index.html", ASSET_NAME, b"assets/z-12345678.js")
        turns = (first[:17] + [(index_read(), index_reply())] + first[17:] + second[3:17] +
                 [(index_read(name="asset"), asset_reply())] + second[17:] + third[3:6])
        body, replies = health_program(turns)
        self.invoke(body, *replies[:-1], replace(replies[-1], value=PEER), mode="session",
                    session_names=names, failure=15)
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="session",
                                     session_names=names), 1)

    def test_live_pins_one_slot_per_request_in_browser_order(self):
        first, second, third = health_turn(), health_turn(PEER - 1), health_turn(PEER - 2)
        names = (b"index.html", ASSET_NAME, FONT_NAME)
        turns = first[:17] + [(index_read(), index_reply())] + first[17:] + second[3:17]
        body, replies = health_program(turns)
        # The selected font is required even if the request for the first
        # asset would have succeeded in the ordered session.
        for wrong in (index_read(), index_read(name="asset"), second[17][0]):
            self.invoke([*body, *wrong], *replies, mode="live", session_names=names,
                        corrupt=choose_slots(0, 2), failure=15)
        self.invoke([*body, *index_read(name="font")], *replies, mode="session", session_names=names,
                    corrupt=choose_slots(0, 2), failure=15)
        font = (index_read(name="font"), replace(index_reply(), payload=FONT_NAME))
        asset = (index_read(name="asset"), replace(index_reply(), payload=ASSET_NAME))
        turns += [font] + second[17:] + third[3:17] + [asset] + third[17:]
        body, replies = health_program(turns)
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="live",
                                     session_names=names, corrupt=choose_slots(0, 2, 1)), 1)
        self.invoke([*body, *net_call("wait", 100)], *replies, mode="live", session_names=names,
                    corrupt=choose_slots(0, 2, 1), failure=15)
        names = (b"index.html", *(f"assets/x-{i:08d}.js".encode() for i in range(18)), FONT_NAME)
        body, replies = health_program(first[:17] + [(index_read(), index_reply())] + first[17:] +
                                       second[3:17] + [font] + second[17:])
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="live",
                                     session_names=names, corrupt=choose_slots(0, 19)), 1)

    def test_live_cannot_retarget_a_bound_name_through_the_shared_page(self):
        first, second = health_turn(), health_turn(PEER - 1)
        turns = first[:17] + [(index_read(), index_reply())] + first[17:] + second[3:17]

        def retarget():
            select = choose_slots(0, 1)

            def change(page):
                select(page)
                page[1208 + 69:1208 + 138] = FONT_NAME.ljust(69, b"\0")

            return change

        body, replies = health_program(turns)
        self.invoke([*body, *index_read(name="font")], *replies, mode="live", corrupt=retarget(), failure=15)
        asset = (index_read(name="asset"), replace(index_reply(), payload=ASSET_NAME))
        body, replies = health_program(turns + [asset] + second[17:])
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="live", corrupt=retarget()), 1)

    def test_live_rejects_out_of_order_index_reuse_and_invalid_slots_on_receipt(self):
        first, second, third = health_turn(), health_turn(PEER - 1), health_turn(PEER - 2)
        names = (b"index.html", ASSET_NAME, FONT_NAME)
        index = first[:17] + [(index_read(), index_reply())] + first[17:]
        font = second[3:17] + [(index_read(name="font"), replace(index_reply(), payload=FONT_NAME))] + second[17:]
        for events, slots in ((first[:16], (1,)), (index + second[3:16], (0, 0)),
                              (index + second[3:16], (0, 3)), (index + second[3:16], (0, 255)),
                              (index + font + third[3:16], (0, 2, 2))):
            with self.subTest(slots=slots):
                body, replies = health_program(events)
                self.invoke(body, *replies, mode="live", session_names=names,
                            corrupt=choose_slots(*slots), failure=15)

    def test_only_lambda_extends_one_frame_within_the_existing_instruction_pool(self):
        padding = op("LABEL", "pad")
        for mode, capacity in ((None, 8192), ("session", 8192), ("live", 8192), ("lambda", 10240), ("layout", 10240),
                               ("layout-reopen", 10240), ("layout-edit", 10240),
                               ("setup-save", 10240), ("setup-read", 10240),
                               *((mode, 10240) for mode in HISTORY_MODES)):
            with self.subTest(mode=mode):
                # The return instruction is appended by edition().
                body = [padding] * (capacity - 2) + [op("PUSH_CONST", "1")]
                self.assertEqual(self.invoke(body, mode=mode), 1)
                self.invoke([padding, *body], mode=mode, failure=12)
        main = [padding] * 10237 + [op("CALL", "helper", "0"), op("PUSH_CONST", "1")]
        for total in (16384, 16385):
            helper = function("helper", *([padding] * (total - 10240 - 1)), op("RET"))
            with self.subTest(total=total):
                if total == 16384:
                    self.assertEqual(self.invoke(main, helpers=(helper,), mode="lambda"), 1)
                else:
                    self.invoke(main, helpers=(helper,), mode="lambda", failure=12)

    def test_lambda_surface_reads_interleave_with_static_files_at_full_capacity(self):
        # The table contains 20 static slots. The two POSTs have no filename
        # and use the last two bits without weakening the live GET order.
        names = (b"index.html", *MAX_ASSETS.values())
        turns = browser_turn(0, b"GET /".ljust(128), ("index", names[0]))
        turns += browser_turn(1, bridge_post())
        slots = [0, 20]
        for slot in range(19, 0, -1):
            turns += browser_turn(len(slots), b"GET /" + names[slot], (f"name{slot-1}", names[slot]))
            slots.append(slot)
        turns += browser_turn(len(slots), bridge_post("surface:open-layout"))
        slots.append(21)
        body, replies = health_program(turns)
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="lambda",
                                     session_names=names, corrupt=choose_slots(*slots)), 1)
        self.invoke([*body, *net_call("wait", 100)], *replies, mode="lambda",
                    session_names=names, corrupt=choose_slots(*slots), failure=15)

    def test_lambda_post_slots_are_ordered_one_use_and_method_bound(self):
        first = browser_turn(0, b"GET /", ("index", b"index.html"))
        second = browser_turn(1, bridge_post())
        # End at the invalid net.received reply. Oversized POSTs must
        # already have failed one step earlier at net.receive.
        for events, slots in ((browser_turn(0, bridge_post())[:16], (2,)),
                              (first + second[:13], (0, 3)),
                              (first + second[:13], (0, 4)),
                              (first + second + browser_turn(2, bridge_post())[:13], (0, 2, 2)),
                              (first + browser_turn(1, bridge_post(size=257))[:12], (0,)),
                              (first + browser_turn(1, b"GET /".ljust(129))[:13], (0, 1)),
                              (first + browser_turn(1, b"POST /api/bridge HTTP/1.1")[:13], (0, 1)),
                              (first + browser_turn(1, b"GET /")[:13], (0, 2)),
                              (first + browser_turn(1, b"POST /wrong HTTP/1.1")[:13], (0, 2))):
            with self.subTest(slots=slots, reply=events[-1][1].data[:24]):
                body, replies = health_program(events)
                self.invoke(body, *replies, mode="lambda", corrupt=choose_slots(*slots), failure=15)
        for mode in ("live", "session"):
            body, replies = health_program(first + second[:12])
            self.invoke(body, *replies, mode=mode, corrupt=choose_slots(0), failure=15)

    def test_lambda_only_a_post_can_send_without_reading_the_matching_snapshot(self):
        first = browser_turn(0, b"GET /", ("index", b"index.html"))
        second = browser_turn(1, bridge_post())
        body, replies = health_program(first + second[:14])
        for wrong in (index_read(), index_read(name="asset"), net_call("send_some", PEER - 1, "oversize", 0)):
            self.invoke([*body, *wrong], *replies, mode="lambda", corrupt=choose_slots(0, 2), failure=15)
        third = browser_turn(2, b"GET /" + ASSET_NAME)
        body, replies = health_program(first + second + third[:14])
        for wrong in (index_read(), third[14][0]):
            self.invoke([*body, *wrong], *replies, mode="lambda", corrupt=choose_slots(0, 2, 1), failure=15)

    def test_layout_long_post_is_copied_before_the_asset_area_is_reused(self):
        for size in (1024, 1025, 4096):
            with self.subTest(size=size):
                body, replies = health_program(committed_turns(size))
                request = bridge_post("surface:commit-layout", size)
                # The final HTTP response overwrites the beginning of the
                # transfer area. Compare the whole saved request in the VM.
                check = [op("LOAD_LOCAL", "net.received"), service("text.to_bytes", 1, "i64"),
                         service("checksum.sha256_hex", 1, TEXT_RESULT),
                         op("UNWRAP_VARIANT", "1", TEXT_RESULT, "text")]
                if size <= 3072:
                    digest = sha256(request).hexdigest()
                    reply = Exchange("checksum.sha256_hex", request, data=digest.encode())
                    self.assertEqual(self.invoke([*body, *check], *replies, reply, kind="text", mode="layout",
                                                 corrupt=choose_slots(0, 2, 3, 4)), digest)
                else:
                    self.assertEqual(self.invoke([*body, op("LOAD_LOCAL", "net.received"), op("STRLEN")],
                                                 *replies, mode="layout", corrupt=choose_slots(0, 2, 3, 4)), size)

    def test_layout_full_capacity_still_allows_assets_after_the_commit(self):
        names = (b"index.html", *MAX_ASSETS.values())
        turns = committed_turns()
        slots = [0, 20, 21, 22]
        for slot in range(19, 0, -1):
            turns += browser_turn(len(slots), b"GET /" + names[slot], (f"name{slot-1}", names[slot]))
            slots.append(slot)
        body, replies = health_program(turns)
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="layout",
                                     session_names=names, corrupt=choose_slots(*slots)), 1)
        self.invoke([*body, *net_call("wait", 100)], *replies, mode="layout",
                    session_names=names, corrupt=choose_slots(*slots), failure=15)

    def test_layout_commit_rejects_wrong_bulk_path_and_receive_length(self):
        before = layout_turns()[:-17]
        for request in (b"POST /api/bridge", b"POST /wrong HTTP/1.1".ljust(1025)):
            body, replies = health_program(before + browser_turn(3, request)[:13])
            self.invoke(body, *replies, mode="layout", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        for size in (1024, 1026, 4097):
            body, replies = health_program(layout_turns(1025)[:-4])
            replies[-1] = replace(replies[-1], data=bridge_post("surface:commit-layout", size))
            self.invoke(body, *replies, mode="layout", corrupt=choose_slots(0, 2, 3, 4), failure=15)

    def test_only_layout_commit_can_use_the_long_receive_and_the_third_post(self):
        index = browser_turn(0, b"GET /", ("index", b"index.html"))
        select = browser_turn(1, bridge_post())
        last = browser_turn(2, bridge_post("surface:commit-layout", 1025))
        for sequence, slots in ((index + last[:13], (0, 2)), (index + select + last[:13], (0, 2, 3)),
                                (index + select + last[:13], (0, 2, 4)), (index + last[:13], (0, 4)),
                                (index + last[:13], (0, 1)), (layout_turns(4097)[:-5], (0, 2, 3)),
                                (committed_turns() + browser_turn(4, bridge_post())[:13], (0, 2, 3, 4, 4))):
            with self.subTest(slots=slots):
                body, replies = health_program(sequence)
                self.invoke(body, *replies, mode="layout", corrupt=choose_slots(*slots), failure=15)
        body, replies = health_program(layout_turns(256)[:-4])
        self.invoke(body, *replies, mode="lambda", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        body, replies = health_program(committed_turns()[:-3])
        self.invoke([*body, *net_call("send_some", PEER - 3, "oversize", 0)], *replies,
                    mode="layout", corrupt=choose_slots(0, 2, 3, 4), failure=15)

    def test_layout_create_requires_commit_slot_false_parent_flag_and_bounded_bytes(self):
        first = layout_turns()[:-3]
        body, replies = health_program(first)
        unwrap = op("UNWRAP_VARIANT", "1", BOOL_RESULT, "bool")
        for size in (1, 3072):
            create = layout_creation(size)
            self.assertIs(self.invoke([*body, *layout_create(size), unwrap], *replies, create, mode="layout",
                                      kind="bool", corrupt=choose_slots(0, 2, 3, 4)), True)
        self.invoke([*body, *layout_create(1), op("POP"), *layout_create(1)], *replies, layout_creation(1),
                    mode="layout", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        empty_name = layout_create(1)
        empty_name[2] = op("PUSH_CONST_STR", "relative")
        for bad in (layout_create(0), layout_create(3073), layout_create(1, True), empty_name, index_read(),
                    net_call("send_some", PEER - 3, "large", 0)):
            self.invoke([*body, *bad], *replies, mode="layout", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        premature, served = health_program(first[:-1])
        self.invoke([*premature, *layout_create(1)], *served, mode="layout", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        for mode in ("layout", "lambda", "session", "live"):
            self.invoke(layout_create(1), mode=mode, failure=15)
        body, replies = health_program(layout_turns()[:-20])
        self.invoke([*body, *layout_create(1)], *replies, mode="layout", corrupt=choose_slots(0, 2, 3), failure=15)

    def test_only_layout_can_hash_a_large_payload(self):
        for size in (1025, 3072):
            data = b"\xff" * size
            digest = sha256(data).hexdigest()
            checksum = [*array_bytes(size), service("checksum.sha256_hex", 1, TEXT_RESULT),
                        op("UNWRAP_VARIANT", "1", TEXT_RESULT, "text")]
            reply = Exchange("checksum.sha256_hex", data, data=digest.encode())
            for mode in ("layout", "layout-reopen", "layout-edit", *CHECKPOINT_MODES):
                self.assertEqual(self.invoke(checksum, reply, mode=mode, kind="text"), digest)
            self.invoke(checksum, mode="lambda", failure=15)
        self.invoke([*array_bytes(3073), service("checksum.sha256_hex", 1, TEXT_RESULT)], mode="layout", failure=15)

    def test_reopen_returns_typed_private_snapshot_across_the_next_send(self):
        events = layout_turns()[:-17]
        body, replies = health_program(events[:-3])
        long_send = Exchange("net.send_some", b"z" * 4096, first=PEER - 2, value=4096)
        tail, final = health_program([(net_call("send_some", PEER - 2, "reopened", 0), long_send), *events[-2:]])
        record = [*layout_read(), op("UNWRAP_VARIANT", "1", PERMISSIONS_RESULT, PERMISSIONS), op("STORE_LOCAL", "r")]
        for data in (b"{}", bytes(range(256)) * 12):
            for name, expected in (("content", len(data)), ("sha256", sha256(data).hexdigest()),
                                   ("modified_ms", 1701234567890), ("permissions", 0o600)):
                with self.subTest(size=len(data), field=name):
                    get = [op("LOAD_LOCAL", "r"), op("GET_FIELD", name)]
                    if name == "content":
                        get.append(op("LEN"))
                    kind = "text" if name == "sha256" else "i64"
                    actual = self.invoke([*body, *record, *tail, *get], *replies, layout_snapshot(data), *final,
                                         kind=kind, mode="layout-reopen", corrupt=choose_slots(0, 2, 3))
                    self.assertEqual(actual, expected)

    def test_reopen_is_one_use_and_only_enlarges_the_open_layout_reply(self):
        body, replies = health_program(layout_turns()[:-20])
        reply = layout_snapshot(b"{}")
        for mode in ("layout", "lambda"):
            self.invoke([*body, *layout_read()], *replies, mode=mode, corrupt=choose_slots(0, 2, 3), failure=15)
        for call in (layout_create(1), layout_read(limit=921601), layout_read(result=SNAPSHOT_RESULT),
                     net_call("send_some", PEER - 2, "large", 0)):
            self.invoke([*body, *call], *replies, mode="layout-reopen", corrupt=choose_slots(0, 2, 3), failure=15)
        for bad in (layout_snapshot(b""), layout_snapshot(b"z" * 3073), replace(reply, data=b"{}" + b"G" * 64),
                    replace(reply, status=3, value=0, data=b"error")):
            self.invoke([*body, *layout_read()], *replies, bad, mode="layout-reopen",
                        corrupt=choose_slots(0, 2, 3), failure=15)
        for call in (layout_read(), layout_create(1), net_call("send_some", PEER - 2, "too_long", 0)):
            self.invoke([*body, *layout_read(), op("POP"), *call], *replies, reply, mode="layout-reopen",
                        corrupt=choose_slots(0, 2, 3), failure=15)
        first, reads = health_program(layout_turns()[:-37])
        for call in (layout_read(), net_call("send_some", PEER - 1, "oversize", 0)):
            self.invoke([*first, *call], *reads, mode="layout-reopen", corrupt=choose_slots(0, 2), failure=15)
        sequence = layout_turns(256)[:-4]
        sequence.insert(-16, (layout_read(), reply))
        short, received = health_program(sequence)
        self.invoke(short, *received, mode="layout-reopen", corrupt=choose_slots(0, 2, 3, 4), failure=15)

    def test_edit_session_replaces_once_and_handles_a_second_long_post(self):
        body, replies = health_program(edit_turns())
        self.assertEqual(self.invoke([*body, op("LOAD_LOCAL", "net.received"), op("STRLEN")], *replies,
                                     mode="layout-edit", corrupt=choose_slots(*range(6))), 4096)
        self.invoke([*body, *net_call("wait", 100)], *replies, mode="layout-edit",
                    corrupt=choose_slots(*range(6)), failure=15)
        self.invoke(body, mode="layout-edit", role="desktop", denied="startup requires server role")
        self.invoke(body, mode="layout-edit", asset_name=None, denied="bad Linux probe channel")
        for names in ((b"index.html",), (b"index.html", ASSET_NAME, FONT_NAME)):
            self.invoke(body, mode="layout-edit", session_names=names, denied="bad renderer session")
        # The browser modes can reorder assets. The scripted edit cannot
        # skip past its one static member, even for a valid first POST.
        out_of_order = browser_turn(0, b"GET /", ("index", b"index.html")) + browser_turn(1, bridge_post())[:13]
        body, replies = health_program(out_of_order)
        self.invoke(body, *replies, mode="layout-edit", corrupt=choose_slots(0, 2), failure=15)

    def test_edit_requires_creation_replacement_then_one_matching_removal(self):
        turns = edit_turns()
        remove = next(i for i, (_, row) in enumerate(turns) if row.target == REMOVE_OPEN)
        send = net_call("send_some", PEER - 4, "large", 0)
        for offset, attempts in (
            (-2, [write(True), removal_open(), unlink()]),
            (-1, [write(False), removal_open(), send]),
            (0, [layout_create(1), write(True), removal_open(921599), removal_open(result=BOOL_RESULT), unlink(), send]),
            (1, [removal_open(), unlink(REMOVAL_TOKEN + 1), send]),
            (2, [unlink(), removal_open()]),
            # No second write, open or unlink is available on the stale request.
            (len(turns) - remove - 3, [layout_create(1), write(True), removal_open(), unlink()]),
        ):
            body, replies = health_program(turns[:remove + offset])
            for call in attempts:
                with self.subTest(offset=offset, call=call[-1]):
                    self.invoke([*body, *call], *replies, mode="layout-edit", corrupt=choose_slots(*range(6)), failure=15)
        first, replies = health_program(committed_turns()[:-3])
        self.invoke([*first, *removal_open()], *replies, mode="layout", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        for mode in ("layout", "layout-reopen", "lambda", "session", "live"):
            for call in (removal_open(), unlink()):
                self.invoke(call, mode=mode, failure=15)

    def test_edit_rejects_unsuccessful_publication_or_cleanup(self):
        turns = edit_turns()
        for i, (call, row) in enumerate(turns):
            if row.target not in (probe.LAYOUT_CREATE, probe.WRITE, REMOVE_OPEN, UNLINK):
                continue
            body, replies = health_program(turns[:i])
            for bad in (replace(row, value=0), replace(row, value=-1), replace(row, value=0, data=b"failure", status=3)):
                with self.subTest(target=row.target, status=bad.status, value=bad.value):
                    self.invoke([*body, *call], *replies, bad, mode="layout-edit",
                                corrupt=choose_slots(*range(5)), failure=15)

    def test_history_recovery_reads_once_before_listen_without_authorizing_a_send(self):
        reply = Exchange(probe.READ, HISTORY_PATH, 32505856, data=b"x" * 768)
        read_length = [*history_read(), op("UNWRAP_VARIANT", "1", BYTES_RESULT, "array<u8>"), op("LEN")]
        for mode in ("layout-reopen", "history-read", "history-edit", "history-replay", *CHECKPOINT_MODES):
            self.assertEqual(self.invoke(read_length, reply, mode=mode), 768)
            self.invoke(history_read(32505855), mode=mode, failure=15)
            self.invoke([*read_length, *history_read()], reply, mode=mode, failure=15)
            self.invoke(read_length, replace(reply, data=b"x" * 769), mode=mode, failure=15)
            self.invoke(read_length, replace(reply, status=3, data=b"unavailable"), mode=mode, failure=15)
            prefix, replies = health_program(browser_turn(0, b"GET /")[:17])
            self.invoke([*read_length, op("POP"), *prefix, *net_call("send_some", PEER, "large", 0)],
                        reply, *replies, mode=mode, corrupt=choose_slots(0), failure=15)
        self.invoke(history_read(), mode="history-save", failure=15)
        # A fresh listener still needs the startup reads for settings after watch.
        events = history_turns(False)
        events.insert(3, (read(), Exchange(probe.READ, SETTINGS, 262144, data=BINARY)))
        body, replies = health_program(events)
        self.assertEqual(self.invoke([*read_length, op("POP"), *body, op("PUSH_CONST", "1")], reply, *replies,
                                     mode="history-read", corrupt=choose_slots(0, 1, 2)), 1)

    def test_history_requires_fixed_peers_and_distinct_save_and_restart_slots(self):
        for mode, clients in zip(HISTORY_RESTART_MODES, (4, 3)):
            events = history_turns(clients == 4)
            body, replies = health_program(events)
            self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode=mode,
                                         corrupt=choose_slots(*range(clients))), 1)
            self.invoke([*body, *net_call("wait", 100)], *replies, mode=mode,
                        corrupt=choose_slots(*range(clients)), failure=15)
            self.invoke(body, mode=mode, role="desktop", denied="startup requires server role")
            self.invoke(body, mode=mode, session_names=(b"index.html", ASSET_NAME, FONT_NAME),
                        denied="bad renderer session")
            # Fixed static slots cannot be skipped to authorize a POST.
            early = browser_turn(0, b"GET /", ("index", b"index.html")) + browser_turn(1, bridge_post())[:13]
            body, replies = health_program(early)
            self.invoke(body, *replies, mode=mode, corrupt=choose_slots(0, 2), failure=15)

    def test_history_enforces_slot_specific_request_and_response_limits(self):
        for mode, clients in zip(HISTORY_RESTART_MODES, (4, 3)):
            events = history_turns(clients == 4)
            # Only the final save receives more than 256 bytes. Its receive
            # count is capped at the ordinary wire buffer, even in session mode.
            for turn in range(2, clients):
                prefix = events[:next(i for i, (_, row) in enumerate(events)
                                      if row.target == "net.close" and row.first == PEER - turn + 1) + 1]
                size = 1025 if turn == 3 else 257
                attempt = browser_turn(turn, bridge_post("conversations:load", size))
                body, replies = health_program(prefix + attempt[:13 if mode == "history-save" and turn == 2 else 12])
                self.invoke(body, *replies, mode=mode, corrupt=choose_slots(*range(clients)), failure=15)
            body, replies = health_program(events[:-3])
            self.invoke([*body, *net_call("send_some", PEER - clients + 1, "oversize", 0)], *replies,
                        mode=mode, corrupt=choose_slots(*range(clients)), failure=15)

    def test_history_rejects_wrong_file_arguments_and_out_of_order_requests(self):
        for mode, clients in zip(HISTORY_RESTART_MODES, (4, 3)):
            save = clients == 4
            events = history_turns(save)
            before, replies = health_program(events[:-4])
            wrong = [write(), user_write(), history_write(replace=True), history_write(0), history_write(769),
                     read(32505856), history_read(32505855), history_read() if save else history_write(),
                     net_call("send_some", PEER - clients + 1, "large", 0)]
            for call in wrong:
                self.invoke([*before, *call], *replies, mode=mode, corrupt=choose_slots(*range(clients)), failure=15)
            # Initial empty load and completed operation never authorize another file exchange.
            points = [len(events) - 3]
            if save:
                points.append(next(i for i, (_, row) in enumerate(events)
                                   if row.target == "net.send_some" and row.first == PEER - 2))
            for point in points:
                before, replies = health_program(events[:point])
                for call in (history_write(), history_read()):
                    self.invoke([*before, *call], *replies, mode=mode, corrupt=choose_slots(*range(clients)), failure=15)

    def test_history_rejects_failed_create_or_invalid_read_before_send(self):
        for mode, clients in zip(HISTORY_RESTART_MODES, (4, 3)):
            events = history_turns(clients == 4)
            body, replies = health_program(events[:-3])
            row = replies.pop()
            wrong = [replace(row, value=0, status=3, data=b"unavailable")]
            if clients == 4:
                wrong.append(replace(row, value=0))
            else:
                wrong += [replace(row, data=b""), replace(row, data=b"x" * 769), replace(row, value=1)]
            for reply in wrong:
                self.invoke([*body, op("PUSH_CONST", "1")], *replies, reply, mode=mode,
                            corrupt=choose_slots(*range(clients)), failure=15)

    def test_history_edit_recovers_then_replaces_once_and_replies_to_a_stale_save(self):
        events = history_edit_turns()
        body, replies = health_program(events)
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="history-edit",
                                     corrupt=choose_slots(*range(4))), 1)
        self.invoke([*body, *net_call("wait", 100)], *replies, mode="history-edit",
                    corrupt=choose_slots(*range(4)), failure=15)
        self.invoke(body, mode="history-edit", role="desktop", denied="startup requires server role")
        self.invoke(body, mode="history-edit", session_names=(b"index.html", ASSET_NAME, FONT_NAME),
                    denied="bad renderer session")
        first = next(i for i, (_, row) in enumerate(events) if row.target == "net.received" and row.data.startswith(b"POST"))
        body, replies = health_program(events[:first + 1])
        self.invoke(body, *replies, mode="history-edit", corrupt=choose_slots(0, 1, 3), failure=15)

    def test_history_edit_reads_before_each_reply_and_only_replaces_after_the_first_read(self):
        events = history_edit_turns()
        first, stale = [i for i, (_, row) in enumerate(events) if i and row.target == probe.READ]
        read_wrong = [history_read(32505855), read(32505856)]
        write_wrong = [history_write(), user_write(), history_write(0, True), history_write(769, True)]
        replace_once = history_write(replace=True)
        for offset, calls in ((first, [*read_wrong, replace_once, net_call("send_some", PEER - 2, "large", 0)]),
                              (first + 1, [history_read(), *write_wrong, net_call("send_some", PEER - 2, "large", 0)]),
                              (first + 2, [history_read(), replace_once, net_call("send_some", PEER - 2, "oversize", 0)]),
                              (stale, [*read_wrong, replace_once, net_call("send_some", PEER - 3, "large", 0)]),
                              (stale + 1, [history_read(), history_write(), replace_once,
                                           net_call("send_some", PEER - 3, "oversize", 0)])):
            body, replies = health_program(events[:offset])
            for call in calls:
                with self.subTest(offset=offset, call=call[-1]):
                    self.invoke([*body, *call], *replies, mode="history-edit",
                                corrupt=choose_slots(*range(4)), failure=15)

    def test_history_edit_rejects_bad_file_replies_and_excessive_receives(self):
        events = history_edit_turns()
        for i, (call, row) in enumerate(events):
            if row.target == "net.receive" and row.first in (PEER - 2, PEER - 3):
                failures = [replace(row, value=1025)]
            elif row.target == probe.READ:
                failures = [replace(row, data=b""), replace(row, data=b"x" * 769),
                            replace(row, status=3, data=b"unavailable")]
            elif row.target == probe.WRITE:
                failures = [replace(row, value=0), replace(row, value=0, data=b"failed", status=3)]
            else:
                continue
            body, replies = health_program(events[:i])
            for bad in failures:
                with self.subTest(index=i, target=row.target, status=bad.status):
                    self.invoke([*body, *call], *replies, bad, mode="history-edit",
                                corrupt=choose_slots(*range(4)), failure=15)

    def test_draft_reuses_edit_then_read_and_checkpoint_without_changing_the_thread(self):
        self.check_draft_sessions(DRAFT)

    def test_clear_draft_replays_the_save_then_reopens_the_cleared_record_read_only(self):
        self.check_draft_sessions(CLEAR)

    def test_stale_draft_load_and_reopened_checkpoint_read_only_the_restored_record(self):
        self.check_draft_sessions(STALE)

    def test_history_replay_keeps_revision_four_during_load_and_checkpoint(self):
        self.check_draft_sessions(PRESERVE, save_mode="history-replay")

    def test_history_replay_only_accepts_a_long_first_post_in_a_fixed_four_client_session(self):
        mode = "history-replay"
        events = draft_turns(mode, PRESERVE)
        body, replies = health_program(events)
        self.invoke(body, mode=mode, role="desktop", denied="startup requires server role")
        self.invoke(body, mode=mode, session_names=(b"index.html", ASSET_NAME, FONT_NAME),
                    denied="bad renderer session")
        self.invoke([*body, *net_call("wait", 100)], *replies, mode=mode, corrupt=choose_slots(0, 1, 2, 3), failure=15)
        save, load = [i for i, (_, row) in enumerate(events)
                      if row.target == "net.received" and row.data.startswith(b"POST")]
        self.assertEqual([len(events[i][1].data) for i in (save, load)], [1024, 256])
        body, replies = health_program(events[:save + 1])
        request = self.invoke([*body, op("LOAD_LOCAL", "net.received")], *replies, mode=mode,
                              kind="text", corrupt=choose_slots(0, 1, 2))
        self.assertEqual(request.encode().split(b"\r\n\r\n", 1)[1], DRAFT_CHECKPOINT)
        self.invoke(body, *replies, mode=mode, corrupt=choose_slots(0, 1, 3), failure=15)
        for index, size in ((save, 1025), (load, 257)):
            body, replies = health_program(events[:index])
            replies[-1] = replace(replies[-1], value=size)
            if index == load:
                # 257 passes the overall receive cap, then fails once the
                # controller selects the short load slot at net.received.
                call, row = events[index]
                body.extend(call)
                replies.append(replace(row, data=bridge_post("conversations:load", size)))
            self.invoke(body, *replies, mode=mode, corrupt=choose_slots(0, 1, 2, 3), failure=15)

    def test_history_replay_reads_on_recovery_and_before_both_replies_without_a_write(self):
        mode = "history-replay"
        events = draft_turns(mode, PRESERVE)
        reads = [i for i, (_, row) in enumerate(events) if row.target == probe.READ]
        self.assertEqual([events[i][1].data for i in reads], [CLEAR_FILE] * 3)
        self.assertFalse(any(row.target == probe.WRITE for _, row in events))
        self.assertEqual(events[reads[1] + 1][1].payload, CLEAR_RECEIPT)
        self.assertEqual(events[reads[2] + 1][1].payload, CLEAR.load)
        for i in reads[1:]:
            before, replies = health_program(events[:i])
            after, answers = health_program(events[:i + 1])
            for call in (events[i + 1][0], history_read(32505855), history_write(), history_write(replace=True)):
                self.invoke([*before, *call], *replies, mode=mode, corrupt=choose_slots(0, 1, 2, 3), failure=15)
            for call in (history_read(), history_write(), history_write(replace=True),
                         net_call("send_some", events[i + 1][1].first, "oversize", 0)):
                self.invoke([*after, *call], *answers, mode=mode, corrupt=choose_slots(0, 1, 2, 3), failure=15)
            reply = answers.pop()
            for bad in (replace(reply, data=b""), replace(reply, data=b"x" * 769),
                        replace(reply, status=3, data=b"unavailable")):
                self.invoke(after, *answers, bad, mode=mode, corrupt=choose_slots(0, 1, 2, 3), failure=15)

    def check_draft_sessions(self, case, *, save_mode="history-edit"):
        load = b'{"channel":"conversations:load","args":[]}'
        last = {save_mode: case.second_save or load, "history-read": load,
                "checkpoint": case.checkpoint}
        for mode, clients in ((save_mode, 4), ("history-read", 3), ("checkpoint", 5)):
            with self.subTest(mode=mode):
                events = draft_turns(mode, case)
                body, replies = health_program(events)
                record = self.invoke([*body, op("LOAD_LOCAL", "record")], *replies, mode=mode,
                                     kind="text", corrupt=choose_slots(*range(clients)))
                self.assertEqual(record.encode(), case.record)
                # Neither the second POST (load or stale save) nor either
                # restarted server can replace the newly published record.
                before, received = health_program(events[:-3])
                self.invoke([*before, *history_write(replace=True)], *received, mode=mode,
                            corrupt=choose_slots(*range(clients)), failure=15)
                request = self.invoke([*before, op("LOAD_LOCAL", "net.received")], *received, mode=mode,
                                      kind="text", corrupt=choose_slots(*range(clients)))
                self.assertEqual(request.encode().split(b"\r\n\r\n", 1)[1], last[mode])

    def test_bookmark_publishes_once_before_the_old_checkpoint_and_read_only_replay(self):
        self.assertEqual(sha256(BOOKMARK.save).hexdigest(), "9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6")
        self.assertEqual(sha256(BOOKMARK.record).hexdigest(), "c077ca9f3ed3137209be015de8fd92fc1c97e18a30231ffa782bc7e582820e5e")
        self.assertEqual(sha256(BOOKMARK.checkpoint).hexdigest(), "dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191")
        self.check_draft_replacement(BOOKMARK)
        self.check_draft_sessions(BOOKMARK)
        replay = replace(BOOKMARK, prior=BOOKMARK.record, save=DRAFT_CHECKPOINT, second_save=None)
        self.check_draft_sessions(replay, save_mode="history-replay")

    def test_unpin_reads_back_the_bookmark_before_removing_it_and_delaying_the_pinned_save(self):
        self.check_draft_sessions(replace(BOOKMARK, second_save=None))
        self.assertEqual(sha256(UNPIN.save).hexdigest(), "0f6380f18550dfe150631d9fa81bbbef3503bc2b35b8a7b576b2c9a809cd5b57")
        self.check_draft_replacement(UNPIN)
        self.check_draft_sessions(UNPIN)
        replay = replace(UNPIN, prior=UNPIN.record, save=BOOKMARK.checkpoint, second_save=None)
        self.check_draft_sessions(replay, save_mode="history-replay")

    def test_only_the_newer_and_fresh_draft_edits_can_replace_the_record(self):
        for edit in (NEWER, FRESH):
            self.check_draft_replacement(edit)
            self.check_draft_sessions(edit)
        replay = replace(NEWER, prior=NEWER.record, save=DRAFT_CHECKPOINT, second_save=None)
        self.check_draft_sessions(replay, save_mode="history-replay")

    def test_multiline_draft_preserves_linux_storage_and_browser_bytes_across_restart(self):
        for raw, size, digest in (
                (MULTILINE.save, 400, "53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930"),
                (MULTILINE.record, 364, "98e6109f1559f14e313a2068015061beb1a5069f95188fae1d944a04612f65df"),
                (MULTILINE.load, 385, "0353c87b760a514e248a800eabce5b18064cd393ec0d0b34e09a49035d3528ca"),
                (MULTILINE.checkpoint, 400, "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354")):
            self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
        self.check_draft_replacement(MULTILINE)
        self.check_draft_sessions(MULTILINE)

    def test_escaped_edit_reopens_the_same_utf8_record_and_webview_checkpoint(self):
        self.assertEqual((len(ESCAPED.save), sha256(ESCAPED.save).hexdigest()),
                         (422, "0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192"))
        self.assertEqual(json.loads(ESCAPED.save), json.loads(MULTILINE.save))
        self.check_draft_replacement(ESCAPED)
        self.check_draft_sessions(ESCAPED)

    def test_thread_rename_replaces_the_fresh_record_then_reopens_with_unchanged_draft(self):
        for raw, size, digest in (
                (RENAME.save, 405, "5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212"),
                (RENAME.receipt, 104, "782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1"),
                (RENAME.record, 369, "e9c3eb5e0f6916e754e75386728cfd66cd69c4c338d155a5eaaf7a2755451e6b"),
                (RENAME.load, 390, "138e536d56b0d992878998561be26b4870e89799598cc91f6755b7ec90f30d01"),
                (RENAME.checkpoint, 405, "e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f")):
            self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
        body, replies = health_program(draft_turns("history-edit", ESCAPED))
        fresh = self.invoke([*body, op("LOAD_LOCAL", "record")], *replies, mode="history-edit",
                            kind="text", corrupt=choose_slots(0, 1, 2, 3))
        self.assertEqual(fresh.encode(), RENAME.prior)
        self.assertEqual(json.loads(fresh)["drafts"], json.loads(RENAME.record)["drafts"])
        self.check_draft_replacement(RENAME, thread_revision=3)
        self.check_draft_sessions(RENAME)

    def test_delayed_checkpoint_reads_the_renamed_thread_without_republishing_it(self):
        replay = replace(RENAME, prior=RENAME.record, save=ESCAPED.checkpoint)
        self.assertEqual((len(replay.save), sha256(replay.save).hexdigest()),
                         (400, "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"))
        self.check_read_only_replay(replay)

    def test_selected_thread_survives_all_four_delayed_saves_and_restart(self):
        for raw, size, digest in (
                (SELECTED.save, 556, "c61b939f797839a9df91d5dcc3960307b187231a9d7ccdded5e6337b79dd435a"),
                (SELECTED.record, 520, "5c7f284a27f7a70585eccf95cf873b8de2e9bea9ac6cda62e75516c3f58bf44c"),
                (SELECTED.receipt, 159, "514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4"),
                (SELECTED.load, 541, "7793dd25c37c9e6feb8314978e3d02e426b81b156f74352f7102e9d1f18a14ab"),
                (SELECTED.checkpoint, 556, "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d")):
            self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
        self.check_draft_replacement(SELECTED, thread_revision=1)
        self.check_draft_sessions(SELECTED)
        controls = ((400, "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"),
                    (374, "c866731d5674006d27b658db573083fd4dabe54476b68e2c29c81d4e816ec00e"),
                    (92, "b3b6b24dc7fadefb3d8564b641e5de6bae2ef0893eee79faee665077c794e925"),
                    (448, "00913cc904daeb824676677ca7592f99422661e90d8d82aa9badff87bb0f8afb"))
        for request, expected in zip(SELECTION_REPLAYS, controls, strict=True):
            with self.subTest(size=len(request)):
                self.assertEqual((len(request), sha256(request).hexdigest()), expected)
                self.check_read_only_replay(replace(SELECTED, prior=SELECTED.record, save=request))

    def test_empty_selected_thread_survives_all_four_delayed_saves_and_restart(self):
        self.assertEqual(EMPTY_SELECTED.receipt, SELECTED.receipt)
        self.assertEqual(EMPTY_SELECTION_REPLAYS[:3], SELECTION_REPLAYS[:3])
        for raw, size, digest in (
                (EMPTY_SELECTED.save, 500, "3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc"),
                (EMPTY_SELECTED.record, 464, "5ab82f1ed973ba9971ab275d8f1d22a01c6a3fb08481fec983fd8e1fe4f66757"),
                (EMPTY_SELECTED.load, 485, "34b9922cacfe82908c84c6636db29edf21b72f0298db803d01874565b4830c13"),
                (EMPTY_SELECTED.checkpoint, 500, "a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032"),
                (EMPTY_SELECTION_REPLAYS[-1], 392, "bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b")):
            self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
        self.check_draft_replacement(EMPTY_SELECTED, thread_revision=1)
        self.check_draft_sessions(EMPTY_SELECTED)
        for request in EMPTY_SELECTION_REPLAYS:
            with self.subTest(size=len(request)):
                self.check_read_only_replay(replace(EMPTY_SELECTED, prior=EMPTY_SELECTED.record, save=request))

    def check_read_only_replay(self, replay):
        events = draft_turns("history-replay", replay)
        self.assertFalse(any(row.target == probe.WRITE for _, row in events))
        reads = [i for i, (_, row) in enumerate(events) if row.target == probe.READ]
        self.assertEqual([events[i][1].data for i in reads], [replay.record] * 3)
        save_read = reads[1]
        self.assertEqual(events[save_read + 1][1].payload, replay.receipt)
        self.assertEqual(events[-3][1].payload, replay.load)
        before, replies = health_program(events[:save_read + 1])
        request = self.invoke([*before, op("LOAD_LOCAL", "net.received")], *replies, mode="history-replay",
                              kind="text", corrupt=choose_slots(0, 1, 2))
        self.assertEqual(request.encode().split(b"\r\n\r\n", 1)[1], replay.save)
        self.invoke([*before, *history_write(replace=True)], *replies, mode="history-replay",
                    corrupt=choose_slots(0, 1, 2), failure=15)
        self.check_draft_sessions(replay, save_mode="history-replay")

    def test_draft_replacement_requires_a_read_and_preserves_the_exact_receipt(self):
        self.check_draft_replacement(DRAFT)

    def test_clear_draft_requires_a_read_before_replacement_and_returns_the_same_receipt_twice(self):
        self.check_draft_replacement(CLEAR)

    def test_stale_draft_replays_revision_three_against_four_and_publishes_five_once(self):
        self.assertEqual(json.loads(STALE.save)["args"][0]["revision"], 3)
        self.assertEqual(json.loads(STALE.prior)["revision"], 4)
        self.assertEqual(json.loads(STALE.prior)["drafts"], {})
        self.assertEqual(json.loads(STALE.record)["drafts"], json.loads(DRAFT_FILE)["drafts"])
        self.check_draft_replacement(STALE)

    def check_draft_replacement(self, case, *, thread_revision=2):
        events = draft_turns("history-edit", case)
        write_slot = next(i for i, (_, row) in enumerate(events) if row.target == probe.WRITE)
        before, replies = health_program(events[:write_slot])
        request = self.invoke([*before, op("LOAD_LOCAL", "net.received")], *replies, mode="history-edit",
                              kind="text", corrupt=choose_slots(0, 1, 2))
        self.assertEqual(request.encode().split(b"\r\n\r\n", 1)[1], case.save)
        self.invoke([*before, *history_write()], *replies, mode="history-edit",
                    corrupt=choose_slots(0, 1, 2), failure=15)
        body, answers = health_program(events[:write_slot - 1])
        self.invoke([*body, *events[write_slot][0]], *answers, mode="history-edit",
                    corrupt=choose_slots(0, 1, 2), failure=15)
        self.assertEqual(events[write_slot + 1][1].payload, case.receipt)
        self.assertEqual(json.loads(case.receipt)["result"]["revision"], case.revision)
        self.assertEqual(json.loads(case.receipt)["result"]["threads"][0]["revision"], thread_revision)
        self.assertEqual(events[-3][1].payload, case.receipt if case.second_save else case.load)
        self.assertEqual([row.data for _, row in events if row.target == probe.READ],
                         [case.prior, case.prior, case.record])
        self.assertEqual([row.payload for _, row in events if row.target == probe.WRITE],
                         [HISTORY_PATH + case.record])
        # The second response requires an independent read of the published generation.
        body, answers = health_program(events[:-4])
        self.invoke([*body, *events[-3][0]], *answers, mode="history-edit",
                    corrupt=choose_slots(0, 1, 2, 3), failure=15)

    def test_draft_messages_match_captured_linux_bytes_and_guest_json_limits(self):
        for raw, digest in ((DRAFT_BASE, "5fc159b3c629afbab11a3b1cffeeaccec473d56c28eddcbea5de7b242f3bf7db"),
                            (DRAFT_SAVE, "0a21facf16f14157f0fc369bb95ee5e0384792fb8750740f0bcb6bc4abfb517c"),
                            (DRAFT_FILE, "5d38f513a48caf3e30b0d5c64cfa65ac81690493f165bd03e9fc4b7c20f81293"),
                            (DRAFT_RECEIPT, "d4bda96f2055da1109941c01926d9821b5fc738c99245e4bff4fb02547320858"),
                            (DRAFT_CHECKPOINT, "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3"),
                            (CLEAR_SAVE, "433af46d5b81463779464de9d4c9f82762a1d347ff3089b9e2c831ba04336a9f"),
                            (CLEAR_FILE, "0703cde2cfc5cd7d71f8d5119feaf91bff83f8d9811b1180c0a198363005573b"),
                            (CLEAR_RECEIPT, "8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f"),
                            (CLEAR_CHECKPOINT, "b0ad2fea077d6c3167a859e617bab92048e63ff1cca96027768815874232a665"),
                            (STALE_FILE, "eaedb5d3c649e5f18deed3804301cabf81b77a69d841dcc363d3439a326846ed"),
                            (STALE_RECEIPT, "109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c"),
                            (STALE_CHECKPOINT, "5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e")):
            self.assertEqual(sha256(raw).hexdigest(), digest)
        for mode, key, raw in (("history-edit", "draft_save", DRAFT_SAVE),
                               ("history-read", "draft_file", DRAFT_FILE),
                               ("checkpoint", "draft_checkpoint", DRAFT_CHECKPOINT),
                               ("history-edit", "clear_save", CLEAR_SAVE),
                               ("history-read", "clear_file", CLEAR_FILE),
                               ("checkpoint", "clear_checkpoint", CLEAR_CHECKPOINT),
                               ("history-edit", "bookmark_save", BOOKMARK.save),
                               ("history-read", "bookmark_file", BOOKMARK.record),
                               ("checkpoint", "bookmark_checkpoint", BOOKMARK.checkpoint),
                               ("history-edit", "stale_save", DRAFT_CHECKPOINT),
                               ("history-replay", "stale_save", DRAFT_CHECKPOINT),
                               ("history-read", "stale_file", STALE_FILE),
                               ("checkpoint", "stale_checkpoint", STALE_CHECKPOINT),
                               ("history-edit", "multiline_save", MULTILINE.save),
                               ("history-edit", "escaped_save", ESCAPED.save),
                               ("history-read", "multiline_file", MULTILINE.record),
                               ("checkpoint", "multiline_checkpoint", MULTILINE.checkpoint),
                               ("history-edit", "rename_save", RENAME.save),
                               ("history-read", "rename_file", RENAME.record),
                               ("checkpoint", "rename_checkpoint", RENAME.checkpoint),
                               ("history-edit", "selection_save", SELECTED.save),
                               ("history-read", "selection_file", SELECTED.record),
                               ("checkpoint", "selection_checkpoint", SELECTED.checkpoint),
                               ("history-edit", "empty_selection_save", EMPTY_SELECTED.save),
                               ("history-read", "empty_selection_file", EMPTY_SELECTED.record),
                               ("checkpoint", "empty_selection_checkpoint", EMPTY_SELECTED.checkpoint)):
            parse = [op("PUSH_CONST_STR", name) for name in ("json_op", key, "relative")] + [
                op("PUSH_CONST", "0"), service("nildata.request", 4, "array<text>"),
                op("PUSH_CONST", "1"), op("GET_INDEX")]
            expected = json.dumps(json.loads(raw), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(self.invoke(parse, mode=mode, kind="text").encode(),
                             expected.replace(MULTILINE_BROWSER, MULTILINE_STORED))
            if mode != "history-read":
                self.invoke(parse, mode="history-read", failure=15)

    def test_checkpoint_reorders_assets_around_the_three_fixed_posts(self):
        for assets in (18, 19):
            names = (b"index.html", *list(MAX_ASSETS.values())[:assets])
            events = checkpoint_turns()
            slots = [0, assets + 1, assets + 2, assets + 3]
            for slot in range(assets, 0, -1):
                events += browser_turn(len(slots), b"GET /" + names[slot], (f"name{slot-1}", names[slot]))
                slots.append(slot)
            body, replies = health_program(events)
            self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="checkpoint",
                                         session_names=names, corrupt=choose_slots(*slots)), 1)
            self.invoke([*body, *net_call("wait", 100)], *replies, mode="checkpoint",
                        session_names=names, corrupt=choose_slots(*slots), failure=15)

    def test_checkpoint_is_the_only_long_post_and_cannot_skip_either_surface_read(self):
        events = checkpoint_turns()
        posts = [i for i, (_, row) in enumerate(events) if row.target == "net.received" and row.data.startswith(b"POST")]
        for turn, i in enumerate(posts, 1):
            # The count for an excessive checkpoint fails at receive.
            # Other bridge slots are classified at net.received.
            data = bridge_post(size=1025 if turn == 3 else 257)
            bad = browser_turn(turn, data)[:12 if turn == 3 else 13]
            body, replies = health_program(events[:i - 12] + bad)
            for mode in CHECKPOINT_MODES:
                self.invoke(body, *replies, mode=mode, corrupt=choose_slots(0, 2, 3, 4), failure=15)
        for i, slots in ((posts[0], (0, 4)), (posts[1], (0, 2, 4)), (posts[2], (0, 2, 3, 3))):
            body, replies = health_program(events[:i + 1])
            for mode in CHECKPOINT_MODES:
                self.invoke(body, *replies, mode=mode, corrupt=choose_slots(*slots), failure=15)
        # v23 has no such POST. It must still reject its receive count.
        body, replies = health_program(events[:posts[2]])
        self.invoke(body, *replies, mode="layout-reopen", corrupt=choose_slots(0, 2, 3), failure=15)

    def test_checkpoint_requires_an_independent_history_read_and_forbids_writes(self):
        events = checkpoint_turns()
        before, replies = health_program(events[:-4])
        commands = [history_write(), history_write(replace=True), user_write(), layout_create(1), layout_read(),
                    read(32505856), history_read(32505855), net_call("send_some", PEER - 3, "large", 0)]
        for call in commands:
            self.invoke([*before, *call], *replies, mode="checkpoint", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        # The bridge read must never stand in for startup recovery.
        before, replies = health_program(events[1:-4])
        self.invoke([*before, *history_read()], *replies, mode="checkpoint",
                    corrupt=choose_slots(0, 2, 3, 4), failure=15)
        before, replies = health_program(events[:-3])
        for call in (history_read(), history_write(), history_write(replace=True), layout_create(1),
                     net_call("send_some", PEER - 3, "oversize", 0)):
            self.invoke([*before, *call], *replies, mode="checkpoint", corrupt=choose_slots(0, 2, 3, 4), failure=15)
        reply = replies.pop()
        for bad in (replace(reply, data=b""), replace(reply, data=b"x" * 769),
                    replace(reply, status=3, data=b"unavailable")):
            self.invoke(before, *replies, bad, mode="checkpoint", corrupt=choose_slots(0, 2, 3, 4), failure=15)

    def test_fallback_checkpoint_replaces_the_null_selection_then_reopens_read_only(self):
        for raw, size, digest in (
                (FALLBACK.prior, 516, "d71672cff8eebddad7437e53a7a3a1b5bd24b3951d47c1a4805a5a5929d96712"),
                (FALLBACK.save, 556, "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d"),
                (FALLBACK.record, 520, "3629a0f36a434e1da52883d6663087de6a5ec70f1266c87bc97d5861e331a93c"),
                (FALLBACK.receipt, 159, "1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1"),
                (FALLBACK.load, 541, "f48d3fb3151f98d0429d522a60f098292b35641e8808b8227b444c4b0f8aa17a"),
                (FALLBACK.checkpoint, 556, "f7d5bde73d9e781126bd23ae007b07bc73cdb5f7e572e0eab459b45b914605ec")):
            self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
        events = draft_turns("fallback", FALLBACK)
        self.assertEqual([row.data for _, row in events if row.target == probe.READ], [FALLBACK.prior] * 2)
        self.assertEqual([row.payload for _, row in events if row.target == probe.WRITE],
                         [HISTORY_PATH + FALLBACK.record])
        # A font can arrive after the checkpoint. The slot must be the last
        # POST even when the conversation save is not the last HTTP request.
        names = (b"index.html", ASSET_NAME, FONT_NAME)
        events += browser_turn(5, b"GET /" + FONT_NAME, ("font", FONT_NAME))
        body, replies = health_program(events)
        self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode="fallback",
                                     session_names=names, corrupt=choose_slots(0, 1, 3, 4, 5, 2)), 1)
        for mode, clients in (("history-read", 3), ("checkpoint", 5)):
            body, replies = health_program(draft_turns(mode, FALLBACK))
            result = self.invoke([*body, op("LOAD_LOCAL", "record")], *replies, mode=mode,
                                 kind="text", corrupt=choose_slots(*range(clients)))
            self.assertEqual(result.encode(), FALLBACK.record)

    def test_fallback_requires_one_successful_replacement_after_the_checkpoint_read(self):
        events = draft_turns("fallback", FALLBACK)
        read_call, _ = events[-5]
        publish, write_reply = events[-4]
        send, _ = events[-3]

        def refused(prefix, *calls, mode="fallback"):
            body, replies = health_program(prefix)
            for call in calls:
                self.invoke([*body, *call], *replies, mode=mode, corrupt=choose_slots(*range(5)), failure=15)

        refused(events[:1], publish)
        for i, (_, row) in enumerate(events):
            if row.target == "net.send_some" and row.first in (PEER - 2, PEER - 3):
                refused(events[:i], read_call, publish)
        refused(events[1:-5], read_call)
        refused(events[:-5], publish, send)
        refused(events[:-4], send, read_call, history_write(), history_write(769, replace=True), user_write())
        refused(events[:-4], publish, mode="checkpoint")
        refused(events[:-3], publish, read_call)
        for bad in (replace(write_reply, value=0), replace(write_reply, value=0, status=3, data=b"unavailable")):
            body, replies = health_program(events[:-4])
            self.invoke([*body, *publish], *replies, bad, mode="fallback", corrupt=choose_slots(*range(5)), failure=15)

    def test_checkpoints_edits_and_replays_are_the_only_seven_level_message_modes(self):
        self.assertEqual(len(CHECKPOINT), 316)
        self.assertEqual(sha256(CHECKPOINT).hexdigest(), "912fc2e069e007523be7ad263010ba04f13c15e4ca69ec4eff53171d517eb231")

        def parse(name):
            return [op("PUSH_CONST_STR", key) for key in ("json_op", name, "relative")] + [
                op("PUSH_CONST", "0"), service("nildata.request", 4, "array<text>"),
                op("PUSH_CONST", "1"), op("GET_INDEX"), op("STRLEN")]

        for mode in (*CHECKPOINT_MODES, "history-edit", "history-replay"):
            self.assertEqual(self.invoke(parse("checkpoint"), mode=mode), len(CHECKPOINT))
            self.invoke(parse("deeper"), mode=mode, failure=15)
        for mode in (None, "session", "layout", "layout-reopen", "history-save", "history-read"):
            self.invoke(parse("checkpoint"), mode=mode, failure=15)

    def test_literal_search_counts_bytes_and_clamps_start_like_the_sdk(self):
        def find(needle, start):
            return [op("PUSH_CONST_STR", "framed"), op("PUSH_CONST_STR", needle), op("PUSH_CONST", str(start)),
                    service("text.index_of_literal_from", 3, "i64")]

        for needle, start, expected in (("nul", 0, 2), ("pi", 1, 3), ("pi", -10, 0),
                                        ("relative", 100, 5), ("pi", 5, -1),
                                        ("relative", -2**63, 0), ("relative", 2**63 - 1, 5), ("asset", 0, -1)):
            with self.subTest(needle=needle, start=start):
                self.assertEqual(self.invoke(find(needle, start), mode=None), expected)
        body = find("pi", 0)
        for index, bad in ((0, op("PUSH_CONST", "0")), (1, op("PUSH_CONST", "1")),
                           (2, op("PUSH_CONST_STR", "pi")), (3, service("text.index_of_literal_from", 2, "i64")),
                           (3, service("text.index_of_literal_from", 3, "text"))):
            self.invoke([*body[:index], bad, *body[index+1:]], mode=None, failure=15)
        self.invoke(body[1:], mode=None, failure=15)

    def test_literal_search_bounds_repeated_near_matches(self):
        def kilobytes(count):
            block = op("PUSH_CONST_STR", "large")
            return [block, *([block, op("STR_CONCAT")] * (count - 1))]

        # A two-byte suffix mismatches after every 8192-byte common prefix.
        # The shorter scan needs (8192 - 1) * (8192 + 1) comparisons.
        tail = [*kilobytes(8), op("PUSH_CONST_STR", "pi"), op("STR_CONCAT"), op("PUSH_CONST", "0"),
                service("text.index_of_literal_from", 3, "i64")]
        self.assertEqual(self.invoke([*kilobytes(16), *tail], mode=None), -1)
        self.invoke([*kilobytes(17), *tail], mode=None, failure=15)

    def test_signed_integer_to_string_requires_the_exact_source_type(self):
        for value in (0, 1, -1, -2**63, 2**63 - 1):
            body = [op("PUSH_CONST", str(value)), op("TO_STRING", "i64")]
            self.assertEqual(self.invoke(body, mode=None, kind="text"), str(value))
        for args in ((), ("u64",), ("text",), ("i64", "extra")):
            self.invoke([op("PUSH_CONST", "1"), op("TO_STRING", *args)], mode=None, failure=16)
        self.invoke([op("TO_STRING", "i64")], mode=None, failure=16)
        self.invoke([op("PUSH_CONST_STR", "pi"), op("TO_STRING", "i64")], mode=None, failure=14)

    def test_setup_runs_only_two_fixed_posts_and_reopens_in_read_mode(self):
        for save, mode in ((True, "setup-save"), (False, "setup-read")):
            body, replies = health_program(setup_turns(save))
            self.assertEqual(self.invoke([*body, op("PUSH_CONST", "1")], *replies, mode=mode,
                                         corrupt=choose_slots(*range(4))), 1)
            self.invoke([*body, *net_call("wait", 100)], *replies, mode=mode,
                        corrupt=choose_slots(*range(4)), failure=15)
            self.invoke(body, mode=mode, role="desktop", denied="startup requires server role")
            self.invoke(body, mode=mode, session_names=(b"index.html", ASSET_NAME, FONT_NAME),
                        denied="bad renderer session")
            index = browser_turn(0, b"GET /", ("index", b"index.html"))
            asset = browser_turn(1, b"GET /" + ASSET_NAME, ("asset", ASSET_NAME))
            skipped = index + browser_turn(1, bridge_post("user:get"))[:13]
            oversized = index + asset + browser_turn(2, bridge_post("user:get", 257))[:12]
            for events, slots in ((skipped, (0, 2)), (oversized, (0, 1))):
                script, answers = health_program(events)
                self.invoke(script, *answers, mode=mode, corrupt=choose_slots(*slots), failure=15)

    def test_setup_binds_read_and_write_to_the_matching_turn(self):
        for save, mode in ((True, "setup-save"), (False, "setup-read")):
            events = setup_turns(save)
            start = next(i for i, (_, row) in enumerate(events) if row.target == probe.WRITE or row.payload == b"user.json")
            for i, wrong in ((start, [write(True), index_read("state", "setup", 32768), versioned_read(),
                                      index_read("state", "user", 32768) if save else user_write()]),
                             (start + 1, [user_write(), index_read("state", "user", 32768)]),
                             (len(events) - 3, [user_write(), versioned_read(), owned_replace(), layout_create(1),
                                               net_call("send_some", PEER - 3, "oversize", 0)])):
                body, replies = health_program(events[:i])
                for call in wrong:
                    with self.subTest(mode=mode, index=i, call=call[-1]):
                        self.invoke([*body, *call], *replies, mode=mode, corrupt=choose_slots(*range(4)), failure=15)

    def test_setup_versioned_snapshot_retains_digest_revision_and_bytes(self):
        events = setup_turns(True)
        before, replies = health_program(events[:-5])
        tail, rest = health_program(events[-4:])
        snapshot = [*versioned_read(), op("UNWRAP_VARIANT", "1", VERSIONED_RESULT, VERSIONED), op("STORE_LOCAL", "s")]
        for field, value in (("content", len(SAVED_SETUP)), ("modified_ms", 1702222222222),
                             ("revision", REVISION.decode()), ("sha256", SETUP_DIGEST.decode())):
            get = [op("LOAD_LOCAL", "s"), op("GET_FIELD", field)]
            if field == "content":
                get.append(op("LEN"))
            result = self.invoke([*before, *snapshot, *tail, *get], *replies, events[-5][1], *rest,
                                 mode="setup-save", kind="text" if type(value) is str else "i64",
                                 corrupt=choose_slots(*range(4)))
            self.assertEqual(result, value)

    def test_setup_limits_file_bytes_separately_from_wire_metadata(self):
        events = setup_turns(True)
        write_at = next(i for i, (_, row) in enumerate(events) if row.target == probe.WRITE)
        for index in (write_at, -4):
            body, replies = health_program(events[:index])
            row = events[index][1]
            before = row.payload[:-len(BINARY)] if index == write_at else row.payload[:-1]
            for n in (0, 768, 769):
                call = ([user_write()[0], *array_bytes(n), *write(True)[3:]] if index == write_at
                        else owned_replace(size=n))
                if n == 768:
                    response = replace(row, payload=before + b"\xff" * n)
                    self.assertEqual(self.invoke([*body, *call, op("POP"), op("PUSH_CONST", "1")], *replies, response,
                                                 mode="setup-save", corrupt=choose_slots(*range(4))), 1)
                else:
                    self.invoke([*body, *call], *replies, mode="setup-save",
                                corrupt=choose_slots(*range(4)), failure=15)
        for index in (-6, -5):
            body, replies = health_program(events[:index])
            call, row = events[index]
            suffix = row.data[len(SAVED_SETUP):]
            data = b"x" * 768 + suffix
            self.assertEqual(self.invoke([*body, *call, op("POP"), op("PUSH_CONST", "1")], *replies,
                                         replace(row, data=data), mode="setup-save", corrupt=choose_slots(*range(4))), 1)
            self.invoke([*body, *call], *replies, replace(row, data=b"x" + data),
                        mode="setup-save", corrupt=choose_slots(*range(4)), failure=15)

    def test_setup_rejects_unbound_revision_and_malformed_replies(self):
        events = setup_turns(True)
        send = net_call("send_some", PEER - 3, "large", 0)
        for index, wrong in ((-6, [index_read("state", "setup", 32769), versioned_read(), owned_replace(), send]),
                             (-5, [versioned_read(32769), versioned_read(result=SNAPSHOT_RESULT), owned_replace(), send]),
                             (-4, [versioned_read(), owned_replace("revision"), owned_replace(revision="digest"),
                                   owned_replace(identity="host"), owned_replace(limit=32767), send])):
            body, replies = health_program(events[:index])
            for call in wrong:
                self.invoke([*body, *call], *replies, mode="setup-save", corrupt=choose_slots(*range(4)), failure=15)
            call, row = events[index]
            oversize = 65 if row.target == OWNED_REPLACE else 1025
            for data in (b"", row.data[:-1] + b"G", b"a" * oversize):
                self.invoke([*body, *call], *replies, replace(row, data=data), mode="setup-save",
                            corrupt=choose_slots(*range(4)), failure=15)
        for mode in ("layout", "layout-reopen", "layout-edit", *CHECKPOINT_MODES):
            self.invoke(versioned_read(), mode=mode, failure=15)
            self.invoke(owned_replace(), mode=mode, failure=15)

    def test_session_requires_index_then_sorted_unique_names_on_the_right_channel(self):
        body = [op("PUSH_CONST", "1")]
        for mode in ("session", "live", "lambda", "layout", "layout-reopen", *CHECKPOINT_MODES):
            self.invoke(body, mode=mode, role="desktop", denied="startup requires server role")
            self.invoke(body, mode=mode, asset_name=None, denied="bad Linux probe channel")
            for names in ((), (b"index.html",), (b"other.html", ASSET_NAME), (b"index.html",) + (ASSET_NAME,) * 20):
                self.invoke(body, mode=mode, session_names=names, denied="bad renderer session")
            for tail in ((ASSET_NAME, ASSET_NAME), (ASSET_NAME, b"assets/a-12345678.js"),
                         (b"assets/../a.js",), (b"assets/" + b"x" * 62,), (b"index.html",)):
                self.invoke(body, mode=mode, session_names=(b"index.html", *tail), denied="bad asset transfer")
            names = (b"index.html", *(f"assets/x-{i:08d}.js".encode() for i in range(19)))
            self.assertEqual(self.invoke(body, mode=mode, session_names=names), 1)

    def test_session_service_count_includes_non_network_operations(self):
        call = [op("INTEROP_CALL", "std_time", "now", "0", "i64"), op("POP")]
        replies = [Exchange("std_time.now", value=1)] * 1024
        for mode in ("session", "live", "lambda", "layout", "layout-reopen", "layout-edit",
                     "setup-save", "setup-read", *HISTORY_MODES):
            self.assertEqual(self.invoke(call * 1024 + [op("PUSH_CONST", "1")], *replies, mode=mode), 1)
            self.invoke(call * 1025, *replies, mode=mode, failure=15)

    def test_asset_requires_a_bound_name_and_an_exact_transfer_channel(self):
        self.invoke(index_read(name="asset"), mode="asset", role="desktop", denied="startup requires server role")
        self.invoke(index_read(name="asset"), mode="asset", asset_name=None, denied="bad Linux probe channel")
        for name in (b"", b"assets/", b"index.html", b"assets/../x.js", b"assets/a/b.js",
                     b"assets/a\\b.js", b"assets/" + b"x" * 62):
            with self.subTest(name=name):
                self.invoke(index_read(name="asset"), mode="asset", asset_name=name, denied="bad asset transfer")
        before, replies = health_program(health_turn()[:17])
        for name in (ASSET_NAME + b"x", ASSET_NAME[:-1], b"assets/main-XbCd_123.js"):
            with self.subTest(name=name):
                self.invoke([*before, *index_read(name="asset")], *replies, mode="asset", asset_name=name, failure=15)
        self.invoke([*before, *index_read(name="asset")], *replies, mode="index", failure=15)
        self.invoke([*before, *index_read()], *replies, mode="asset", failure=15)

    def test_asset_requires_one_bounded_snapshot_before_send(self):
        turn = health_turn()
        before, replies = health_program(turn[:17])
        read = index_read(name="asset")
        self.invoke(read, mode="asset", failure=15)
        for call in (index_read(root="root", name="asset"), index_read(name="asset", limit=2048),
                     index_read(name="asset", result=TEXT_RESULT), turn[17][0]):
            self.invoke([*before, *call], *replies, mode="asset", failure=15)
        good = asset_reply()
        self.invoke([*before, *read, op("POP"), *read], *replies, good, mode="asset", failure=15)
        for bad in (replace(good, value=0), replace(good, data=good.data[-64:]), replace(good, data=b"x" + good.data),
                    replace(good, data=good.data[:-1] + b"A"), replace(good, data=ASSET + b"g" * 64)):
            self.invoke([*before, *read], *replies, bad, mode="asset", failure=15)

    def test_index_requires_one_exact_snapshot_between_ready_drain_and_send(self):
        turn = health_turn()
        before, replies = health_program(turn[:17])
        self.invoke(index_read(), mode="index", role="desktop", denied="startup requires server role")
        early, pending = health_program(turn[:16])
        self.invoke([*early, *index_read()], *pending, mode="index", failure=15)
        for mode in ("health", "wide-health", "repeat"):
            with self.subTest(mode=mode):
                self.invoke([*before, *index_read()], *replies, mode=mode, failure=15)
                self.invoke([*before, *net_call("send_some", PEER, "oversize", 0)], *replies,
                            mode=mode, failure=15)
        for call in (index_read(root="root"), index_read(name="bare"), index_read(limit=2048),
                     index_read(result=TEXT_RESULT), turn[17][0]):
            self.invoke([*before, *call], *replies, mode="index", failure=15)
        read = [*before, *index_read(), op("POP")]
        self.invoke([*read, *index_read()], *replies, index_reply(), mode="index", failure=15)
        oversized = [op("PUSH_CONST", str(PEER)), op("PUSH_CONST_STR", "header"),
                     op("PUSH_CONST_STR", "large"), op("STR_CONCAT"), op("PUSH_CONST_STR", "oversize"),
                     op("STR_CONCAT"), op("PUSH_CONST", "0"), service("net.send_some", 3, INT_RESULT)]
        self.invoke([*read, *oversized], *replies, index_reply(), mode="index", failure=15)

    def test_index_refuses_invalid_snapshot_metadata_and_sizes(self):
        before, replies = health_program(health_turn()[:17])
        good = index_reply()
        for bad in (replace(good, value=good.value + 1), replace(good, status=3, value=0),
                    replace(good, data=good.data[-64:]), replace(good, data=b"x" + good.data),
                    replace(good, data=good.data[:-1] + b"A"), replace(good, data=INDEX + b"g" * 64)):
            self.invoke([*before, *index_read()], *replies, bad, mode="index", failure=15)

    def test_health_rejects_skipped_or_repeated_socket_steps(self):
        turn = health_turn()
        for index in range(len(turn)):
            before, replies = health_program(turn[:index])
            # The first request also checks that a wait cannot start a fresh turn.
            wrong = turn[index - 1][0] if index else net_call("wait", 100)
            with self.subTest(index=index):
                self.invoke([*before, *wrong], *replies, mode="health", failure=15)
                if index + 1 < len(turn):
                    self.invoke([*before, *turn[index + 1][0]], *replies, mode="health", failure=15)

    def test_health_rejects_unbound_tokens_and_invalid_operands_before_dispatch(self):
        turn = health_turn()
        for index, call in (
                (0, net_call("listen", "host", 34568, 512)), (0, net_call("listen", "host", 34567, 1)),
                (0, net_call("listen", "bare", 34567, 512)), (1, net_call("set_blocking", LISTENER, True)),
                (2, net_call("watch", LISTENER, True)), (3, net_call("wait", 99)),
                (5, net_call("accept", PEER)), (6, net_call("set_blocking", LISTENER, False)),
                (7, net_call("set_no_delay", PEER, 1)), (7, net_call("set_no_delay", PEER, False)),
                (8, net_call("peer_address", PEER)), (9, net_call("watch", PEER, 2)),
                (10, net_call("accept", PEER)), (12, net_call("wait", 101)),
                (14, net_call("receive", PEER, 65535)), (15, net_call("received", PEER, result=TEXT_RESULT)),
                (17, net_call("send_some", PEER, "large", 1)), (17, net_call("send_some", PEER, "relative", 0)),
                (17, net_call("send_some", PEER, "oversize", 0)),
                (18, net_call("unwatch", LISTENER)), (19, net_call("close", LISTENER))):
            with self.subTest(index=index):
                before, replies = health_program(turn[:index])
                self.invoke([*before, *call], *replies, mode="health", failure=15)

    def test_health_rejects_wrong_replies_at_each_socket_step(self):
        turn = health_turn()
        for index, change in (
                (0, dict(value=0)), (0, dict(value=1 << 60)), (1, dict(value=1)), (2, dict(value=2)),
                (3, dict(value=0)), (4, dict(value=LISTENER * 8 + 2)), (5, dict(value=LISTENER)),
                (5, dict(value=1 << 60)), (5, dict(value=-1)), (6, dict(value=1)), (7, dict(value=0)),
                (8, dict(data=b"127.0.0.1:0")), (8, dict(data=b"127.0.0.1:65536")), (8, dict(data=b"127.0.0.2:1")),
                (8, dict(value=1)), (9, dict(value=1)), (10, dict(value=PEER)), (11, dict(value=1)),
                (12, dict(value=2)), (13, dict(value=LISTENER * 8 + 1)), (14, dict(value=0)),
                (14, dict(value=129)), (15, dict(data=b"short")), (15, dict(value=1)),
                (16, dict(value=0, status=3, data=b"error")), (17, dict(value=1023)),
                (18, dict(value=0)), (19, dict(data=b"extra"))):
            with self.subTest(index=index, change=change):
                body, replies = health_program(turn[:index + 1])
                replies[-1] = replace(replies[-1], **change)
                self.invoke(body, *replies, mode="health", failure=15)

    def test_wall_clock_opcode_uses_the_timed_server_channel(self):
        for mode in ("timed", "loopback", "settings", "engine", "movie", "wide-health"):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke([op("TIME_NOW")], Exchange("std_time.now", value=123), mode=mode), 123)
        for mode in (None, "basic"):
            self.invoke([op("TIME_NOW")], mode=mode, failure=16)
        self.invoke([op("TIME_NOW")], mode="timed", role="desktop", failure=16)
        self.invoke([op("TIME_NOW", "extra")], mode="timed", failure=16)

    def test_extended_clocks_and_local_storage_do_not_change_earlier_probes(self):
        clock = op("INTEROP_CALL", "std_time", "monotonic_milliseconds", "0", "i64")
        for mode, count, limit in (*((mode, 1920, 288) for mode in HISTORY_MODES),
                                   ("setup-read", 1920, 288), ("setup-save", 1920, 288),
                                   ("layout-edit", 1920, 288), ("layout-reopen", 1920, 288), ("layout", 1920, 288),
                                    ("lambda", 1920, 288), ("live", 1920, 288), ("session", 1920, 288),
                                   ("asset", 192, 288),
                                   ("index", 192, 288), ("repeat", 192, 288),
                                   ("wide-health", 128, 288), ("wide-movie", 96, 288),
                                   ("health", 128, 256), ("movie", 96, 256), ("engine", 16, 192)):
            with self.subTest(mode=mode):
                self.assertGreaterEqual(self.invoke([clock, op("POP")] * (count - 1) + [clock],
                                                    mode=mode, clocks=count), 0)
                self.invoke([clock, op("POP")] * count + [clock], mode=mode, failure=15, clocks=count)
                body = [ins for i in range(limit) for ins in (op("PUSH_CONST", str(i)), op("STORE_LOCAL", str(i)))]
                self.assertEqual(self.invoke(body + [op("LOAD_LOCAL", str(limit - 1))], mode=mode), limit - 1)
                self.invoke(body + [op("PUSH_CONST", "0"), op("STORE_LOCAL", "extra")], mode=mode, failure=13)

    def test_typed_entries_survive_later_page_reuse(self):
        entries = [("folder", "directory", 0, -1234), ("café.bin", "file", 2**34 + 5, 1731000000111)]
        rows, data = probe.pack_directory(entries)
        # Retain the result while a second, empty listing reuses the wire buffer.
        read = [*listing(), op("STORE_LOCAL", "r"), *listing(), op("POP"),
                op("LOAD_LOCAL", "r"), op("UNWRAP_VARIANT", "1", RESULT, ARRAY)]
        for index, entry in enumerate(entries):
            for field, value in zip(("name", "kind", "size", "modified_ms"), entry, strict=True):
                with self.subTest(index=index, field=field):
                    body = [*read, op("PUSH_CONST", str(index)), op("GET_INDEX"), op("GET_FIELD", field)]
                    actual = self.invoke(body, directory_reply(len(rows), data), directory_reply(0, b""),
                                         kind="text" if isinstance(value, str) else "i64")
                    self.assertEqual(actual, value)

    def test_empty_array_and_error_variant(self):
        empty = directory_reply(0, b"")
        self.assertEqual(self.invoke([*listing(), op("UNWRAP_VARIANT", "1", RESULT, ARRAY), op("LEN")], empty), 0)
        self.assertIs(self.invoke([*listing(), op("IS_VARIANT", "Result::Ok", RESULT, ARRAY)], empty, kind="bool"), True)
        error = directory_reply(0, b"directory changed", 3)
        self.assertEqual(self.invoke([*listing(), op("UNWRAP_VARIANT", "1", RESULT, "text")], error,
                                     kind="text"), "directory changed")
        self.invoke([*listing(), op("UNWRAP_VARIANT", "1", RESULT, "array<text>")], empty, failure=14)

    def test_malformed_records_are_refused(self):
        _, valid = probe.pack_directory([("x", "file", 1, 2)])
        for count, payload in ((1, valid[:-1]), (1, valid + b"x"), (1, b"\x00" + valid[1:]),
                               (1, b"\x02" + valid[1:]), (1, b"\x01\x02" + valid[2:]),
                               (1, b"\x01\x01" + valid[2:]), (1, valid[:2] + b"\xff" * 8 + valid[10:]),
                               (-1, valid), (0, valid), (2, valid), (2**63 - 1, b"")):
            with self.subTest(count=count, payload=payload):
                self.invoke(listing(), directory_reply(count, payload), failure=15)

    def test_signature_and_mode_checked_before_dispatch(self):
        self.invoke(listing(arity="3"), failure=15)
        self.invoke(listing(result=TEXT_RESULT), failure=15)
        self.invoke(listing(), mode="startup", failure=15)

    def test_byte_result_preserves_nul_and_non_utf8(self):
        call = [op("PUSH_CONST", "16"), op("INTEROP_CALL", "intrinsic", "random.bytes", "1", TEXT_RESULT)]
        data = b"\x00\xff" + bytes(range(14))
        for index in (0, 1, 15):
            body = [*call, op("UNWRAP_VARIANT", "1", TEXT_RESULT, "text"), op("PUSH_CONST", str(index)),
                    op("INTEROP_CALL", "intrinsic", "text.byte_at", "2", "i64")]
            self.assertEqual(self.invoke(body, Exchange("random.bytes", first=16, data=data)), data[index])
        self.invoke(call, Exchange("random.bytes", first=16, data=data[:-1]), failure=15)
        self.invoke(call, mode="startup", failure=15)

    def test_settings_services_require_server_mode_and_exact_signature(self):
        path = op("PUSH_CONST_STR", "path")
        number = op("PUSH_CONST", "2")
        for target, arity, inputs, result in (
            (probe.WRITE, 3, write()[:-1], BOOL_RESULT),
            (probe.READ, 2, read()[:-1], BYTES_RESULT),
            (probe.REGULAR, 1, [path], BOOL_RESULT),
            (probe.HELD, 1, [number], BOOL_RESULT),
        ):
            with self.subTest(target=target):
                call = service(target, arity, result)
                self.invoke([*inputs, call], failure=15)  # A v5 catalog has no settings file grant.
                self.invoke([*inputs, call], mode="settings", role="desktop", denied="startup requires server role")
                for malformed in (service(target, 0, result), service(target, arity, TEXT_RESULT)):
                    self.invoke([*inputs, malformed], mode="settings", failure=15)
        # A numeric replace flag, an unconverted string, an array of i64,
        # and a boolean read limit are all invalid despite similar contents.
        args = write()
        for body in (
            [*args[:4], args[-1]],
            [*args[:2], *args[3:]],
            [path, number, op("NEW_ARRAY_LITERAL", "1", "i64"), *args[3:]],
            [number, *args[1:]],
            [path, op("PUSH_CONST", "1"), op("CAST", "bool"), read()[-1]],
            [number, service(probe.REGULAR, 1)],
            [path, service(probe.HELD, 1)],
        ):
            with self.subTest(target=body[-1]):
                self.invoke(body, mode="settings", failure=15)

    def test_settings_write_separates_path_bytes_and_replace(self):
        unwrap = op("UNWRAP_VARIANT", "1", BOOL_RESULT, "bool")
        for replace in (False, True):
            reply = Exchange(probe.WRITE, SETTINGS + BINARY, len(SETTINGS), int(replace), value=1)
            self.assertIs(self.invoke([*write(replace), unwrap], reply, mode="settings", kind="bool"), True)
        error = b"file.write_bytes_durable: destination already exists"
        reply = Exchange(probe.WRITE, SETTINGS + BINARY, len(SETTINGS), status=3, data=error)
        self.assertEqual(self.invoke([*write(), op("UNWRAP_VARIANT", "1", BOOL_RESULT, "text")],
                                     reply, mode="settings", kind="text"), error.decode())
        for size in (1024 - len(SETTINGS), 1025 - len(SETTINGS)):
            fill = [op("PUSH_CONST", str(size)), op("PUSH_CONST", "255"),
                    op("INTEROP_CALL", "intrinsic", "array.new_u8", "2", "array<u8>", "u8")]
            body = [write()[0], *fill, *write()[3:], unwrap]
            if size + len(SETTINGS) == 1024:
                ok = Exchange(probe.WRITE, SETTINGS + b"\xff" * size, len(SETTINGS), value=1)
                self.assertIs(self.invoke(body, ok, mode="settings", kind="bool"), True)
            else:
                self.invoke(body, mode="settings", failure=15)

    def test_settings_read_is_a_typed_copy_across_page_reuse(self):
        unwrap = op("UNWRAP_VARIANT", "1", BYTES_RESULT, "array<u8>")
        data = Exchange(probe.READ, SETTINGS, 262144, data=BINARY)
        regular = Exchange(probe.REGULAR, SETTINGS, value=1)
        # Inspect and check the lock before republishing the original array.
        # Both requests overwrite the shared controller page.
        body = [*read(), unwrap, op("STORE_LOCAL", "saved"), op("PUSH_CONST_STR", "path"),
                service(probe.REGULAR, 1), op("UNWRAP_VARIANT", "1", BOOL_RESULT, "bool"), op("POP"),
                op("PUSH_CONST", "42"), service(probe.HELD, 1),
                op("UNWRAP_VARIANT", "1", BOOL_RESULT, "bool"), op("POP"),
                op("PUSH_CONST_STR", "path"), op("LOAD_LOCAL", "saved"), *write(True)[3:],
                op("UNWRAP_VARIANT", "1", BOOL_RESULT, "bool")]
        written = Exchange(probe.WRITE, SETTINGS + BINARY, len(SETTINGS), 1, value=1)
        self.assertIs(self.invoke(body, data, regular, Exchange(probe.HELD, first=42, value=1),
                                  written, mode="settings", kind="bool"), True)
        for size in (0, 1024):
            reply = Exchange(probe.READ, SETTINGS, size, data=b"\xff" * size)
            self.assertEqual(self.invoke([*read(size), unwrap, op("LEN")], reply, mode="settings"), size)
        self.invoke([*read(), op("UNWRAP_VARIANT", "1", BYTES_RESULT, "array<i64>")],
                    data, mode="settings", failure=14)
        failed = Exchange(probe.READ, SETTINGS, 262144, data=b"unreadable", status=3)
        self.assertEqual(self.invoke([*read(), op("UNWRAP_VARIANT", "1", BYTES_RESULT, "text")],
                                     failed, mode="settings", kind="text"), "unreadable")

    def test_settings_reject_forged_replies(self):
        for reply in (
            Exchange(probe.READ, SETTINGS, 2, data=b"123"),
            Exchange(probe.READ, SETTINGS, 2, data=b"12", value=1),
            Exchange(probe.READ, SETTINGS, 2, status=3),
            Exchange(probe.READ, SETTINGS, 2, status=3, data=b"error", value=1),
            Exchange(probe.READ, SETTINGS, 2, status=4),
        ):
            with self.subTest(reply=reply):
                self.invoke(read(2), reply, mode="settings", failure=15)
        for flag, data in ((-1, b""), (2, b""), (1, b"x")):
            bad = Exchange(probe.WRITE, SETTINGS + BINARY, len(SETTINGS), value=flag, data=data)
            self.invoke(write(), bad, mode="settings", failure=15)
        # Mutate the header without writing beyond the 1024-byte reply buffer.
        for offset, value in ((4, 2), (8, 1), (12, 1025), (24, 1), (1192, 1)):
            with self.subTest(offset=offset):
                reply = Exchange(probe.READ, SETTINGS, 262144, data=BINARY)
                self.invoke(read(), reply, mode="settings", failure=15,
                            corrupt=lambda page: struct.pack_into("<I", page, offset, value))

    def test_startup_nonce_and_settings_checksum_use_exact_lowercase_hex(self):
        for mode in ("startup", "catalog", "settings"):
            with self.subTest(mode=mode):
                self.invoke(entropy(8), mode=mode, failure=15)
        checksum = [op("PUSH_CONST_STR", "binary"), service("text.to_bytes", 1, "i64"),
                    service("checksum.sha256_hex", 1, TEXT_RESULT)]
        for call, target, payload, first, valid in (
            (entropy(24), "random.hex", b"", 24, b"ab02" * 12),
            (checksum, "checksum.sha256_hex", BINARY, 0, sha256(BINARY).hexdigest().encode()),
        ):
            body = [*call, op("UNWRAP_VARIANT", "1", TEXT_RESULT, "text")]
            good = Exchange(target, payload, first, data=valid)
            self.assertEqual(self.invoke(body, good, mode="settings", kind="text"), valid.decode())
            self.invoke(body, Exchange(target, payload, first, value=1, data=valid), mode="settings", failure=15)
            for raw in (valid[:-1], valid + b"0", valid.upper(), b"z" + valid[1:], valid[:-1] + b"\x00"):
                with self.subTest(target=target, raw=raw):
                    self.invoke(body, Exchange(target, payload, first, data=raw), mode="settings", failure=15)

    def test_relay_only_exposes_the_two_virtual_environment_names(self):
        option = "nil::std::core::Option<text>"
        lookup = service("environment.get", 1, option)
        absent = op("IS_VARIANT", "Option::None", option, "void")
        for key, expected in (("runtime", "/runtime"), ("home", "/home")):
            body = [op("PUSH_CONST_STR", key), lookup]
            with self.subTest(key=key):
                for mode in ("relay", "relay-pattern", "engine"):
                    self.assertEqual(self.invoke([*body, op("UNWRAP_VARIANT", "1", option, "text")],
                                                 mode=mode, kind="text"), expected)
                for mode in ("loopback", "startup", "catalog", "settings"):
                    self.assertIs(self.invoke([*body, absent], mode=mode, kind="bool"), True)
                self.invoke(body, mode="relay", role="desktop", denied="startup requires server role")
        self.assertIs(self.invoke([op("PUSH_CONST_STR", "unmapped"), lookup, absent],
                                  mode="relay", kind="bool"), True)

    def test_engine_uses_fixed_search_path_and_disables_keyring_without_host_input(self):
        option = "nil::std::core::Option<text>"
        lookup = service("environment.get", 1, option)
        absent = op("IS_VARIANT", "Option::None", option, "void")
        for key, expected in (("keyring", "off"), ("search_path", "/usr/bin:/bin")):
            with self.subTest(key=key):
                body = [op("PUSH_CONST_STR", key), lookup]
                for mode in ("loopback", "startup", "catalog", "settings", "relay", "relay-pattern"):
                    self.assertIs(self.invoke([*body, absent], mode=mode, kind="bool"), True)
                for mode in ("engine", "movie", "health"):
                    self.assertEqual(self.invoke([*body, op("UNWRAP_VARIANT", "1", option, "text")],
                                                 mode=mode, kind="text"), expected)
                    self.invoke(body, mode=mode, role="desktop", denied="startup requires server role")
        for mode in ("engine", "movie", "health"):
            self.assertIs(self.invoke([op("PUSH_CONST_STR", "unmapped"), lookup, absent],
                                      mode=mode, kind="bool"), True)

    def test_movie_opens_conversion_without_advancing_older_probes(self):
        result = "nil::std::core::Result<f64,text>"
        types = (word(1) + text("Box") + word(0) * 2 + word(1) + text(result) + word(2)
                 + text("Ok") + text("f64") + text("Error") + text("text") + word(0))
        body = [op("PUSH_CONST_STR", "duration"), service("convert.try_to_f64", 1, result),
                op("UNWRAP_VARIANT", "1", result, "f64"), op("MATH_FLOOR"), op("CAST", "i64")]
        for mode in ("basic", "timed", "loopback", "startup", "catalog", "settings",
                     "relay", "relay-pattern", "engine"):
            with self.subTest(mode=mode):
                self.invoke(body, mode=mode, types=types, failure=15)
        for mode in (None, "movie", "health"):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(body, mode=mode, types=types), 30)
                self.invoke(body, mode=mode, failure=15)  # No Result schema.

    def test_server_call_limits(self):
        helper = function("helper", op("RET"))

        def calls(total):
            # The entry counts as one call. Loop so frame and opcode limits
            # remain independent of the number of calls under test.
            return [op("PUSH_CONST", str(total - 1)), op("STORE_LOCAL", "left"),
                    op("LABEL", "again"), op("CALL", "helper", "0"), op("LOAD_LOCAL", "left"),
                    op("PUSH_CONST", "1"), op("SUB", "i64"), op("STORE_LOCAL", "left"),
                    op("LOAD_LOCAL", "left"), op("JMP_IF", "again"), op("LOAD_LOCAL", "left")]

        for mode, limit in ((None, 4096), ("engine", 4096), ("movie", 8192), ("health", 8192),
                            ("wide-health", 8192), ("repeat", 10240), ("index", 10240), ("asset", 10240),
                            ("session", 51200), ("live", 51200), ("lambda", 51200), ("layout", 51200),
                            ("layout-reopen", 51200), ("layout-edit", 51200),
                            ("setup-save", 51200), ("setup-read", 51200),
                            *((mode, 51200) for mode in HISTORY_MODES)):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(calls(limit), mode=mode, helpers=(helper,)), 0)
                self.invoke(calls(limit + 1), mode=mode, helpers=(helper,), failure=12)

    def test_extended_server_instruction_budgets(self):
        def steps(total):
            # Three setup instructions, six per iteration, then LOAD_LOCAL
            # and the implicit RET. Jump targets skip the label itself.
            turns, padding = divmod(total - 5, 6)
            return [op("PUSH_CONST", str(turns)), op("STORE_LOCAL", "left"), op("LABEL", "loop"),
                    op("LOAD_LOCAL", "left"), op("PUSH_CONST", "1"), op("SUB", "i64"),
                    op("STORE_LOCAL", "left"), op("LOAD_LOCAL", "left"), op("JMP_IF", "loop"),
                    *([op("LABEL", "pad")] * padding), op("LOAD_LOCAL", "left")]

        for mode, limit in (("wide-health", 250000), ("repeat", 327680), ("index", 327680), ("asset", 327680),
                            ("session", 3276800), ("live", 3276800), ("lambda", 3276800), ("layout", 3276800),
                            ("layout-reopen", 3276800), ("layout-edit", 3276800),
                            ("setup-save", 3276800), ("setup-read", 3276800),
                            *((mode, 3276800) for mode in HISTORY_MODES)):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(steps(limit), mode=mode), 0)
                self.invoke(steps(limit + 1), mode=mode, failure=17)

    def test_only_renderer_probes_reserve_extra_cells(self):
        def array(size):
            return [op("PUSH_CONST", str(size)), op("PUSH_CONST", "0"),
                    op("INTEROP_CALL", "intrinsic", "array.new_u8", "2", "array<u8>", "u8"), op("LEN")]
        for mode, cells in (("repeat", 8192), ("index", 10240), ("asset", 10240),
                            ("session", 32768), ("live", 32768), ("lambda", 32768), ("layout", 32768),
                            ("layout-reopen", 32768), ("layout-edit", 32768),
                            ("setup-save", 32768), ("setup-read", 32768),
                            *((mode, 32768) for mode in HISTORY_MODES)):
            with self.subTest(mode=mode):
                # One aggregate header precedes the contiguous byte cells.
                self.assertEqual(self.invoke(array(cells - 1), mode=mode), cells - 1)
                self.invoke(array(cells), mode=mode, failure=15)

    def test_engine_paths_keep_literal_dots_and_empty_filenames(self):
        for key, parent, name in (
            ("relative", "", ""), ("bare", "", "beholdd"), ("slash", "/", ""),
            ("trailing", "bin", ""), ("literal", "a/.", ".."), ("mixed", "/srv/apps/../bin", "service"),
            ("dotfile", ".beholdd", "config.v2.yaml"), ("manifest", "/state/vendor/beholdd", "manifest.json"),
        ):
            for target, expected in (("path.dirname", parent), ("path.basename", name)):
                with self.subTest(key=key, target=target):
                    body = [op("PUSH_CONST_STR", key), service(target, 1, "i64")]
                    self.assertEqual(self.invoke(body, mode="engine", kind="text"), expected)
        for target in ("path.dirname", "path.basename"):
            self.invoke([op("PUSH_CONST", "42"), service(target, 1, "i64")], mode="engine", failure=15)
            self.invoke([op("PUSH_CONST_STR", "bare"), service(target, 1, "text")], mode="engine", failure=15)

    def test_engine_missing_manifest_returns_a_copied_sdk_error(self):
        error = b"file.read_regular_bytes: cannot open a no-follow regular file"
        failed = Exchange(probe.READ, MANIFEST, 65536, data=error, status=3)
        # A second call reuses the entire page before the result is unwrapped.
        body = [op("PUSH_CONST_STR", "manifest"), op("PUSH_CONST", "65536"), service(probe.READ, 2, BYTES_RESULT),
                op("PUSH_CONST_STR", "large"), service("file.exists", 1, "i64"), op("POP"),
                op("UNWRAP_VARIANT", "1", BYTES_RESULT, "text")]
        self.assertEqual(self.invoke(body, failed, Exchange("file.exists", b"x" * 1024),
                                     mode="engine", kind="text"), error.decode())

    def test_relay_draw_is_once_after_startup_and_independent_of_journal_bytes(self):
        first = Exchange("random.hex", first=24, data=b"a1" * 24)
        relay = Exchange("random.hex", first=8, data=b"0123456789abcdef")
        journal = Exchange("random.bytes", first=16, data=bytes(range(16)))
        start = [*entropy(24), op("POP")]
        body = [*start, op("PUSH_CONST", "16"), service("random.bytes", 1, TEXT_RESULT), op("POP"),
                *entropy(8), op("UNWRAP_VARIANT", "1", TEXT_RESULT, "text")]
        for mode in ("relay", "relay-pattern", "engine"):
            self.assertEqual(self.invoke(body, first, journal, relay, mode=mode, kind="text"), relay.data.decode())
            self.invoke([*body, op("POP"), *entropy(8)], first, journal, relay, mode=mode, failure=15)
        for mode in ("startup", "catalog", "settings"):
            with self.subTest(mode=mode):
                self.invoke([*start, *entropy(8)], first, mode=mode, failure=15)
        for size in (0, 7, 8, 9, 16, 23, 25):
            with self.subTest(first=size):
                self.invoke(entropy(size), mode="relay", failure=15)
        for size in (0, 7, 9, 16, 24):
            with self.subTest(second=size):
                self.invoke([*start, *entropy(size)], first, mode="relay", failure=15)
        for size in (8, 24):
            with self.subTest(third=size):
                self.invoke([*body, op("POP"), *entropy(size)], first, journal, relay, mode="relay", failure=15)

    def test_relay_accepts_only_sixteen_lowercase_hex_digits_or_an_error(self):
        first = Exchange("random.hex", first=24, data=b"0a" * 24)
        start = [*entropy(24), op("POP")]
        body = [*start, *entropy(8), op("UNWRAP_VARIANT", "1", TEXT_RESULT, "text")]
        valid = b"0123456789abcdef"
        for data in (b"", valid[:-1], valid + b"0", first.data, valid.upper(), valid[:-1] + b"g",
                     valid[:-1] + b"\x00", b"\xff" + valid[1:]):
            with self.subTest(data=data):
                reply = Exchange("random.hex", first=8, data=data)
                self.invoke(body, first, reply, mode="relay", kind="text", failure=15)
        self.invoke(body, first, Exchange("random.hex", first=8, data=valid, value=1), mode="relay", failure=15)
        error = Exchange("random.hex", first=8, status=3, data=b"entropy unavailable")
        self.assertEqual(self.invoke(body, first, error, mode="relay", kind="text"), error.data.decode())
        self.invoke([*body, op("POP"), *entropy(8)], first, error, mode="relay", failure=15)
        self.invoke([*start, *entropy(8)], Exchange("random.hex", first=24, status=3, data=error.data),
                    mode="relay", failure=15)

    def test_relay_preserves_the_settings_service_limit(self):
        call = [op("PUSH_CONST_STR", "path"), service("file.exists", 1, "i64")]
        body = (call + [op("POP")]) * 255 + call
        replies = [Exchange("file.exists", SETTINGS, value=1)] * 256
        for mode in ("settings", "relay", "relay-pattern", "engine"):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(body, *replies, mode=mode), 1)
                self.invoke([*body, op("POP"), *call], *replies, mode=mode, failure=15)

    def test_search_requires_a_pattern_adapter_and_exact_abi(self):
        body = search()
        for mode in ("settings", "relay"):
            self.invoke(body, mode=mode, failure=15)
        self.invoke(body, mode="relay-pattern", role="desktop", denied="startup requires server role")
        for bad in ([body[2], *body[1:]], [body[0], body[2], *body[2:]], [*body[:2], body[0], *body[3:]],
                    [*body[:4], body[-1]], [*body[:-1], service("regex.search", 4, "i64")],
                    [*body[:-1], service("regex.search", 3, "array<i64>")],
                    [body[0], op("PUSH_CONST_STR", "large"), *body[2:]]):
            self.invoke(bad, mode="relay-pattern", failure=15)

    def test_search_copies_signed_capture_pairs_before_page_reuse(self):
        words = (1, 0, 1, -1, -1)
        reply = Exchange("regex.search", b"(a)?bb", 5, third=1, data=struct.pack("<5q", *words))
        moved = Exchange("regex.search", b"(a)?bb", 5, -1, data=struct.pack("<q", 3))
        body = [*search(full=True), op("STORE_LOCAL", "saved"), *search(-1), op("POP"),
                op("LOAD_LOCAL", "saved")]
        for i, expected in enumerate(words):
            read = [*body, op("PUSH_CONST", str(i)), op("GET_INDEX")]
            self.assertEqual(self.invoke(read, reply, moved, mode="relay-pattern"), expected)
        for code in (0, 2, 3, 4, 5):
            result = Exchange("regex.search", b"(a)?bb", 5, data=struct.pack("<q", code))
            self.assertEqual(self.invoke([*search(), op("PUSH_CONST", "0"), op("GET_INDEX")],
                                         result, mode="relay-pattern"), code)

    def test_search_fits_maximal_reply_with_live_caller_operands(self):
        # Group zero and 62 captures fit in 127 words. The caller's two
        # live integers leave room for only 126 temporary stack slots.
        words = (1, 0, 1) + (0, 0) * 62
        reply = Exchange("regex.search", b"()" * 62 + b"bb", 125, third=1, data=struct.pack("<127q", *words))
        body = [op("PUSH_CONST", "2"), op("PUSH_CONST", "3"), op("PUSH_CONST_STR", "captures"),
                *search(full=True)[1:], op("LEN"), op("ADD"), op("ADD")]
        self.assertEqual(self.invoke(body, reply, mode="relay-pattern"), 132)

    def test_search_refuses_malformed_status_and_spans(self):
        for words in ((), (-1,), (6,), (1,), (0, 0, 0), (1, 0), (1, -1, -1), (1, 0, 2),
                      (1, 2, 0), (1, 0, 1, -1, 0), (1, 0, 1, 0, -1), (1, 0, 1, 2**63 - 1, 1)):
            with self.subTest(words=words):
                reply = Exchange("regex.search", b"(a)?bb", 5, data=struct.pack(f"<{len(words)}q", *words))
                self.invoke(search(), reply, mode="relay-pattern", failure=15)
        for value, status, data in ((1, 2, bytes(8)), (0, 3, bytes(8)), (0, 2, bytes(9))):
            reply = Exchange("regex.search", b"(a)?bb", 5, value=value, status=status, data=data)
            self.invoke(search(), reply, mode="relay-pattern", failure=15)
