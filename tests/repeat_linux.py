# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Observe sequential HTTP requests on a single isolated Linux listener per launch."""

from email.utils import formatdate
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time


HOST = "127.0.0.1"
BODY = b"antimatter-next"
INDEX_LIMIT = 2048
ASSET_LIMIT = 2 * 1024 * 1024
INDEX_MTIME_NS = 1_700_000_000_000_000_000
SURFACE_BODIES = {
    "surface:get": b'{"ok":true,"result":"lambda"}',
    "surface:open-layout": b'{"ok":true,"result":{"version":0,"values":{}}}',
}
SURFACE_FILES = ["/state/desktop-surface.json", "/state/lambda-layout.json"]
COMMIT = "surface:commit-layout"
COMMITTED = b'{"ok":true,"result":1}'
OPEN_LAYOUT = "surface:open-layout"
EDITED = b'{"ok":true,"result":2}'
CONFLICT = b'{"ok":true,"result":null}'
COMPLETION = {"setup_save": ["user:set", "setup:complete"], "setup_read": ["user:get", "setup:get"]}


HISTORY = {"history_save": ["conversations:load", "conversations:save"], "history_read": ["conversations:load"]}
HISTORY_PHASES = {"history_save": HISTORY["history_save"], "history_edit": ["conversations:save"] * 2,
                  "history_read": HISTORY["history_read"]}
DRAFT_PHASES = {"history_save": HISTORY["history_save"], "history_edit": HISTORY_PHASES["history_edit"],
                "history_draft": ["conversations:save", "conversations:load"], "history_read": HISTORY["history_read"]}
CLEAR_PHASES = {"history_save": HISTORY["history_save"], "history_edit": HISTORY_PHASES["history_edit"],
                "history_draft": DRAFT_PHASES["history_draft"], "history_clear": ["conversations:save"] * 2,
                "history_read": HISTORY["history_read"]}
STALE_PHASES = {key: value for key, value in CLEAR_PHASES.items() if key != "history_read"}
STALE_PHASES.update(history_stale=DRAFT_PHASES["history_draft"], history_read=HISTORY["history_read"])
BOOKMARK_PHASES = {"history_bookmark" if k == "history_clear" else k: v for k, v in STALE_PHASES.items()}
UNPIN_PHASES = {key: value for key, value in DRAFT_PHASES.items() if key != "history_read"}
UNPIN_PHASES.update(history_bookmark=DRAFT_PHASES["history_draft"], history_unpin=["conversations:save"] * 2,
                    history_stale=STALE_PHASES["history_stale"], history_read=HISTORY["history_read"])
REVISIONS_PHASES = {key: value for key, value in DRAFT_PHASES.items() if key != "history_read"}
REVISIONS_PHASES.update(history_newer=["conversations:save"] * 2, history_stale=STALE_PHASES["history_stale"],
                        history_fresh=DRAFT_PHASES["history_draft"], history_read=HISTORY["history_read"])
RENAME_PHASES = {key: value for key, value in REVISIONS_PHASES.items() if key != "history_read"}
RENAME_PHASES.update(history_rename=REVISIONS_PHASES["history_fresh"], history_read=HISTORY["history_read"])
STALE_RENAME_PHASES = {key: value for key, value in RENAME_PHASES.items() if key != "history_read"}
STALE_RENAME_PHASES.update(history_rename_replay=RENAME_PHASES["history_rename"], history_read=HISTORY["history_read"])
HISTORY_THREAD = dict(id="desk-1", title="A2E notebook", messages=[], createdAt=1700000000000, pinnedAt=1700000000001)
HISTORY_PATCH = dict(revision=0, threads=[HISTORY_THREAD], activeThreadId="desk-1", pinned=[], drafts={})
EMPTY_HISTORY = dict(version=1, revision=0, threads=[], activeThreadId=None, pinned=[], drafts={})
SAVED_HISTORY = dict(HISTORY_PATCH, version=1, revision=1, threads=[dict(HISTORY_THREAD, revision=1)])
MESSAGE = dict(id="note-1", role="user", content="Keep this note after restart.")
STALE_CONTENT = "Replace this with a stale note."
EDITED_HISTORY = dict(SAVED_HISTORY, revision=2, threads=[dict(HISTORY_THREAD, messages=[MESSAGE], revision=2)])
CHECKPOINT = "conversations:save"
# The real renderer submits the existing thread in stored key order and asks for a compact receipt.
CHECKPOINT_PAYLOAD = (b'{"channel":"conversations:save","args":[{"revision":2,"threads":[{"createdAt":1700000000000,'
                      b'"id":"desk-1","messages":[{"content":"Keep this note after restart.","id":"note-1","role":"user"}],'
                      b'"pinnedAt":1700000000001,"revision":2,"title":"A2E notebook"}],"activeThreadId":"desk-1",'
                      b'"pinned":[],"drafts":{}},"receipt"]}')
CHECKPOINT_REPLY = (b'{"ok":true,"result":{"revision":2,"threads":[{"id":"desk-1","revision":2,'
                    b'"title":"A2E notebook"}]}}')


DRAFT = dict(text="Keep this draft.", attachments=[])
DRAFT_HISTORY = dict(EDITED_HISTORY, revision=3, drafts={"desk-1": DRAFT})
DRAFT_PAYLOAD = json.dumps(dict(channel=CHECKPOINT, args=[
    dict(revision=2, threads=EDITED_HISTORY["threads"], activeThreadId="desk-1", pinned=[], drafts=DRAFT_HISTORY["drafts"]),
    "receipt"]), separators=(",", ":")).encode()
DRAFT_REPLY = (b'{"ok":true,"result":{"revision":3,"threads":[{"id":"desk-1","revision":2,'
               b'"title":"A2E notebook"}]}}')
DRAFT_CHECKPOINT_PAYLOAD = json.dumps(dict(channel=CHECKPOINT, args=[
    dict(json.loads(CHECKPOINT_PAYLOAD)["args"][0], revision=3, drafts=DRAFT_HISTORY["drafts"]),
    "receipt"]), separators=(",", ":")).encode()


CLEARED_HISTORY = dict(EDITED_HISTORY, revision=4)
CLEAR_REPLY = (b'{"ok":true,"result":{"revision":4,"threads":[{"id":"desk-1","revision":2,'
               b'"title":"A2E notebook"}]}}')


def _empty_draft_payload(revision):
    stored = json.loads(CHECKPOINT_PAYLOAD)["args"][0]
    return json.dumps(dict(channel=CHECKPOINT, args=[dict(stored, revision=revision), "receipt"]),
                      separators=(",", ":")).encode()


CLEAR_PAYLOAD = _empty_draft_payload(3)
CLEAR_CHECKPOINT_PAYLOAD = _empty_draft_payload(4)

# Known bug in the reference application: saving the old revision 3 WebView payload
# after revision 4 has cleared the draft restores it at revision 5.
STALE_HISTORY = dict(DRAFT_HISTORY, revision=5)
STALE_PAYLOAD = DRAFT_CHECKPOINT_PAYLOAD
STALE_REPLY = (b'{"ok":true,"result":{"revision":5,"threads":[{"id":"desk-1","revision":2,'
               b'"title":"A2E notebook"}]}}')
STALE_CHECKPOINT_PAYLOAD = json.dumps(dict(channel=CHECKPOINT, args=[
    dict(json.loads(STALE_PAYLOAD)["args"][0], revision=5), "receipt"]), separators=(",", ":")).encode()


# The initial save carries the new bookmark in the composer's field order.
# After reload its keys are in storage order, while the draft remains in composer order.
BOOKMARK = dict(id="pin-note-1", threadId="desk-1", messageId="note-1", createdAt=1700000000002,
                snippet=MESSAGE["content"], sourceName="Ada")
BOOKMARK_HISTORY = dict(DRAFT_HISTORY, revision=4, pinned=[BOOKMARK])


def _bookmark_payload(revision):
    patch = json.loads(DRAFT_CHECKPOINT_PAYLOAD)["args"][0]
    pin = BOOKMARK if revision == 3 else dict(sorted(BOOKMARK.items()))
    return json.dumps(dict(channel=CHECKPOINT, args=[dict(patch, revision=revision, pinned=[pin]), "receipt"]),
                      separators=(",", ":")).encode()


BOOKMARK_PAYLOAD = _bookmark_payload(3)
BOOKMARK_CHECKPOINT_PAYLOAD = _bookmark_payload(4)

# Removing the pin at revision 4 leaves the same revision 5 draft bytes as
# the v27 control, but it takes a different edit and two read-only replays.
UNPIN_PAYLOAD = json.dumps(dict(channel=CHECKPOINT, args=[
    dict(json.loads(BOOKMARK_CHECKPOINT_PAYLOAD)["args"][0], pinned=[]), "receipt"]),
    separators=(",", ":")).encode()
UNPIN_HISTORY = dict(BOOKMARK_HISTORY, revision=5, pinned=[])
UNPIN_REPLY = STALE_REPLY
UNPIN_CHECKPOINT_PAYLOAD = STALE_CHECKPOINT_PAYLOAD


# Both edits update only the unsent text. Replaying revision 3 in between
# must retain the newer text until an edit based on revision 4 succeeds.
NEWER_HISTORY = dict(DRAFT_HISTORY, revision=4, drafts={"desk-1": dict(DRAFT, text="This is a newer unsent message.")})
FRESH_HISTORY = dict(DRAFT_HISTORY, revision=5, drafts={"desk-1": dict(DRAFT, text="Fresh edit after restart.")})
# Preserve both representations of é. JSON.stringify emits the Unicode
# characters as UTF-8 and escapes the newline, quotes and backslash.
MULTILINE_TEXT = 'Café 東京 📝\nSave "cafe\u0301" in C:\\notes'
MULTILINE_HISTORY = dict(FRESH_HISTORY, drafts={"desk-1": dict(DRAFT, text=MULTILINE_TEXT)})


def _revision_payload(history, *, checkpoint=False, ensure_ascii=False):
    patch = json.loads(DRAFT_CHECKPOINT_PAYLOAD)["args"][0]
    patch.update(revision=history["revision"] if checkpoint else history["revision"] - 1, drafts=history["drafts"])
    return json.dumps(dict(channel=CHECKPOINT, args=[patch, "receipt"]), ensure_ascii=ensure_ascii,
                      separators=(",", ":")).encode()


NEWER_PAYLOAD = _revision_payload(NEWER_HISTORY)
FRESH_PAYLOAD = _revision_payload(FRESH_HISTORY)
NEWER_CHECKPOINT_PAYLOAD = _revision_payload(NEWER_HISTORY, checkpoint=True)
FRESH_CHECKPOINT_PAYLOAD = _revision_payload(FRESH_HISTORY, checkpoint=True)
MULTILINE_PAYLOAD = _revision_payload(MULTILINE_HISTORY)
# Only the scripted edit uses ASCII escapes. The WebView still posts raw UTF-8.
UNICODE_ESCAPES_PAYLOAD = _revision_payload(MULTILINE_HISTORY, ensure_ascii=True)
MULTILINE_CHECKPOINT_PAYLOAD = _revision_payload(MULTILINE_HISTORY, checkpoint=True)

# A title edit advances both the store and the thread. The existing
# message, pin timestamp and unsent draft must survive the replacement.
RENAME_TITLE = "Café 東京 📝"
RENAMED_HISTORY = dict(MULTILINE_HISTORY, revision=6,
                       threads=[dict(MULTILINE_HISTORY["threads"][0], revision=3, title=RENAME_TITLE)])
RENAME_REPLY = json.dumps(dict(ok=True, result=dict(revision=6, threads=[
    dict(id="desk-1", revision=3, title=RENAME_TITLE)])), ensure_ascii=False, separators=(",", ":")).encode()


def _rename_payload(*, checkpoint=False):
    request = json.loads(MULTILINE_CHECKPOINT_PAYLOAD)
    patch = request["args"][0]
    patch["threads"][0]["title"] = RENAME_TITLE
    if checkpoint:
        patch["revision"] = RENAMED_HISTORY["revision"]
        patch["threads"][0]["revision"] = RENAMED_HISTORY["threads"][0]["revision"]
    return json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode()


RENAME_PAYLOAD = _rename_payload()
RENAME_CHECKPOINT_PAYLOAD = _rename_payload(checkpoint=True)


# A new thread selects desk-2 and moves the existing thread to second place.
# Delayed snapshots must preserve both the selection and the stored order.
SELECTION_THREAD = dict(id="desk-2", title="Second notebook",
                        messages=[dict(content="A second note.", id="note-2", role="user")],
                        createdAt=1700000000002, revision=0)
SELECTED_HISTORY = dict(RENAMED_HISTORY, revision=7, activeThreadId="desk-2",
                        threads=[dict(SELECTION_THREAD, revision=1), *RENAMED_HISTORY["threads"]])
# The compact receipt omits messages. Check the full load and checkpoint
# to distinguish an empty chat from one that already contains a note.
EMPTY_SELECTED_HISTORY = dict(SELECTED_HISTORY, threads=[
    dict(SELECTION_THREAD, revision=1, messages=[]), *RENAMED_HISTORY["threads"]])
# A missing selection is a saved value. Only the browser chooses a default,
# and that one choice advances the store without editing either thread.
FALLBACK_PENDING_HISTORY = dict(SELECTED_HISTORY, activeThreadId=None)
FALLBACK_HISTORY = dict(SELECTED_HISTORY, revision=8)
# A current selection-only save can activate the second stored row without
# changing the row order. A delayed full checkpoint still selects desk-2.
SWITCH_HISTORY = dict(SELECTED_HISTORY, revision=8, activeThreadId="desk-1")


def _selection_reply(history):
    rows = [dict(id=t["id"], revision=t["revision"], title=t["title"]) for t in history["threads"]]
    return json.dumps(dict(ok=True, result=dict(revision=history["revision"], threads=rows)),
                      ensure_ascii=False, separators=(",", ":")).encode()


SELECTION_REPLY = _selection_reply(SELECTED_HISTORY)
FALLBACK_REPLY = _selection_reply(FALLBACK_HISTORY)
SWITCH_REPLY = _selection_reply(SWITCH_HISTORY)


def _selection_save(patch):
    return json.dumps(dict(channel=CHECKPOINT, args=[patch, "receipt"]),
                      ensure_ascii=False, separators=(",", ":")).encode()


def _selection_payloads(history):
    create = json.loads(RENAME_CHECKPOINT_PAYLOAD)["args"][0]
    create["threads"].insert(0, dict(history["threads"][0], revision=0))
    create["activeThreadId"] = history["activeThreadId"]
    omitted = json.loads(MULTILINE_CHECKPOINT_PAYLOAD)["args"][0]
    del omitted["activeThreadId"]
    # Reloaded threads and the inactive thread's draft retain the stored key order.
    stored = json.loads(json.dumps(history, sort_keys=True))
    final = dict(create, revision=7, threads=stored["threads"], drafts=stored["drafts"],
                 activeThreadId=stored["threads"][0]["id"])
    return {
        "history_select": _selection_save(create),
        "history_selection_replay": MULTILINE_CHECKPOINT_PAYLOAD,
        "history_selection_omitted": _selection_save(omitted),
        "history_selection_only": _selection_save(dict(revision=5, activeThreadId="desk-1")),
        "history_selection_ordered": _selection_save(
            dict(revision=5, threads=stored["threads"], activeThreadId="desk-1")),
    }, _selection_save(final)


SELECTION_PAYLOADS, SELECTION_CHECKPOINT_PAYLOAD = _selection_payloads(SELECTED_HISTORY)
EMPTY_SELECTION_PAYLOADS, EMPTY_SELECTION_CHECKPOINT_PAYLOAD = _selection_payloads(EMPTY_SELECTED_HISTORY)
FALLBACK_PAYLOADS, FALLBACK_CHECKPOINT_PAYLOAD = _selection_payloads(FALLBACK_PENDING_HISTORY)
SWITCH_PAYLOADS = {
    "history_switch": _selection_save(dict(revision=7, activeThreadId="desk-1")),
    "history_switch_replay": SELECTION_CHECKPOINT_PAYLOAD,
}
# The renderer overlays the active draft in composer order (text, attachments).
SWITCH_CHECKPOINT_PAYLOAD = _selection_save(dict(
    json.loads(SELECTION_CHECKPOINT_PAYLOAD)["args"][0], revision=8, activeThreadId="desk-1",
    drafts=SWITCH_HISTORY["drafts"]))
STALE_SELECTION_PHASES = {k: v for k, v in STALE_RENAME_PHASES.items() if k != "history_read"}
STALE_SELECTION_PHASES.update({phase: RENAME_PHASES["history_rename"] for phase in SELECTION_PAYLOADS})
STALE_SELECTION_PHASES["history_read"] = HISTORY["history_read"]
FALLBACK_PHASES = dict(STALE_SELECTION_PHASES, history_fallback_read=HISTORY["history_read"])
SWITCH_PHASES = {k: v for k, v in STALE_SELECTION_PHASES.items() if k != "history_read"}
SWITCH_PHASES.update({phase: DRAFT_PHASES["history_draft"] for phase in SWITCH_PAYLOADS})
SWITCH_PHASES["history_read"] = HISTORY["history_read"]
SELECTION_WORKERS = {phase: "--revisions-selection-" + phase.removeprefix("history_selection_") + "-worker"
                     for phase in SELECTION_PAYLOADS if phase != "history_select"}
SELECTION_WORKERS["history_select"] = "--revisions-selection-create-worker"
EMPTY_SELECTION_WORKERS = {phase: mode.replace("-selection-", "-empty-selection-")
                           for phase, mode in SELECTION_WORKERS.items()}
FALLBACK_WORKERS = {phase: mode.replace("-selection-", "-selection-fallback-")
                    for phase, mode in SELECTION_WORKERS.items()}
SWITCH_WORKERS = {"history_switch": "--revisions-selection-switch-save-worker",
                  "history_switch_replay": "--revisions-selection-switch-replay-worker"}


def history_value(*, edited=False, draft=False, cleared=False, stale_draft=False, message_bookmark=False,
                  remove_bookmark=False, newer_draft=False, draft_revisions=False, multiline_draft=False,
                  thread_rename=False, stale_rename=False, stale_selection=False, empty_selection=False,
                  selection_fallback=False, fallback_applied=False, selection_switch=False):
    if selection_switch:
        return SWITCH_HISTORY
    if selection_fallback:
        return FALLBACK_HISTORY if fallback_applied else FALLBACK_PENDING_HISTORY
    if empty_selection:
        return EMPTY_SELECTED_HISTORY
    if stale_selection:
        return SELECTED_HISTORY
    if newer_draft:
        return NEWER_HISTORY
    if thread_rename or stale_rename:
        return RENAMED_HISTORY
    if multiline_draft:
        return MULTILINE_HISTORY
    if draft_revisions:
        return FRESH_HISTORY
    if remove_bookmark:
        return UNPIN_HISTORY
    if message_bookmark:
        return BOOKMARK_HISTORY
    if stale_draft:
        return STALE_HISTORY
    if cleared:
        return CLEARED_HISTORY
    return DRAFT_HISTORY if draft else EDITED_HISTORY if edited else SAVED_HISTORY


def compact_reply(*, draft=False, cleared=False, stale_draft=False, message_bookmark=False, remove_bookmark=False,
                  newer_draft=False, draft_revisions=False, multiline_draft=False, thread_rename=False,
                  stale_rename=False, stale_selection=False, empty_selection=False, selection_fallback=False,
                  fallback_applied=False, selection_switch=False):
    if selection_switch:
        return SWITCH_REPLY
    if selection_fallback:
        return FALLBACK_REPLY if fallback_applied else SELECTION_REPLY
    if stale_selection or empty_selection:
        return SELECTION_REPLY
    if newer_draft:
        return CLEAR_REPLY
    if thread_rename or stale_rename:
        return RENAME_REPLY
    if draft_revisions or multiline_draft or remove_bookmark:
        return UNPIN_REPLY
    if message_bookmark:
        return CLEAR_REPLY
    if stale_draft:
        return STALE_REPLY
    return CLEAR_REPLY if cleared else DRAFT_REPLY if draft else CHECKPOINT_REPLY


def checkpoint_payload(*, draft=False, cleared=False, stale_draft=False, message_bookmark=False, remove_bookmark=False,
                       newer_draft=False, draft_revisions=False, multiline_draft=False, thread_rename=False,
                       stale_rename=False, stale_selection=False, empty_selection=False, selection_fallback=False,
                       selection_switch=False):
    if selection_switch:
        return SWITCH_CHECKPOINT_PAYLOAD
    if selection_fallback:
        return FALLBACK_CHECKPOINT_PAYLOAD
    if empty_selection:
        return EMPTY_SELECTION_CHECKPOINT_PAYLOAD
    if stale_selection:
        return SELECTION_CHECKPOINT_PAYLOAD
    if newer_draft:
        return NEWER_CHECKPOINT_PAYLOAD
    if thread_rename or stale_rename:
        return RENAME_CHECKPOINT_PAYLOAD
    if multiline_draft:
        return MULTILINE_CHECKPOINT_PAYLOAD
    if draft_revisions:
        return FRESH_CHECKPOINT_PAYLOAD
    if remove_bookmark:
        return UNPIN_CHECKPOINT_PAYLOAD
    if message_bookmark:
        return BOOKMARK_CHECKPOINT_PAYLOAD
    if stale_draft:
        return STALE_CHECKPOINT_PAYLOAD
    if cleared:
        return CLEAR_CHECKPOINT_PAYLOAD
    return DRAFT_CHECKPOINT_PAYLOAD if draft else CHECKPOINT_PAYLOAD


def message_patch(*, stale=False):
    message = dict(MESSAGE, content=STALE_CONTENT) if stale else MESSAGE
    return dict(revision=1, threads=[dict(HISTORY_THREAD, messages=[message], revision=1)])


def preference_bytes(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    # NIL writes LF as a lowercase Unicode escape. Consume whole escape
    # pairs so the escaped backslash in C:\\notes stays a literal backslash.
    return re.sub(rb"\\.", lambda m: rb"\u000a" if m[0] == rb"\n" else m[0], data)


def preference_body(value):
    return b'{"ok":true,"result":' + preference_bytes(value) + b'}'


def _preference(root, kind):
    path = root / "state" / (kind + ".json")
    if path.lstat().st_mode != (stat.S_IFREG | 0o600):
        raise ValueError("Expected a private Linux preference")
    info = _snapshot(path)
    data = info[-1]
    if not 0 < len(data) <= 768:
        raise ValueError("Unexpected Linux preference length")
    value = json.loads(data.decode())
    if type(value) is not dict or data != preference_bytes(value) + (b"\n" if kind == "setup" else b""):
        raise ValueError("Unexpected Linux preference encoding")
    return dict(bytes=len(data), sha256=sha256(data).hexdigest(), modified_ms=info[3] // 1_000_000,
                mode=0o600, value=value)


def _history(root, **state):
    path = root / "state/conversations.json"
    info = path.lstat()
    if (info.st_mode != (stat.S_IFREG | 0o600) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or not 0 < info.st_size <= 768):
        raise ValueError("Expected one private Linux conversation file")
    data = path.read_bytes()
    if data != preference_bytes(history_value(**state)):
        raise ValueError("Wrong Linux conversation bytes")
    return dict(bytes=len(data), sha256=sha256(data).hexdigest(), mode=0o600,
                modified_ms=info.st_mtime_ns // 1_000_000, value=json.loads(data))


def _history_locks(root, pid):
    """Observe both locks owned by the Linux server without taking either one."""
    rows = [row.split()[1:] for row in Path("/proc/locks").read_text().splitlines()]
    identities = []
    for name in (".server.lock", "dimension-settings/settings.lock"):
        info = (root / "state" / name).lstat()
        if (info.st_mode != (stat.S_IFREG | 0o600) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_size):
            raise ValueError("Expected a private Linux lock file")
        key = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
        if ["FLOCK", "ADVISORY", "WRITE", str(pid), key, "0", "EOF"] not in rows:
            raise ValueError(f"Linux conversation operation outside {name}")
        identities.append((info.st_dev, info.st_ino))
    return identities


def _history_exchange(root, port, channel, pid, *, fresh=False, edited=False, stale=False, draft=False,
                      cleared=False, stale_draft=False, message_bookmark=False, remove_bookmark=False,
                      newer_draft=False, draft_revisions=False, multiline_draft=False, thread_rename=False,
                      stale_selection=False, empty_selection=False, selection_fallback=False, fallback_applied=False,
                      selection_switch=False):
    writing = channel == "conversations:save"
    state = dict(draft=draft, cleared=cleared, stale_draft=stale_draft, message_bookmark=message_bookmark,
                 remove_bookmark=remove_bookmark, newer_draft=newer_draft, draft_revisions=draft_revisions,
                 multiline_draft=multiline_draft, thread_rename=thread_rename, stale_selection=stale_selection,
                 empty_selection=empty_selection, selection_fallback=selection_fallback,
                 fallback_applied=fallback_applied, selection_switch=selection_switch)
    if (channel not in HISTORY["history_save"] or (fresh and (writing or edited))
            or (stale and not (writing and edited)) or (any(state.values()) and (writing or fresh))):
        raise ValueError("Unexpected conversation operation")
    locked = _history_locks(root, pid)
    path = root / "state/conversations.json"
    if fresh or (writing and not edited):
        if os.path.lexists(path):
            raise ValueError("Unexpected Linux conversation before checkpoint")
    else:
        _history(root, edited=edited and (not writing or stale), **state)
        before = _snapshot(path)
        changed_ns = path.lstat().st_ctime_ns
    patch = message_patch(stale=stale) if edited else HISTORY_PATCH
    request = _post(port, channel, [patch] if writing else [])
    peer, fields, body, response = _request(port, "/api/bridge", request, 1024)
    if fresh:
        if os.path.lexists(path):
            raise ValueError("Linux load published a conversation")
        value = EMPTY_HISTORY
    else:
        value = _history(root, edited=edited, **state)["value"]
        if not writing or stale:
            if _snapshot(path) != before or path.lstat().st_ctime_ns != changed_ns:
                raise ValueError("Linux load or stale save changed conversations")
        elif edited and _snapshot(path)[:2] == before[:2]:
            raise ValueError("Linux edit did not replace the first conversation generation")
    if _history_locks(root, pid) != locked:
        raise ValueError("Linux lock replaced during conversation operation")
    if len(request) > 1024 or fields.get(b"content-type") != [b"application/json"] or body != preference_body(value):
        raise ValueError("Linux conversation response differs from the stored snapshot")
    return dict(_wire_receipt(peer, request, response, body), channel=channel, value=value)


def _compact_save(root, port, pid, *, draft, publish, cleared=False, duplicate=False, stale_draft=False,
                  preserve_clear=False):
    """The corrected stale save, duplicate clear and final checkpoint must preserve the file."""
    if preserve_clear:
        if publish or duplicate or not (draft and cleared):
            raise ValueError("Expected a stale save against a cleared draft without publication")
        stale_draft = False
    if ((duplicate and (not cleared or publish or stale_draft)) or (publish and not (draft or cleared))
            or (stale_draft and not (draft and cleared))):
        raise ValueError("Invalid compact save phase")
    prior = dict(draft=cleared or (draft and not publish), cleared=stale_draft or (cleared and not publish),
                 stale_draft=stale_draft and not publish)
    current = dict(draft=draft, cleared=cleared, stale_draft=stale_draft)
    if preserve_clear:
        payload = STALE_PAYLOAD
    elif publish or duplicate:
        payload = STALE_PAYLOAD if stale_draft else CLEAR_PAYLOAD if cleared else DRAFT_PAYLOAD
    else:
        payload = checkpoint_payload(**current)
    return _save_receipt(root, port, pid, payload, publish=publish, prior=prior, current=current)


def _bookmark_save(root, port, pid, operation):
    # The stale request has no message pins. Both replays must keep revision
    # four unchanged, just like the browser's later checkpoint with the pin.
    payload = {"publish": BOOKMARK_PAYLOAD, "replay": STALE_PAYLOAD,
               "checkpoint": BOOKMARK_CHECKPOINT_PAYLOAD}[operation]
    publish = operation == "publish"
    current = dict(draft=True, message_bookmark=True)
    return _save_receipt(root, port, pid, payload, publish=publish,
                         prior=dict(draft=True) if publish else current, current=current)


def _unpin_save(root, port, pid, operation):
    # The delayed request is the pinned WebView save, not the initial
    # bookmark edit. Both are 516 bytes and carry the same message pin.
    payload = {"publish": UNPIN_PAYLOAD, "replay": BOOKMARK_CHECKPOINT_PAYLOAD,
               "checkpoint": UNPIN_CHECKPOINT_PAYLOAD}[operation]
    publish = operation == "publish"
    current = dict(draft=True, remove_bookmark=True)
    return _save_receipt(root, port, pid, payload, publish=publish,
                         prior=dict(draft=True, message_bookmark=True) if publish else current, current=current)


def _revision_save(root, port, pid, operation, *, multiline_draft=False, unicode_escapes=False, thread_rename=False):
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    fresh_payload = (UNICODE_ESCAPES_PAYLOAD if unicode_escapes else
                     MULTILINE_PAYLOAD if multiline_draft else FRESH_PAYLOAD)
    newer = dict(newer_draft=True)
    fresh = dict(draft_revisions=True, multiline_draft=multiline_draft)
    renamed = dict(thread_rename=True)
    final = renamed if thread_rename else fresh
    payload, prior, current = {
        "newer": (NEWER_PAYLOAD, dict(draft=True), newer),
        "replay": (STALE_PAYLOAD, newer, newer),
        "fresh": (fresh_payload, newer, fresh),
        "rename": (RENAME_PAYLOAD, fresh, renamed),
        "rename_replay": (MULTILINE_CHECKPOINT_PAYLOAD, renamed, renamed),
        "checkpoint": (checkpoint_payload(**final), final, final),
    }[operation]
    return _save_receipt(root, port, pid, payload, publish=operation in ("newer", "fresh", "rename"),
                         prior=prior, current=current, ensure_ascii=unicode_escapes and operation == "fresh")


def _save_receipt(root, port, pid, payload, *, publish, prior, current, ensure_ascii=False):
    path = root / "state/conversations.json"
    locks = _history_locks(root, pid)
    _history(root, edited=True, **prior)
    before = _snapshot(path)
    changed_ns = path.lstat().st_ctime_ns
    request = _post(port, CHECKPOINT, json.loads(payload)["args"], ensure_ascii=ensure_ascii)
    if len(request) > 1024 or request.partition(b"\r\n\r\n")[2] != payload:
        raise ValueError("Unexpected compact save request")
    peer, fields, body, response = _request(port, "/api/bridge", request, 1024)
    _history(root, edited=True, **current)
    after = _snapshot(path)
    if locks != _history_locks(root, pid):
        raise ValueError("Linux compact save changed the locks")
    if publish:
        if before[:2] == after[:2] or before[3] >= after[3]:
            raise ValueError("Linux compact save did not replace the previous generation")
    elif before != after or changed_ns != path.lstat().st_ctime_ns:
        raise ValueError("Linux duplicate, stale save or renderer checkpoint changed the conversation")
    expected = compact_reply(**current)
    if fields.get(b"content-type") != [b"application/json"] or body != expected:
        raise ValueError("Linux compact save did not return the required receipt")
    return dict(_wire_receipt(peer, request, response, body), channel=CHECKPOINT, value=json.loads(body)["result"])


def _renderer_checkpoint(root, port, pid, *, draft=False, cleared=False, stale_draft=False, message_bookmark=False,
                         remove_bookmark=False, draft_revisions=False, multiline_draft=False, thread_rename=False,
                         stale_selection=False, empty_selection=False, selection_fallback=False,
                         selection_switch=False):
    if selection_fallback:
        pending = dict(selection_fallback=True)
        return _save_receipt(root, port, pid, checkpoint_payload(**pending), publish=True,
                             prior=pending, current=dict(pending, fallback_applied=True))
    if stale_selection or empty_selection or selection_switch:
        selected = dict(stale_selection=True, empty_selection=empty_selection, selection_switch=selection_switch)
        return _save_receipt(root, port, pid, checkpoint_payload(**selected), publish=False,
                             prior=selected, current=selected)
    if draft_revisions or multiline_draft or thread_rename:
        return _revision_save(root, port, pid, "checkpoint", multiline_draft=multiline_draft,
                              thread_rename=thread_rename)
    if remove_bookmark:
        return _unpin_save(root, port, pid, "checkpoint")
    if message_bookmark:
        return _bookmark_save(root, port, pid, "checkpoint")
    return _compact_save(root, port, pid, draft=draft, publish=False, cleared=cleared, stale_draft=stale_draft)


def _worker_phases(draft_revisions, remove_bookmark, message_bookmark, thread_rename=False, stale_rename=False,
                   stale_selection=False, selection_fallback=False, selection_switch=False):
    if selection_switch:
        return SWITCH_PHASES
    if selection_fallback:
        return FALLBACK_PHASES
    if stale_selection:
        return STALE_SELECTION_PHASES
    if stale_rename:
        return STALE_RENAME_PHASES
    if thread_rename:
        return RENAME_PHASES
    if draft_revisions:
        return REVISIONS_PHASES
    return UNPIN_PHASES if remove_bookmark else BOOKMARK_PHASES if message_bookmark else STALE_PHASES


def _history_turns(root, port, pid, phase, *, edited, draft, cleared, stale_draft, preserve_clear, message_bookmark,
                   remove_bookmark=False, draft_revisions=False, multiline_draft=False, unicode_escapes=False,
                   thread_rename=False, stale_rename=False, stale_selection=False, empty_selection=False,
                   selection_fallback=False, selection_switch=False):
    """Issue the ordered scripted POSTs and keep the browser checkpoint separate."""
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    channels = _worker_phases(draft_revisions, remove_bookmark, message_bookmark, thread_rename, stale_rename,
                             stale_selection, selection_fallback, selection_switch)
    state = dict(draft=draft, cleared=cleared, stale_draft=stale_draft)
    turns = []
    for i, channel in enumerate(channels[phase]):
        if phase in SWITCH_PAYLOADS and channel == CHECKPOINT:
            publish = phase == "history_switch"
            current = dict(selection_switch=True)
            turns.append(_save_receipt(root, port, pid, SWITCH_PAYLOADS[phase], publish=publish,
                                       prior=dict(stale_selection=True) if publish else current, current=current))
        elif phase in SELECTION_PAYLOADS and channel == CHECKPOINT:
            publish = phase == "history_select"
            selected = dict(stale_selection=True, empty_selection=empty_selection, selection_fallback=selection_fallback)
            payloads = (FALLBACK_PAYLOADS if selection_fallback else
                        EMPTY_SELECTION_PAYLOADS if empty_selection else SELECTION_PAYLOADS)
            turns.append(_save_receipt(root, port, pid, payloads[phase], publish=publish,
                                       prior=dict(thread_rename=True) if publish else selected, current=selected))
        elif draft_revisions and channel == CHECKPOINT and phase in (
                "history_newer", "history_stale", "history_fresh", "history_rename", "history_rename_replay"):
            operation = {("history_newer", 0): "newer", ("history_newer", 1): "replay",
                         ("history_stale", 0): "replay", ("history_fresh", 0): "fresh",
                         ("history_rename", 0): "rename", ("history_rename_replay", 0): "rename_replay"}[phase, i]
            turns.append(_revision_save(root, port, pid, operation, multiline_draft=multiline_draft,
                                        unicode_escapes=unicode_escapes, thread_rename=thread_rename))
        elif remove_bookmark and phase in ("history_unpin", "history_stale") and channel == CHECKPOINT:
            initial = phase == "history_unpin" and i == 0
            turns.append(_unpin_save(root, port, pid, "publish" if initial else "replay"))
        elif message_bookmark and channel == CHECKPOINT:
            initial = phase == "history_bookmark" and i == 0
            turns.append(_bookmark_save(root, port, pid, "publish" if initial else "replay"))
        elif phase == "history_clear":
            turns.append(_compact_save(root, port, pid, draft=True, cleared=True, publish=i == 0, duplicate=i == 1))
            if i == 1 and any(turns[0][k] != turns[1][k] for k in ("request_sha256", "response_sha256")):
                raise ValueError("Linux repeated clear differs from its first exchange")
        elif phase in ("history_draft", "history_stale") and i == 0:
            turns.append(_compact_save(root, port, pid, publish=not preserve_clear, preserve_clear=preserve_clear,
                                       **state))
        else:
            fresh = phase == "history_save" and channel == "conversations:load"
            stale = phase == "history_edit" and i == 1
            selected = stale_selection and phase in (*SELECTION_PAYLOADS, "history_read", "history_fallback_read")
            switched = selection_switch and phase in (*SWITCH_PAYLOADS, "history_read")
            turns.append(_history_exchange(root, port, channel, pid, fresh=fresh, edited=edited, stale=stale,
                                           newer_draft=draft_revisions and phase == "history_stale",
                                           draft_revisions=draft_revisions, multiline_draft=multiline_draft,
                                           thread_rename=thread_rename and phase in (
                                               "history_rename", "history_rename_replay", "history_read"),
                                           stale_selection=selected, empty_selection=empty_selection and selected,
                                           selection_fallback=selection_fallback and selected,
                                           fallback_applied=phase == "history_fallback_read",
                                           selection_switch=switched,
                                           message_bookmark=message_bookmark,
                                           remove_bookmark=remove_bookmark and phase != "history_bookmark", **state))
    return turns


def _preference_exchange(root, port, channel):
    request = _post(port, channel, [{"name": "Ada"}] if channel == "user:set" else [])
    start = time.time_ns() // 1_000_000
    peer, fields, body, response = _request(port, "/api/bridge", request, 1024)
    end = time.time_ns() // 1_000_000
    kind = channel.split(":")[0]
    value = _preference(root, kind)["value"]
    timestamp = value.get("updatedAt" if kind == "user" else "completedAt")
    if (len(request) > 256 or fields.get(b"content-type") != [b"application/json"]
            or body != preference_body(value) or type(timestamp) is not int or not 0 < timestamp <= end
            or (channel in COMPLETION["setup_save"] and timestamp < start)
            or (channel in COMPLETION["setup_read"] and timestamp > start)):
        raise ValueError(f"Linux {channel} differs from its private file or wall clock")
    return dict(_wire_receipt(peer, request, response, body), channel=channel, value=value,
                header=response[:-len(body)].decode("ascii"), start_ms=start, end_ms=end)


def layout_evidence(data, version=1):
    """Derive the only admissible layout path from the browser's compact UTF-8 values."""
    if type(data) is not bytes or not 0 < len(data) <= 3072:
        raise ValueError("Expected a bounded Lambda layout")
    values = json.loads(data.decode("utf-8"))
    if (type(values) is not dict or set(values) != {"antimatter.lambda.views"}
            or type(values["antimatter.lambda.views"]) is not str
            or json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode() != data):
        raise ValueError("Expected one compact Lambda views string")
    digest = sha256(data).hexdigest()
    key = sha256(("default/v1." + digest).encode()).hexdigest()
    return dict(version=version, path=f"/state/dimension-settings/layout-{key}.json",
                bytes=len(data), sha256=digest, mode=0o600)


def layout_store(data=None, version=1):
    """Encode the fresh migration and, after a commit, its versioned default/layout reference."""
    prefix = (b"co.antimatter.next", b"co.antimatter.next.settings")
    records = [(*prefix, b"migration", b"legacy-profile", b"preference", b"1", b"text", b"default")]
    if data is not None:
        reference = b"v1." + sha256(data).hexdigest().encode("ascii")
        records.append((*prefix, b"default", b"layout", b"preference", str(version).encode("ascii"), b"text", reference))
    body = b"ADKS1" + bytes([len(records)]) + b"".join(
        len(field).to_bytes(2, "little") + field for record in records for field in record)
    return body + sha256(body).hexdigest().encode("ascii")


def reopened_body(layout, version=1):
    return b'{"ok":true,"result":{"version":' + str(version).encode("ascii") + b',"values":' + layout + b'}}'


def edited_layout(layout, *, stale=False):
    """Derive both version-one submissions from the original WebView's active desk."""
    layout_evidence(layout)
    key = "antimatter.lambda.views"
    state = json.loads(json.loads(layout)[key])
    if (type(state) is not dict or type(state.get("version")) is not int or state["version"] != 1
            or type(state.get("views")) is not list or len(state["views"]) != 1):
        raise ValueError("Expected a single Lambda desk")
    desk = state["views"][0]
    if (type(desk) is not dict or desk.get("name") != "Desk" or type(desk.get("id")) is not str
            or not desk["id"] or desk["id"] != state.get("activeId")):
        raise ValueError("Expected the active default desk")

    def encode():
        packed = json.dumps(state, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        return json.dumps({key: packed}, ensure_ascii=False, separators=(",", ":")).encode()

    if encode() != layout:
        raise ValueError("Expected canonical Lambda desk JSON")
    desk["name"] = "Old!" if stale else "Plan"
    return encode()


def _snapshot(path):
    st = path.lstat()
    return (st.st_dev, st.st_ino, st.st_mode, st.st_mtime_ns, path.read_bytes())


def _member(asset, *, live=False):
    if asset is None:
        return "index.html"
    # Leave 60 bytes for GET /, the HTTP version, headers and a five-digit port.
    if (type(asset) is not str or len(asset) > 68 or
            not re.fullmatch(r"assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8}\.(?:js|css|ttf)", asset)
            or (not live and asset.endswith(".ttf"))):
        raise ValueError("Invalid Linux renderer asset name")
    return asset


def read_renderer(directory, asset, *, live=False):
    name = _member(asset, live=live)
    limit = INDEX_LIMIT if asset is None else ASSET_LIMIT
    # Hold each directory while opening its child. Never traverse a symlink
    # or wait on a special file while staging the reference response.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(directory, flags)
    try:
        if asset is not None:
            child = os.open("assets", flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(Path(name).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as source:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Expected a regular Linux renderer member")
            data = source.read(limit + 1)
    finally:
        os.close(parent)
    if not 0 < len(data) <= limit:
        raise ValueError("Invalid Linux index size" if asset is None else "Invalid Linux asset size")
    return data


def _targets(asset, members, *, live=False):
    """None requests the index. A session follows it with each signed asset in order."""
    if members is None and not live:
        _member(asset)
        return (asset,)
    if (asset is not None or type(members) is not list or not 1 <= len(members) <= 19
            or any(type(name) is not str for name in members)
            or len(set(members)) != len(members) or (not live and members != sorted(members))):
        raise ValueError("Expected ordered distinct Linux renderer assets")
    return (None, *(_member(name, live=live) for name in members))


def _static_members(order, layout=None, *, renderer_checkpoint=False):
    """Exclude guest POSTs when staging files, keeping their live order on the wire."""
    channels = list(SURFACE_BODIES)
    if layout is not None:
        layout_evidence(layout)
        channels.append(COMMIT)
    if renderer_checkpoint:
        if layout is not None:
            raise ValueError("Renderer checkpoint requires the reopened layout")
        channels.append(CHECKPOINT)
    if (type(order) is not list or not 1 <= len(order) - len(channels) <= 19
            or any(type(n) is not str for n in order)
            or (CHECKPOINT in order and not renderer_checkpoint)
            or [name for name in order if name in channels] != channels):
        raise ValueError("Expected ordered Lambda desktop requests")
    return [name for name in order if name not in channels]


def _seed_renderer(root, linux, setup, *, asset=None, members=None, live=False, first_run_profile=False):
    if not isinstance(setup, bytes) or not 0 < len(setup) <= 32768:
        raise ValueError("Expected the guest's setup bytes")
    targets = _targets(asset, members, live=live)
    # Match the guest's Last-Modified metadata without touching the release.
    directory = root / "renderer"
    directory.mkdir(mode=0o700)
    if asset is not None or members is not None:
        (directory / "assets").mkdir(mode=0o700)
    snapshots = {}
    if not first_run_profile:
        seed = root / "state/setup.json"
        seed.touch(mode=0o600, exist_ok=False)
        seed.write_bytes(setup)
        snapshots[seed] = _snapshot(seed)
    total = 0
    for target in targets:
        page = directory / _member(target, live=live)
        data = read_renderer(linux / "share/antimatter/renderer", target, live=live)
        total += len(data)
        if total > 4 << 20:
            raise ValueError("Linux renderer session exceeds 4 MiB")
        page.touch(mode=0o600, exist_ok=False)
        page.write_bytes(data)
        os.utime(page, ns=(INDEX_MTIME_NS, INDEX_MTIME_NS))
        snapshots[page] = _snapshot(page)
    return snapshots


def _request(port, path, request, limit):
    response = bytearray()
    deadline = time.monotonic() + 15
    with socket.create_connection((HOST, port), timeout=5) as client:
        client_port = client.getsockname()[1]
        client.sendall(request)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Linux did not finish the {path} response")
            client.settimeout(remaining)
            part = client.recv(min(65536, limit + 1 - len(response)))
            if not part:
                break
            response.extend(part)
            if len(response) > limit:
                raise ValueError(f"Linux {path} response exceeded {limit} bytes")
    head, separator, body = bytes(response).partition(b"\r\n\r\n")
    status, *headers = head.split(b"\r\n")
    fields = {}
    for line in headers:
        name, colon, value = line.partition(b":")
        if not colon or not name or name != name.strip():
            raise ValueError("Malformed Linux response header")
        fields.setdefault(name.lower(), []).append(value.strip())
    if (not separator or status != b"HTTP/1.1 200 OK"
            or fields.get(b"content-length") != [str(len(body)).encode("ascii")]
            or b"transfer-encoding" in fields):
        raise ValueError(f"Unexpected Linux {path} response")
    return client_port, fields, body, response


def _post(port, channel, args=None, *, ensure_ascii=False):
    payload = json.dumps({"channel": channel, "args": [] if args is None else args},
                         ensure_ascii=ensure_ascii, separators=(",", ":")).encode()
    host = f"{HOST}:{port}"
    return (f"POST /api/bridge HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii") + payload


def _bridge(port, channel):
    if channel not in ("setup:get", "user:get"):
        raise ValueError("Expected a first-run read")
    request = _post(port, channel)
    _, fields, body, _ = _request(port, "/api/bridge", request, 4096 + 1024)
    if (len(body) > 4096 or fields.get(b"content-type") not in
            ([b"application/json"], [b"application/json; charset=utf-8"])):
        raise ValueError(f"Unexpected Linux {channel} metadata")
    reply = json.loads(body)
    if (type(reply) is not dict or set(reply) != {"ok", "result"} or reply["ok"] is not True
            or type(reply["result"]) is not dict):
        raise ValueError(f"Unexpected Linux {channel} result")
    return {"status": 200, "value": reply["result"], "body_bytes": len(body), "body_sha256": sha256(body).hexdigest()}


def _check_profile_state(root, lambda_desktop=False, *, saved=False):
    # Include symlinks with missing targets when checking absence.
    if saved:
        _preference(root, "user")
    paths = [] if saved else ["/state/user.json"]
    for path in [*paths, *(SURFACE_FILES if lambda_desktop else ())]:
        if os.path.lexists(root / path.lstrip("/")):
            raise ValueError(f"Linux unexpectedly published {path}")


def _wire_receipt(client_port, request, response, body):
    return {"client_port": client_port, "status": 200, "client_eof": True,
            "request_bytes": len(request), "request_sha256": sha256(request).hexdigest(),
            "response_bytes": len(response), "response_sha256": sha256(response).hexdigest(),
            "body_bytes": len(body), "body_sha256": sha256(body).hexdigest()}


def _surface_exchange(port, name, *, layout=None, reopen=False, version=1, stale=False):
    args, limit = None, 1024
    if version not in (1, 2) or stale and (version != 2 or name != COMMIT):
        raise ValueError("Unexpected Lambda version or conflict")
    if reopen:
        if name != OPEN_LAYOUT or layout is None:
            raise ValueError("Expected Lambda layout read-back")
        layout_evidence(layout)
        expected, limit = reopened_body(layout, version), 4096
    elif name == COMMIT and layout is not None:
        layout_evidence(layout)
        args = [json.loads(layout), version - 1]
        expected = CONFLICT if stale else EDITED if version == 2 else COMMITTED
    elif name in SURFACE_BODIES:
        expected = SURFACE_BODIES[name]
    else:
        raise ValueError("Unknown Lambda desktop operation")
    request = _post(port, name, args)
    client_port, fields, body, response = _request(port, "/api/bridge", request, limit)
    if body != expected or fields.get(b"content-type") != [b"application/json"]:
        raise ValueError(f"Unexpected Linux {name} response")
    return dict(_wire_receipt(client_port, request, response, body), channel=name, value=json.loads(body)["result"])


def _exchange(port, *, index=None, asset=None, live=False):
    if asset is not None:
        path, expected, limit = "/" + _member(asset, live=live), index, ASSET_LIMIT + 1024
    else:
        path, expected, limit = ("/healthz", BODY, 1024) if index is None else ("/", index, 2816)
    if type(expected) is not bytes or not 0 < len(expected) <= (ASSET_LIMIT if asset is not None else INDEX_LIMIT):
        raise ValueError("Invalid expected Linux response size")
    request = (f"GET {path} HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
               "Connection: close\r\n\r\n").encode("ascii")
    client_port, fields, body, response = _request(port, path, request, limit)
    if body != expected:
        raise ValueError(f"Unexpected Linux {path} response")
    if asset is not None:
        kind = {".js": b"text/javascript; charset=utf-8", ".css": b"text/css; charset=utf-8",
                ".ttf": b"font/ttf"}[Path(asset).suffix]
        modified = formatdate(INDEX_MTIME_NS // 1_000_000_000, usegmt=True).encode("ascii")
        if (fields.get(b"content-type") != [kind]
                or fields.get(b"etag") != [b'"' + sha256(expected).hexdigest().encode("ascii") + b'"']
                or fields.get(b"last-modified") != [modified]):
            raise ValueError(f"Unexpected Linux {path} metadata")
    return _wire_receipt(client_port, request, response, body)


def _private_layout(root, layout, version):
    """Check the whole default layout publication, including retirement of the previous blob."""
    evidence = layout_evidence(layout, version)
    blob = root / evidence["path"].lstrip("/")
    store = _snapshot(blob.parent / "settings.bin")
    if (list(blob.parent.glob("layout-*.json")) != [blob]
            or blob.lstat().st_mode != (stat.S_IFREG | 0o600) or blob.read_bytes() != layout
            or store[2] != (stat.S_IFREG | 0o600) or store[-1] != layout_store(layout, version)):
        raise ValueError("Linux saved a different layout or settings reference")
    return blob, store, _snapshot(blob)


def _edit_layout(root, port, layout):
    """Submit two competing edits against version one, observing both files after each response."""
    _, old, _ = _private_layout(root, layout, 1)
    updated = edited_layout(layout)
    success = _surface_exchange(port, COMMIT, layout=updated, version=2)
    blob, store, generation = _private_layout(root, updated, 2)
    if old[:2] == store[:2]:
        raise ValueError("Linux did not replace the first settings generation")
    stale = _surface_exchange(port, COMMIT, layout=edited_layout(layout, stale=True), version=2, stale=True)
    if _private_layout(root, updated, 2) != (blob, store, generation):
        raise ValueError("Linux changed state during a stale commit")
    return success, stale


def _run(linux, port, *, renderer=False, asset=None, members=None, live=False, first_run_profile=False,
         lambda_desktop=False, layout=None, reopen=False, edit=False, version=1, completion=None, edited_history=False,
         renderer_checkpoint=False, draft=False, cleared=False, stale_draft=False, preserve_clear=False,
         message_bookmark=False, remove_bookmark=False, draft_revisions=False, multiline_draft=False,
         unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False, empty_selection=False,
         selection_fallback=False, selection_switch=False):
    # Enter the new namespace only in this short-lived child. The comparison
    # process retains its own network and may already have worker threads.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from a2e.probe import private_loopback
    private_loopback()
    root = Path.cwd()
    if (os.environ.get("HOME") != str(root / "home")
            or os.environ.get("ANTIMATTER_STATE_DIR") != str(root / "state")
            or "ANTIMATTER_READY_TOKEN" in os.environ):
        raise ValueError("Expected the disposable Linux test environment")
    if not port:
        with socket.socket() as reservation:
            reservation.bind((HOST, 0))
            port = reservation.getsockname()[1]
    data = linux / "share/antimatter"
    directory = (root if renderer else data) / "renderer"
    requests = [(None, None)] * 2
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    phases = _worker_phases(draft_revisions, remove_bookmark, message_bookmark, thread_rename, stale_rename,
                            stale_selection, selection_fallback, selection_switch)
    saved = completion in ("setup_read", "restart", "history_restart", *phases)
    if renderer_checkpoint and not (completion == "history_restart" and edited_history and reopen and lambda_desktop):
        raise ValueError("Renderer checkpoint requires an edited conversation after restart")
    if renderer:
        static = members
        if lambda_desktop and completion not in (*COMPLETION, *phases):
            static = _static_members(members, None if reopen else layout, renderer_checkpoint=renderer_checkpoint)
        targets = _targets(asset, static, live=live)
        bodies = {name: read_renderer(directory, name, live=live) for name in targets}
        order = (None, *members) if lambda_desktop else targets
        requests = [(name, bodies.get(name)) for name in order]
    command = [linux / "bin/nilinterpreter", "--no-ai", "--memory-mode=safe", data / "server.nil", "--"]
    env = dict(os.environ, ANTIMATTER_PORT=str(port), ANTIMATTER_RENDERER_DIR=str(directory))
    if first_run_profile:
        _check_profile_state(root, lambda_desktop, saved=saved)
        if os.path.lexists(root / "state/setup.json") != reopen:
            raise ValueError("Unexpected Linux setup state at launch")
    process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=sys.stderr)
    try:
        # Wait for LISTEN without spending an extra request on readiness.
        endpoint = f"0100007F:{port:04X}"
        deadline = time.monotonic() + 90
        while True:
            if process.poll() is not None:
                raise RuntimeError(f"Linux exited before listening ({process.returncode})")
            rows = Path("/proc/net/tcp").read_text().splitlines()[1:]
            if any(row.split()[1] == endpoint and row.split()[3] == "0A" for row in rows):
                break
            if time.monotonic() >= deadline:
                raise TimeoutError("Linux listener unavailable")
            time.sleep(0.1)
        options = {"live": True} if live else {}
        exchanges = []
        loaded = None
        state = dict(draft=draft, cleared=cleared, stale_draft=stale_draft, message_bookmark=message_bookmark,
                     remove_bookmark=remove_bookmark, draft_revisions=draft_revisions, multiline_draft=multiline_draft,
                     thread_rename=thread_rename, stale_selection=stale_selection, empty_selection=empty_selection,
                     selection_fallback=selection_fallback, selection_switch=selection_switch)
        for name, body in requests:
            if renderer_checkpoint and name == CHECKPOINT:
                loaded = _history_exchange(root, port, "conversations:load", process.pid, edited=True, **state)
                exchanges.append(_renderer_checkpoint(root, port, process.pid, **state))
                if selection_fallback:
                    # Keep the pre-save bridge reply, but inspect the new on-disk generation.
                    state["fallback_applied"] = True
                _check_profile_state(root, lambda_desktop, saved=True)
            elif lambda_desktop and (name in SURFACE_BODIES or name == COMMIT):
                if name == COMMIT:
                    folder = root / "state/dimension-settings"
                    store = folder / "settings.bin"
                    before = _snapshot(store)
                    if before[-1] != layout_store() or any(folder.glob("layout-*.json")):
                        raise ValueError("Linux layout was not fresh before the first commit")
                exchanges.append(_surface_exchange(port, name, layout=layout, version=version,
                                                   reopen=reopen and name == OPEN_LAYOUT))
                if name == COMMIT and (_snapshot(store)[:2] == before[:2] or store.read_bytes() != layout_store(layout)):
                    raise ValueError("Linux did not replace the settings reference")
                _check_profile_state(root, lambda_desktop, saved=saved)
            else:
                exchanges.append(_exchange(port, index=body, asset=name, **options))
        if edit:
            exchanges.extend(_edit_layout(root, port, layout))
            _check_profile_state(root, lambda_desktop, saved=saved)
        result = {"pid": process.pid, "port": port, "exchanges": exchanges}
        if completion in COMPLETION:
            seed, profile = root / "state/setup.json", root / "state/user.json"
            before = _snapshot(seed)
            user, setup_channel = COMPLETION[completion]
            exchanges.append(_preference_exchange(root, port, user))
            if _snapshot(seed) != before:
                raise ValueError("Linux profile operation changed setup")
            saved_user = _snapshot(profile)
            exchanges.append(_preference_exchange(root, port, setup_channel))
            if _snapshot(profile) != saved_user:
                raise ValueError("Linux setup operation changed the profile")
        elif completion in phases:
            exchanges.extend(_history_turns(root, port, process.pid, completion, edited=edited_history,
                                            preserve_clear=preserve_clear, unicode_escapes=unicode_escapes,
                                            stale_rename=stale_rename, **state))
            if draft_revisions:
                state["newer_draft"] = completion in ("history_newer", "history_stale")
            if completion == "history_fallback_read":
                state["fallback_applied"] = True
            if completion == "history_bookmark":
                state["remove_bookmark"] = False
            result["history"] = _history(root, edited=edited_history, **state)
        elif first_run_profile and not edit:
            _check_profile_state(root, lambda_desktop, saved=saved)
            result["bridge"] = {}
            for channel in ("setup:get", "user:get"):
                result["bridge"][channel] = _bridge(port, channel)
                _check_profile_state(root, lambda_desktop, saved=saved)
            if completion == "history_restart":
                reply = loaded or _history_exchange(root, port, "conversations:load", process.pid,
                                                     edited=edited_history, **state)
                result["bridge"]["conversations:load"] = {k: reply[k] for k in
                                                           ("status", "value", "body_bytes", "body_sha256")}
                result["history"] = _history(root, edited=edited_history, **state)
        if process.poll() is not None or len({e["client_port"] for e in exchanges}) != len(exchanges):
            raise RuntimeError("Expected one Linux server and distinct client connections")
        if not renderer and len({e["response_sha256"] for e in exchanges}) != 1:
            raise ValueError("Linux health response changed between requests")
        return result
    finally:
        process.kill()
        process.wait(timeout=5)


def check_linux(linux: Path, *, ports=None, setup=None, asset=None, members=None, live=False, first_run_profile=False,
                lambda_desktop=False, layout=None, reopen_members=None, lambda_edit=False, setup_completion=False,
                conversation_restart=False, conversation_edit=False, renderer_checkpoint=False, conversation_draft=False,
                clear_draft=False, stale_draft=False, preserve_clear=False, message_bookmark=False,
                remove_bookmark=False, draft_revisions=False, multiline_draft=False, unicode_escapes=False,
                thread_rename=False, stale_rename=False, stale_selection=False, empty_selection=False,
                selection_fallback=False, selection_switch=False):
    """Replay the live requests on one disposable profile across fresh Linux server processes."""
    if layout is not None and not lambda_desktop:
        raise ValueError("Lambda layout requires signed desktop traffic")
    if lambda_desktop and not first_run_profile:
        raise ValueError("Lambda desktop requires first-run profile reads")
    stale_draft = stale_draft or preserve_clear
    clear_draft = clear_draft or stale_draft
    message_bookmark = message_bookmark or remove_bookmark
    if type(multiline_draft) is not bool:
        raise ValueError("Expected a boolean multiline draft flag")
    if type(unicode_escapes) is not bool:
        raise ValueError("Expected a boolean Unicode escape flag")
    if type(thread_rename) is not bool:
        raise ValueError("Expected a boolean thread rename flag")
    if type(stale_rename) is not bool:
        raise ValueError("Expected a boolean stale rename flag")
    if type(stale_selection) is not bool:
        raise ValueError("Expected a boolean stale selection flag")
    if type(empty_selection) is not bool:
        raise ValueError("Expected a boolean empty selection flag")
    if type(selection_fallback) is not bool:
        raise ValueError("Expected a boolean selection fallback flag")
    if type(selection_switch) is not bool:
        raise ValueError("Expected a boolean selection switch flag")
    if selection_switch and (selection_fallback or empty_selection):
        raise ValueError("Selection switch requires two populated threads and a saved active ID")
    if selection_fallback and empty_selection:
        raise ValueError("Selection fallback requires two populated threads")
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    if sum((message_bookmark, clear_draft, draft_revisions)) > 1:
        raise ValueError("Bookmark, clear and draft revisions require different conversation histories")
    conversation_draft = conversation_draft or clear_draft or message_bookmark or draft_revisions
    renderer_checkpoint = renderer_checkpoint or conversation_draft
    static = _static_members(members, layout) if lambda_desktop else members
    if layout is not None:
        if sorted(_static_members(reopen_members, renderer_checkpoint=renderer_checkpoint)) != sorted(static):
            raise ValueError("Reopened Linux renderer members differ from first launch")
    elif reopen_members is not None:
        raise ValueError("Unexpected Linux renderer restart")
    if first_run_profile and not live:
        raise ValueError("First-run profile reads require the live renderer")
    phases = ("fresh",) if live and layout is None else ("fresh", "restart")
    conversation_edit = conversation_edit or renderer_checkpoint
    conversation_restart = conversation_restart or conversation_edit
    history_phases = (SWITCH_PHASES if selection_switch else STALE_SELECTION_PHASES if stale_selection else
                      STALE_RENAME_PHASES if stale_rename else
                      RENAME_PHASES if thread_rename else REVISIONS_PHASES if draft_revisions
                      else UNPIN_PHASES if remove_bookmark
                      else BOOKMARK_PHASES if message_bookmark
                      else STALE_PHASES if stale_draft else CLEAR_PHASES
                      if clear_draft else DRAFT_PHASES if conversation_draft else HISTORY_PHASES
                      if conversation_edit else HISTORY)
    setup_completion = setup_completion or conversation_restart
    if setup_completion:
        if layout is None or lambda_edit:
            raise ValueError("Setup completion requires an unedited first layout")
        middle = (*COMPLETION, *history_phases) if conversation_restart else tuple(COMPLETION)
        phases = ("fresh", *middle, "restart")
        if selection_fallback:
            phases += ("history_fallback_read",)
            history_phases = FALLBACK_PHASES
    if lambda_edit:
        updated = edited_layout(layout)
        phases = ("fresh", "edit", "restart")
    if asset is not None or members is not None or live:
        _targets(asset, static, live=live)
        if setup is None:
            raise ValueError("Renderer assets require a setup fixture")
    linux = linux.resolve(strict=True)
    if ports is None:
        ports = (0,) * len(phases)
    elif len(ports) != len(phases) or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("Expected one Linux port per launch")
    with tempfile.TemporaryDirectory(prefix="a2e-repeat-linux-") as folder:
        root = Path(folder).resolve()
        home = root / "home"
        paths = {"HOME": home, "TMPDIR": root / "tmp", "XDG_RUNTIME_DIR": root / "runtime",
                 "ANTIMATTER_STATE_DIR": root / "state"}
        for kind in ("cache", "config", "data", "state"):
            paths[f"XDG_{kind.upper()}_HOME"] = home / kind
        for path in paths.values():
            path.mkdir(mode=0o700)
        snapshots = {}
        if setup is not None:
            snapshots = _seed_renderer(root, linux, setup, asset=asset, members=static, live=live,
                                       first_run_profile=first_run_profile)
        env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "ANTIMATTER_KEYRING": "off", **paths}
        runs = []
        settings = root / "state/dimension-settings/settings.bin"
        history = root / "state/conversations.json"
        selection_workers = (FALLBACK_WORKERS if selection_fallback else
                             EMPTY_SELECTION_WORKERS if empty_selection else SELECTION_WORKERS)
        revision_worker = ("--revisions-selection-switch" if selection_switch else
                           "--revisions-selection-fallback" if selection_fallback else
                           "--revisions-empty-selection" if empty_selection else
                           "--revisions-selection" if stale_selection else "--revisions-rename" if thread_rename else
                           "--revisions-multiline" if multiline_draft else "--revisions")
        for phase, port in zip(phases, ports, strict=True):
            data, version, order = layout, 1, members
            mode = "--renderer-worker" if setup is not None else "--worker"
            saved = setup_completion and phase != "fresh"
            if phase in COMPLETION:
                mode, order = ("--save-worker" if phase == "setup_save" else "--read-worker"), [min(static)]
                if phase == "setup_save":
                    original = snapshots.pop(seed)
                    if _snapshot(seed) != original or os.path.lexists(root / "state/user.json"):
                        raise ValueError("Unexpected Linux state before setup")
            elif phase in history_phases:
                mode = "--history-save-worker" if phase == "history_save" else "--history-read-worker"
                if phase == "history_fallback_read":
                    mode = revision_worker + "-verify-worker"
                elif phase in SELECTION_PAYLOADS and phase != "history_select":
                    mode = selection_workers[phase]
                elif phase == "history_switch_replay":
                    mode = SWITCH_WORKERS[phase]
                elif phase == "history_rename_replay":
                    # Keep the rename snapshot under observation for the entire read-only launch.
                    mode = "--revisions-rename-replay-worker"
                elif draft_revisions and phase in ("history_stale", "history_read"):
                    mode = "--revisions-replay-worker" if phase == "history_stale" else revision_worker + "-read-worker"
                elif message_bookmark and phase in ("history_stale", "history_read"):
                    prefix = "--unpin" if remove_bookmark else "--bookmark"
                    mode = prefix + ("-replay-worker" if phase == "history_stale" else "-read-worker")
                elif preserve_clear and phase == "history_stale":
                    mode = "--preserve-save-worker"
                elif phase in ("history_edit", "history_draft", "history_clear", "history_bookmark", "history_unpin",
                               "history_stale", "history_newer", "history_fresh", "history_rename", "history_select",
                               "history_switch"):
                    old_history = snapshots.pop(history)
                    check_time = draft_revisions or phase == "history_unpin"
                    if (_snapshot(history) != old_history or
                            (check_time and history.lstat().st_ctime_ns != changed_ns)):
                        raise ValueError("Linux conversation changed before edit")
                    mode = {"history_edit": "--message-edit-worker", "history_draft": "--draft-save-worker",
                            "history_clear": "--clear-save-worker", "history_stale": "--stale-save-worker",
                            "history_bookmark": "--unpin-bookmark-worker" if remove_bookmark else "--bookmark-save-worker",
                            "history_unpin": "--unpin-save-worker", "history_newer": "--revisions-newer-worker",
                            "history_fresh": ("--revisions-multiline-escaped-fresh-worker" if unicode_escapes else
                                              revision_worker + "-fresh-worker"),
                            "history_rename": "--revisions-rename-save-worker",
                            "history_select": selection_workers["history_select"],
                            "history_switch": SWITCH_WORKERS["history_switch"]}[phase]
                elif stale_draft and not preserve_clear and phase == "history_read":
                    mode = "--stale-read-worker"
                elif clear_draft and phase == "history_read":
                    mode = "--clear-read-worker"
                elif conversation_edit and phase == "history_read":
                    mode = "--draft-read-worker" if conversation_draft else "--message-read-worker"
                order = [min(static)]
            elif saved:
                if selection_fallback:
                    old_history = snapshots.pop(history)
                    if _snapshot(history) != old_history or history.lstat().st_ctime_ns != changed_ns:
                        raise ValueError("Linux conversation changed before the selection fallback")
                mode = "--history-restart-worker" if conversation_restart else "--complete-worker"
                if draft_revisions:
                    mode = revision_worker + "-restart-worker"
                elif message_bookmark:
                    mode = "--unpin-restart-worker" if remove_bookmark else "--bookmark-restart-worker"
                elif stale_draft and not preserve_clear:
                    mode = "--stale-restart-worker"
                elif clear_draft:
                    mode = "--clear-restart-worker"
                elif conversation_draft:
                    mode = "--draft-restart-worker"
                elif conversation_edit:
                    mode = "--checkpoint-worker" if renderer_checkpoint else "--message-restart-worker"
                order = reopen_members
            elif phase == "edit":
                mode, order = "--edit-worker", [min(static), *SURFACE_BODIES]
                old_blob, old_store, old_generation = _private_layout(root, layout, 1)
                if old_store != saved_store or snapshots.pop(old_blob) != old_generation:
                    raise ValueError("Linux layout changed before the edit")
            elif phase == "restart" and lambda_edit:
                mode, order, data, version = "--edited-worker", reopen_members, updated, 2
            elif layout is not None:
                if phase == "fresh":
                    mode = "--layout-worker"
                else:
                    mode, order = "--reopen-worker", reopen_members
            elif first_run_profile:
                mode = "--lambda-worker" if lambda_desktop else "--profile-worker"
            elif members is not None:
                mode = "--live-worker" if live else "--session-worker"
            command = [sys.executable, "-I", "-B", Path(__file__).resolve(), mode, linux, str(port)]
            if members is not None:
                command.extend(order)
            elif asset is not None:
                command.append(asset)
            # Keep generated view IDs and the layout outside the process argument list.
            source = subprocess.DEVNULL if layout is None else subprocess.PIPE
            worker = subprocess.Popen(command, cwd=root, env=env, start_new_session=True,
                                      stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                output, diagnostics = worker.communicate(input=data, timeout=130)
            except BaseException:
                try:
                    os.killpg(worker.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                worker.wait(timeout=5)
                raise
            if worker.returncode:
                raise RuntimeError(f"Linux {phase} HTTP check failed ({worker.returncode})\n"
                                   + diagnostics.decode(errors="replace"))
            for path, before in snapshots.items():
                if _snapshot(path) != before:
                    raise ValueError(f"Linux {phase} changed {path.name}")
            generation = _snapshot(settings)
            published = generation[-1]
            result = json.loads(output)
            if conversation_restart:
                if phase in (*history_phases, "restart"):
                    current_edit = phase in ("history_fresh", "history_rename", "history_rename_replay",
                                             "history_read", "restart")
                    selected = stale_selection and phase in (*SELECTION_PAYLOADS, "history_read", "restart",
                                                              "history_fallback_read")
                    record = _history(root, edited=conversation_edit and phase != "history_save",
                                      draft=conversation_draft and phase not in ("history_save", "history_edit"),
                                      cleared=clear_draft and phase in ("history_clear", "history_stale",
                                                                        "history_read", "restart"),
                                      stale_draft=stale_draft and not preserve_clear and phase in (
                                          "history_stale", "history_read", "restart"),
                                      message_bookmark=message_bookmark and phase in (
                                          "history_bookmark", "history_stale", "history_read", "restart"),
                                      remove_bookmark=remove_bookmark and phase in (
                                          "history_unpin", "history_stale", "history_read", "restart"),
                                      newer_draft=draft_revisions and phase in ("history_newer", "history_stale"),
                                      draft_revisions=draft_revisions and current_edit,
                                      multiline_draft=multiline_draft and current_edit,
                                      thread_rename=thread_rename and current_edit and phase != "history_fresh",
                                      stale_selection=selected, empty_selection=empty_selection and selected,
                                      selection_fallback=selection_fallback and selected,
                                      selection_switch=selection_switch and phase in (
                                          *SWITCH_PAYLOADS, "history_read", "restart"),
                                      fallback_applied=selection_fallback and phase in ("restart", "history_fallback_read"))
                    if preference_bytes(result.get("history")) != preference_bytes(record):
                        raise ValueError("Linux conversation changed after closing the server")
                    publishes = phase in ("history_save", "history_edit", "history_draft",
                                          "history_clear", "history_bookmark", "history_unpin", "history_newer",
                                          "history_fresh", "history_rename", "history_select", "history_switch")
                    read_only_replay = preserve_clear or message_bookmark or draft_revisions
                    if publishes or (phase == "history_stale" and not read_only_replay) or (
                            selection_fallback and phase == "restart"):
                        snapshots[history] = _snapshot(history)
                        changed_ns = history.lstat().st_ctime_ns
                        if phase != "history_save" and old_history[:2] == snapshots[history][:2]:
                            raise ValueError("Linux conversation generation not replaced")
                    elif read_only_replay and history.lstat().st_ctime_ns != changed_ns:
                        raise ValueError("Linux conversation metadata changed after publication")
                    if phase == "history_save":
                        for lock in (settings.with_name("settings.lock"), history.with_name(".server.lock")):
                            snapshots[lock] = _snapshot(lock)
                elif os.path.lexists(history):
                    raise ValueError("Linux published a conversation before the save phase")
            if first_run_profile:
                _check_profile_state(root, lambda_desktop, saved=saved)
                seed = root / "state/setup.json"
                if saved:
                    result["preferences"] = {kind: _preference(root, kind) for kind in ("user", "setup")}
                    if phase == "setup_save":
                        if _snapshot(seed)[:2] == original[:2]:
                            raise ValueError("Linux did not replace the setup file")
                        for path in (seed, root / "state/user.json"):
                            snapshots[path] = _snapshot(path)
                elif not stat.S_ISREG(seed.lstat().st_mode) or seed.read_bytes() != setup:
                    raise ValueError("Linux first-run setup differs from the guest default")
                result["user_json_absent"] = not saved
                if lambda_desktop:
                    result["surface_files_absent"] = SURFACE_FILES.copy()
            if layout is not None:
                if phase == "edit":
                    data, version = updated, 2
                blob, store, current = _private_layout(root, data, version)
                if generation != store or phase == "edit" and store[:2] == saved_store[:2]:
                    raise ValueError("Unexpected Linux settings generation")
                result["layout"] = dict(layout_evidence(data, version), modified_ms=current[3] // 1_000_000)
                if phase in ("fresh", "edit"):
                    snapshots.update({blob: current, seed: _snapshot(seed)})
            runs.append({"phase": phase, **result,
                         "settings_bytes": len(published), "settings_sha256": sha256(published).hexdigest()})
            if phase in ("fresh", "edit"):
                saved_store = generation
            elif not published or generation != saved_store:
                raise ValueError("Linux did not retain the fresh settings after restart")
        return runs


if __name__ == "__main__":
    completion_modes = {"--save-worker": "setup_save", "--read-worker": "setup_read", "--complete-worker": "restart",
                        "--history-save-worker": "history_save", "--history-read-worker": "history_read",
                        "--history-restart-worker": "history_restart", "--message-edit-worker": "history_edit",
                        "--message-read-worker": "history_read", "--message-restart-worker": "history_restart",
                        "--checkpoint-worker": "history_restart", "--draft-save-worker": "history_draft",
                        "--draft-read-worker": "history_read", "--draft-restart-worker": "history_restart",
                        "--clear-save-worker": "history_clear", "--clear-read-worker": "history_read",
                        "--clear-restart-worker": "history_restart", "--stale-save-worker": "history_stale",
                        "--stale-read-worker": "history_read", "--stale-restart-worker": "history_restart",
                        "--preserve-save-worker": "history_stale", "--bookmark-save-worker": "history_bookmark",
                        "--bookmark-replay-worker": "history_stale", "--bookmark-read-worker": "history_read",
                        "--bookmark-restart-worker": "history_restart", "--unpin-bookmark-worker": "history_bookmark",
                        "--unpin-save-worker": "history_unpin", "--unpin-replay-worker": "history_stale",
                        "--unpin-read-worker": "history_read", "--unpin-restart-worker": "history_restart",
                        "--revisions-newer-worker": "history_newer", "--revisions-replay-worker": "history_stale",
                        "--revisions-fresh-worker": "history_fresh", "--revisions-read-worker": "history_read",
                        "--revisions-restart-worker": "history_restart",
                        "--revisions-multiline-fresh-worker": "history_fresh",
                        "--revisions-multiline-escaped-fresh-worker": "history_fresh",
                        "--revisions-multiline-read-worker": "history_read",
                        "--revisions-multiline-restart-worker": "history_restart",
                        "--revisions-rename-save-worker": "history_rename",
                        "--revisions-rename-replay-worker": "history_rename_replay",
                        "--revisions-rename-read-worker": "history_read",
                        "--revisions-rename-restart-worker": "history_restart",
                        **{mode: phase for phase, mode in SELECTION_WORKERS.items()},
                        "--revisions-selection-read-worker": "history_read",
                        "--revisions-selection-restart-worker": "history_restart",
                        **{mode: phase for phase, mode in EMPTY_SELECTION_WORKERS.items()},
                        "--revisions-empty-selection-read-worker": "history_read",
                        "--revisions-empty-selection-restart-worker": "history_restart",
                        **{mode: phase for phase, mode in SWITCH_WORKERS.items()},
                        "--revisions-selection-switch-read-worker": "history_read",
                        "--revisions-selection-switch-restart-worker": "history_restart",
                        **{mode: phase for phase, mode in FALLBACK_WORKERS.items()},
                        "--revisions-selection-fallback-read-worker": "history_read",
                        "--revisions-selection-fallback-restart-worker": "history_restart",
                        "--revisions-selection-fallback-verify-worker": "history_fallback_read"}
    if len(sys.argv) >= 5 and sys.argv[1] in completion_modes:
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=True, members=sys.argv[4:],
                              live=True, first_run_profile=True, lambda_desktop=True, reopen=True,
                              layout=sys.stdin.buffer.read(3073), completion=completion_modes[sys.argv[1]],
                              edited_history=sys.argv[1].startswith(("--message-", "--checkpoint-", "--draft-",
                                                                    "--clear-", "--stale-", "--preserve-",
                                                                    "--bookmark-", "--unpin-", "--revisions-")),
                              renderer_checkpoint=sys.argv[1] in ("--checkpoint-worker", "--draft-restart-worker",
                                                                  "--clear-restart-worker", "--stale-restart-worker",
                                                                  "--bookmark-restart-worker", "--unpin-restart-worker",
                                                                  "--revisions-restart-worker",
                                                                  "--revisions-multiline-restart-worker",
                                                                  "--revisions-rename-restart-worker",
                                                                  "--revisions-selection-restart-worker",
                                                                  "--revisions-empty-selection-restart-worker",
                                                                  "--revisions-selection-switch-restart-worker",
                                                                  "--revisions-selection-fallback-restart-worker"),
                              draft=sys.argv[1].startswith(("--draft-", "--clear-", "--stale-", "--preserve-",
                                                            "--bookmark-", "--unpin-", "--revisions-")),
                              cleared=sys.argv[1].startswith(("--clear-", "--stale-", "--preserve-")),
                              stale_draft=sys.argv[1].startswith("--stale-"),
                              preserve_clear=sys.argv[1] == "--preserve-save-worker",
                              message_bookmark=sys.argv[1].startswith(("--bookmark-", "--unpin-")),
                              remove_bookmark=sys.argv[1].startswith("--unpin-"),
                              draft_revisions=sys.argv[1].startswith("--revisions-"),
                              multiline_draft=sys.argv[1].startswith("--revisions-multiline-"),
                              unicode_escapes=sys.argv[1] == "--revisions-multiline-escaped-fresh-worker",
                              thread_rename=sys.argv[1].startswith("--revisions-rename-"),
                              stale_rename=sys.argv[1] == "--revisions-rename-replay-worker",
                              stale_selection=sys.argv[1].startswith("--revisions-selection-"),
                              empty_selection=sys.argv[1].startswith("--revisions-empty-selection-"),
                              selection_switch=sys.argv[1].startswith("--revisions-selection-switch-"),
                              selection_fallback=sys.argv[1].startswith("--revisions-selection-fallback-"))))
    elif len(sys.argv) >= 4 and sys.argv[1] in ("--layout-worker", "--reopen-worker", "--edit-worker", "--edited-worker"):
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=True, members=sys.argv[4:],
                              live=True, first_run_profile=True, lambda_desktop=True,
                              layout=sys.stdin.buffer.read(3073), reopen=sys.argv[1] != "--layout-worker",
                              edit=sys.argv[1] == "--edit-worker", version=2 if sys.argv[1] == "--edited-worker" else 1)))
    elif len(sys.argv) >= 5 and sys.argv[1] in ("--session-worker", "--live-worker", "--profile-worker", "--lambda-worker"):
        mode = sys.argv[1]
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=True, members=sys.argv[4:],
                              live=mode != "--session-worker", first_run_profile=mode in ("--profile-worker", "--lambda-worker"),
                              lambda_desktop=mode == "--lambda-worker")))
    elif len(sys.argv) == 5 and sys.argv[1] == "--renderer-worker":
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=True, asset=sys.argv[4])))
    elif len(sys.argv) == 4 and sys.argv[1] in ("--worker", "--renderer-worker"):
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=sys.argv[1] == "--renderer-worker")))
    elif len(sys.argv) == 2:
        print(json.dumps(check_linux(Path(sys.argv[1])), indent=2))
    else:
        sys.exit("Usage: python3 -B tests/repeat_linux.py LINUX_BUNDLE")
