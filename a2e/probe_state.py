# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""One disposable Linux state grant for Antimatter's open-state-lock path.

The host provides and removes the private parent. Guest names select operations,
never filesystem paths. Replies follow the SDK's secure_file_io.cpp. A scope
violation raises ValueError instead of masquerading as a missing entry.
"""

from contextlib import ExitStack
import ctypes
import fcntl
from hashlib import sha256
from itertools import count
import json
import os
from pathlib import Path
import re
import stat

if __package__:
    from .probe_listener import session_members
else:
    from probe_listener import session_members


_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_LOCK = ".server.lock"
_CATALOG = "model-downloads"
_PENSIEVE = "pensieve"
_VENDOR = "/share/antimatter/vendor/pensieve"
_IDLE = "idle-compaction.json"
_SCHEDULE = "impulse-schedule.json"
_PROFILE_NAMES = {"ny-tools.json", "tasks.json", _IDLE, _SCHEDULE}
_SETTINGS = "dimension-settings"
_SETTINGS_PATH = "/state/" + _SETTINGS
_SETTINGS_LOCK = "settings.lock"
_SETTINGS_FILE = "settings.bin"
_STORE_PATH = _SETTINGS_PATH + "/" + _SETTINGS_FILE
_WRITE_ERROR = "file.write_bytes_durable: "
_ASSET_SCENARIOS = ("asset", "asset-reopen")
_LIVE_SCENARIOS = ("live", "live-reopen")
_SESSION_SCENARIOS = ("session", "session-reopen", *_LIVE_SCENARIOS)
_INDEX_SCENARIOS = ("index", "index-reopen", *_ASSET_SCENARIOS, *_SESSION_SCENARIOS)
_REPEAT_SCENARIOS = ("repeat", "repeat-reopen")
_HEALTH_SCENARIOS = ("health", "health-reopen", *_REPEAT_SCENARIOS, *_INDEX_SCENARIOS)
_MOVIE_SCENARIOS = ("movie", "movie-reopen", *_HEALTH_SCENARIOS)
_ENGINE_SCENARIOS = ("engine", "engine-reopen", *_MOVIE_SCENARIOS)
_RELAY_SCENARIOS = ("relay", "relay-reopen", *_ENGINE_SCENARIOS)
_SETTINGS_SCENARIOS = ("settings", "settings-reopen", *_RELAY_SCENARIOS)
_RELAY_STEPS = (
    ("file.is_private_directory", "/runtime"),
    ("file.inspect_rooted_directory", "/runtime"),
    ("file.is_executable", "/home/Desktop/exec-nil-framework/sdk/nilcompiler"),
    ("file.is_executable", "/home/exec-nil-framework/sdk/nilcompiler"),
    ("file.exists", "/state/model-download-location"),
    ("checksum.sha256_hex", "/state"),
    ("file.exists", "/state/goetic-preferences.json"),
)
_MANIFEST = "/state/vendor/beholdd/manifest.json"
_ENGINE_STEPS = (
    ("checksum.sha256_hex", "/state"),
    ("file.is_executable", "/state/vendor/beholdd/bin/beholdd"),
    ("file.is_executable", "/usr/bin/beholdd"),
    ("file.is_executable", "/bin/beholdd"),
    ("file.exists", "/home/.beholdd/config.v2.yaml"),
    ("file.read_regular_bytes", _MANIFEST),
    ("file.exists", "/state/vendor/beholdd/share/config.example.yaml"),
    ("file.exists", "/state/vulkan-workload-selection.json"),
    ("file.is_executable", "/usr/bin/git"),
    ("file.is_executable", "/bin/git"),
    ("file.is_executable", "/usr/bin/gh"),
    ("file.is_executable", "/bin/gh"),
    ("file.exists", "/state/image-generation.json"),
    ("file.exists", "/state/audio-generation.json"),
)
_PROFILE_STEPS = _ENGINE_STEPS + (
    ("file.exists", "/state/movie-generator-binding.json"),
    ("file.exists", "/state/movie-comfy-binding.json"),
    ("file.exists", "/state/movie-video-endpoint-binding.json"),
    ("file.inspect_rooted_directory", "/state"),
    ("file.probe_verified_rooted_path", "/state/universes"),
    ("std_time.now", ""),
    ("file.exists", "/state/desktop-avatar.json"),
    ("file.exists", "/state/features.json"),
    ("file.is_private_directory", "/state"),
    ("file.inspect_rooted_directory", "/state"),
    ("file.probe_verified_rooted_path", "/state/node-agent"),
    ("std_time.now", ""),
    ("file.exists", "/state/local-providers.json"),
    *(("std_time.now", ""),) * 4,
)
_MOVIE_STEPS = _PROFILE_STEPS + (
    ("net.wait", ""),
    ("net.next_ready", ""),
    *(("std_time.now", ""),) * 6,
)
_HTTP_REQUEST = tuple((op, "") for op in (
    "net.wait", "net.next_ready", "net.accept", "net.set_blocking", "net.set_no_delay",
    "std_time.now", "net.peer_address", "net.watch", "net.accept", "net.next_ready",
    *(("std_time.now",) * 6),
    "net.wait", "net.next_ready", "net.receive", "net.received", "std_time.now",
    "net.next_ready", "std_time.now",
))
_HTTP_RESPONSE = tuple((op, "") for op in (
    "std_time.now", "net.send_some", "std_time.now",
    "net.unwatch", "net.close", *(("std_time.now",) * 5),
))
_SURFACE_FILES = {"surface:get": "desktop-surface.json", "surface:open-layout": "lambda-layout.json"}
_HEALTH_EXCHANGE = _HTTP_REQUEST + _HTTP_RESPONSE
_HEALTH_STEPS = _PROFILE_STEPS + _HEALTH_EXCHANGE
_REPEAT_STEPS = _HEALTH_STEPS + _HEALTH_EXCHANGE
# The first renderer request checks setup under the existing lock. Subsequent
# requests on that server reuse the cached decision.
_RENDERER_SETUP = (
    ("file.inspect_rooted_directory", "/state"),
    ("file.probe_verified_rooted_path", "/state/setup.json"),
)
_AFTER_SEARCH = len(_RELAY_STEPS) + 3
_CATALOG_SCENARIOS = ("catalog", "catalog-seeded", *_SETTINGS_SCENARIOS)
_STARTUP_SCENARIOS = ("startup", *_CATALOG_SCENARIOS)
_LISTENER_SCENARIOS = ("listener", *_STARTUP_SCENARIOS)
_CATALOG_LIMIT = 4096
_MAX_DIRECTORY_SCAN = 65536
_LOCK_ERROR = "file.acquire_file_lock: "
_tokens = count(1)

# The guest encodes both snapshots. Only this empty store and the default
# profile's first migration row can be submitted by the settings fixture.
INITIAL_BODY = b"ADKS1\x00"
INITIAL_STORE = INITIAL_BODY + sha256(INITIAL_BODY).hexdigest().encode()
_MIGRATION_FIELDS = (b"co.antimatter.next", b"co.antimatter.next.settings", b"migration",
                     b"legacy-profile", b"preference", b"1", b"text", b"default")
MIGRATION_BODY = b"ADKS1\x01" + b"".join(len(field).to_bytes(2, "little") + field for field in _MIGRATION_FIELDS)
MIGRATION_STORE = MIGRATION_BODY + sha256(MIGRATION_BODY).hexdigest().encode()


SELECTION_REPLAYS = ("history_selection_replay", "history_selection_omitted",
                     "history_selection_only", "history_selection_ordered")
SELECTION_PHASES = ("history_select", *SELECTION_REPLAYS)
SWITCH_PHASES = ("history_switch", "history_switch_replay")
HISTORY_EDITS = ("history_edit", "history_draft", "history_clear", "history_bookmark", "history_unpin",
                 "history_newer", "history_stale", "history_fresh", "history_rename", "history_rename_replay",
                 *SELECTION_PHASES, *SWITCH_PHASES)
_HISTORY_NAME = "conversations.json"
_HISTORY_PATH = "/state/" + _HISTORY_NAME


def history_patch():
    # Keep the renderer's wire order independent of signed JSON key ordering.
    thread = dict(id="desk-1", title="A2E notebook", messages=[], createdAt=1700000000000, pinnedAt=1700000000001)
    return dict(revision=0, threads=[thread], activeThreadId=thread["id"], pinned=[], drafts={})


def history_edit_patch(stale):
    # Both requests start from the same thread and store revisions. Leave
    # selection, pins and drafts to the application's partial-update path.
    content = "Replace this with a stale note." if stale else "Keep this note after restart."
    thread = history_patch()["threads"][0]
    thread.update(messages=[dict(id="note-1", role="user", content=content)], revision=1)
    return dict(revision=1, threads=[thread])


_REVISED_DRAFTS = {4: "This is a newer unsent message.", 5: "Fresh edit after restart."}
_MULTILINE_DRAFT = "Café 東京 📝\nSave \"cafe\u0301\" in C:\\notes"
RENAMED_TITLE = "Café 東京 📝"


def _revised_text(revision, multiline_draft):
    return _MULTILINE_DRAFT if multiline_draft and revision == 5 else _REVISED_DRAFTS[revision]


def _drafts(text="Keep this draft."):
    return {"desk-1": {"text": text, "attachments": []}}


def draft_request():
    # The scripted first save uses the original thread field order.
    # Only the store advances. The message stays at thread revision 2.
    patch = history_patch()
    patch.update(revision=2, threads=history_edit_patch(False)["threads"], drafts=_drafts())
    patch["threads"][0]["revision"] = 2
    return json.dumps({"channel": "conversations:save", "args": [patch, "receipt"]},
                      separators=(",", ":")).encode()


def message_bookmark():
    # A message bookmark is independent of the thread's pinnedAt field.
    # The renderer inserts these fields in this order on the first save.
    return dict(id="pin-note-1", threadId="desk-1", messageId="note-1", createdAt=1700000000002,
                snippet="Keep this note after restart.", sourceName="Ada")


def history_json(value):
    # NILData encodes control characters as lowercase \u00xx. Match whole
    # JSON escape pairs so that a literal backslash followed by n stays intact.
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    controls = {rb"\b": rb"\u0008", rb"\t": rb"\u0009", rb"\n": rb"\u000a",
                rb"\f": rb"\u000c", rb"\r": rb"\u000d"}
    return re.sub(rb"\\.", lambda m: controls.get(m[0], m[0]), data)


def _second_thread(revision, *, empty_selection):
    note = {"content": "A second note.", "id": "note-2", "role": "user"}
    return dict(id="desk-2", title="Second notebook", messages=[] if empty_selection else [note],
                createdAt=1700000000002, revision=revision)


def _history_bytes(revision, *, bookmark=False, draft_revisions=False, multiline_draft=False,
                   empty_selection=False, selection_fallback=False, selection_switch=False):
    if revision == 8 and (empty_selection or selection_fallback == selection_switch):
        raise ValueError("revision 8 requires a selection fallback or switch")
    if revision in (6, 7, 8):
        if not (draft_revisions and multiline_draft) or bookmark:
            raise ValueError("rename requires the multiline draft")
        snapshot = json.loads(_history_bytes(5, draft_revisions=True, multiline_draft=True))
        snapshot["revision"] = revision
        snapshot["threads"][0].update(revision=3, title=RENAMED_TITLE)
        if revision >= 7:
            snapshot["threads"].insert(0, _second_thread(1, empty_selection=empty_selection))
            snapshot["activeThreadId"] = "desk-2"
            if selection_fallback and revision == 7:
                snapshot["activeThreadId"] = None
            if selection_switch and revision == 8:
                snapshot["activeThreadId"] = "desk-1"
        return history_json(snapshot)
    if revision:
        snapshot = history_patch()
        snapshot.update(version=1, revision=revision)
        if revision in (2, 3, 4, 5):
            snapshot["threads"] = history_edit_patch(False)["threads"]
        if draft_revisions and revision in _REVISED_DRAFTS:
            snapshot["drafts"] = _drafts(_revised_text(revision, multiline_draft))
        elif revision in (3, 5) or (bookmark and revision == 4):
            snapshot["drafts"] = _drafts()
        if bookmark and revision == 4:
            snapshot["pinned"] = [message_bookmark()]
        snapshot["threads"][0]["revision"] = 2 if revision in (3, 4, 5) else revision
    else:
        snapshot = dict(version=1, revision=0, activeThreadId=None, threads=[], pinned=[], drafts={})
    return history_json(snapshot)


def _receipt_request(stored, drafts, *, unicode_escapes=False):
    patch = {key: stored[key] for key in ("revision", "threads", "activeThreadId", "pinned")}
    patch["drafts"] = drafts
    # Only the scripted fresh edit can use ASCII JSON. The browser always
    # checkpoints with UTF-8, even when that edit used a surrogate pair.
    return json.dumps({"channel": "conversations:save", "args": [patch, "receipt"]},
                      ensure_ascii=unicode_escapes, separators=(",", ":")).encode()


def clear_request():
    # Both attempts use the exact revision 3 snapshot with its draft removed.
    return _receipt_request(json.loads(_history_bytes(3)), {})


def bookmark_request():
    stored = json.loads(_history_bytes(3))
    stored["pinned"] = [message_bookmark()]
    return _receipt_request(stored, _drafts())


def unpin_request():
    stored = json.loads(_history_bytes(4, bookmark=True))
    stored["pinned"] = []
    return _receipt_request(stored, _drafts())


def revised_draft_request(base, *, multiline_draft=False, unicode_escapes=False):
    if type(multiline_draft) is not bool:
        raise ValueError("invalid multiline draft flag")
    if type(base) is not int or base not in (3, 4):
        raise ValueError("unexpected draft base revision")
    if type(unicode_escapes) is not bool or (unicode_escapes and (base != 4 or not multiline_draft)):
        raise ValueError("Unicode escapes require the fresh multiline edit")
    stored = json.loads(_history_bytes(base, draft_revisions=True))
    return _receipt_request(stored, _drafts(_revised_text(base + 1, multiline_draft)),
                            unicode_escapes=unicode_escapes)


def rename_request():
    # Reuse the last complete snapshot, changing only the title at store 5 / thread 2.
    stored = json.loads(_history_bytes(5, draft_revisions=True, multiline_draft=True))
    stored["threads"][0]["title"] = RENAMED_TITLE
    return _receipt_request(stored, _drafts(stored["drafts"]["desk-1"]["text"]))


def selection_request(phase, *, empty_selection=False, selection_fallback=False, selection_switch=False):
    """Keep the wire order of both the partial edit and the old browser checkpoint."""
    if type(empty_selection) is not bool:
        raise ValueError("invalid empty selection flag")
    if type(selection_fallback) is not bool or (selection_fallback and empty_selection):
        raise ValueError("invalid selection fallback")
    if type(selection_switch) is not bool or (selection_switch and (empty_selection or selection_fallback)):
        raise ValueError("invalid selection switch")
    if phase in SWITCH_PHASES and not selection_switch:
        raise ValueError("unsigned selection switch")
    if phase == "history_switch_replay":
        old, _ = checkpoint_exchange(revision=7, draft_revisions=True, multiline_draft=True,
                                     thread_rename=True, stale_selection=True)
        return old
    if phase == "history_select":
        patch = json.loads(_history_bytes(6, draft_revisions=True, multiline_draft=True))
        patch["threads"].insert(0, _second_thread(0, empty_selection=empty_selection))
        patch["activeThreadId"] = None if selection_fallback else "desk-2"
        return _receipt_request(patch, _drafts(patch["drafts"]["desk-1"]["text"]))
    if phase in ("history_selection_replay", "history_selection_omitted"):
        old, _ = checkpoint_exchange(revision=5, draft_revisions=True, multiline_draft=True)
        if phase == "history_selection_replay":
            return old
        patch = json.loads(old)["args"][0]
        del patch["activeThreadId"]
    elif phase in ("history_selection_only", "history_selection_ordered", "history_switch"):
        patch = {"revision": 7 if phase == "history_switch" else 5}
        if phase == "history_selection_ordered":
            current = _history_bytes(7, draft_revisions=True, multiline_draft=True, empty_selection=empty_selection)
            patch["threads"] = json.loads(current)["threads"]
        patch["activeThreadId"] = "desk-1"
    else:
        raise ValueError("unknown selection request")
    return json.dumps({"channel": "conversations:save", "args": [patch, "receipt"]},
                      ensure_ascii=False, separators=(",", ":")).encode()


def checkpoint_exchange(history=None, *, revision=2, message_bookmark=False, draft_revisions=False,
                        multiline_draft=False, thread_rename=False, stale_selection=False, empty_selection=False,
                        selection_fallback=False, selection_switch=False):
    """Expected wire bytes only. The WebView and guest supply the actual pair."""
    if type(revision) is not int or revision not in (2, 3, 4, 5, 6, 7, 8):
        raise ValueError("unsupported checkpoint revision")
    if (type(selection_switch) is not bool or selection_switch != (revision == 8)
            or (selection_switch and (empty_selection or selection_fallback))):
        raise ValueError("selection switch requires two populated chats at revision 8")
    if type(message_bookmark) is not bool or (message_bookmark and revision != 4):
        raise ValueError("bookmark checkpoint requires revision 4")
    if type(draft_revisions) is not bool or (draft_revisions and revision not in (5, 6, 7, 8)):
        raise ValueError("fresh draft checkpoint requires revision 5 through 8")
    if type(multiline_draft) is not bool or (multiline_draft and not draft_revisions):
        raise ValueError("multiline checkpoint requires draft revisions")
    if type(thread_rename) is not bool or thread_rename != (revision >= 6) or (thread_rename and not multiline_draft):
        raise ValueError("renamed checkpoint requires revision 6 through 8 and the multiline draft")
    if type(stale_selection) is not bool or stale_selection != (revision >= 7):
        raise ValueError("selection checkpoint requires revision 7 or 8")
    if type(empty_selection) is not bool or (empty_selection and not stale_selection):
        raise ValueError("empty selection requires a selection checkpoint")
    if type(selection_fallback) is not bool or (selection_fallback and (not stale_selection or empty_selection)):
        raise ValueError("fallback requires a populated selection checkpoint")
    snapshot = _history_bytes(revision, bookmark=message_bookmark, draft_revisions=draft_revisions,
                              multiline_draft=multiline_draft, empty_selection=empty_selection,
                              selection_fallback=selection_fallback, selection_switch=selection_switch)
    if history is not None and history != b'{"ok":true,"result":' + snapshot + b'}':
        raise ValueError(f"checkpoint requires the verified revision {revision} reply")
    stored = json.loads(snapshot)
    # The composer overlays only the active draft in text/attachments order.
    drafts = stored["drafts"]
    if drafts and stored["activeThreadId"] == "desk-1":
        drafts = _drafts(drafts["desk-1"]["text"])
    if selection_fallback:
        stored["activeThreadId"] = stored["threads"][0]["id"]
    request = _receipt_request(stored, drafts)
    if selection_fallback:
        stored["revision"] += 1
    return request, _receipt_reply(stored)


def _receipt_reply(stored):
    rows = [{key: thread[key] for key in ("id", "revision", "title")} for thread in stored["threads"]]
    reply = {"ok": True, "result": {"revision": stored["revision"], "threads": rows}}
    return json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode()


def _desk_edits(data):
    """Retain the generated view id, timestamp and lattice byte for byte."""
    def compact(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)

    try:
        values = json.loads(data)
        field = "antimatter.lambda.views"
        model = json.loads(values[field])
        view, = model["views"]
        if (list(values) != [field] or type(model["version"]) is not int or model["version"] != 1
                or not isinstance(view["id"], str) or not view["id"] or view["id"] != model["activeId"]
                or view["name"] != "Desk" or compact(model) != values[field] or compact(values).encode() != data):
            raise ValueError
        edits = []
        for name in ("Plan", "Old!"):
            view["name"] = name
            edits.append(compact({field: compact(model)}).encode())
        return tuple(edits)
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ValueError("expected one canonical Lambda desk") from None


class _Layout:
    """Expected bytes for a guest-authored layout and its settings row."""

    def __init__(self, data, version=1, previous=None):
        if type(data) is not bytes or not 0 < len(data) <= 3072:
            raise ValueError("invalid layout bytes")
        self.version = version
        self.data = data
        self.digest = sha256(data).hexdigest()
        ref = b"v1." + self.digest.encode("ascii")
        scoped = b"default/" + ref
        self.scoped = scoped
        self.name = "layout-" + sha256(scoped).hexdigest() + ".json"
        self.path = _SETTINGS_PATH + "/" + self.name
        fields = (*_MIGRATION_FIELDS[:2], b"default", b"layout", b"preference", str(version).encode(), b"text", ref)
        body = b"ADKS1\x02" + MIGRATION_BODY[6:] + b"".join(len(f).to_bytes(2, "little") + f for f in fields)
        self.store = body + sha256(body).hexdigest().encode("ascii")
        self.reopen_steps = (
            ("file.file_lock_is_held", ""),
            ("checksum.sha256_hex", scoped),
            ("file.read_verified_rooted_snapshot_with_permissions", self.path),
        )
        self.fd = None
        self.published = False
        self.steps = (
            ("file.file_lock_is_held", ""),
            ("checksum.sha256_hex", data),
            ("checksum.sha256_hex", scoped),
            ("file.probe_verified_rooted_path", self.path),
            ("file.create_verified_rooted_file", self.path),
            ("file.file_lock_is_held", ""),
            ("checksum.sha256_hex", body),
            ("checksum.sha256_hex", self.store),
            ("file.is_private_directory", _SETTINGS_PATH),
            ("file.is_private_regular_file", _STORE_PATH),
            ("file.read_regular_bytes", _STORE_PATH),
            ("checksum.sha256_hex", previous.store if previous else MIGRATION_STORE),
            ("file.write_bytes_durable", _STORE_PATH),
        )
        if previous:
            self.steps += (("checksum.sha256_hex", previous.scoped),
                           ("file.rooted_stage_removal_open", previous.path),
                           ("file.rooted_stage_unlink_file", previous.path))


_DIGESTS = {
    "settings-locked": (INITIAL_BODY, "create-store"),
    "store-read": (INITIAL_BODY, "verify-store"),
    "verify-store": (INITIAL_STORE, "encode-migration"),
    "encode-migration": (MIGRATION_BODY, "digest-migration"),
    "digest-migration": (MIGRATION_STORE, "check-directory"),
    "reread-store": (INITIAL_STORE, "replace-store"),
    "decode-migration": (MIGRATION_BODY, "verify-migration"),
    "verify-migration": (MIGRATION_STORE, "reopened"),
}


def _private_dir(info):
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700)


def _private_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)


def _identity(info):
    return f"{info.st_dev}:{info.st_ino}"


def _generation(info):
    # Reading may update atime. Replacement, writes and metadata changes
    # invalidate the one-use restart witness, even for identical contents.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _exclusive_lock(fd):
    # Query the original open file description. Trying flock here could
    # silently reacquire a released lock or mistake a competitor for its owner.
    info = os.fstat(fd)
    inode = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
    expected = ["FLOCK", "ADVISORY", "WRITE", str(os.getpid()), inode, "0", "EOF"]
    for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines():
        fields = line.split()
        if fields[:1] == ["lock:"] and fields[2:] == expected:
            return True
    return False


def _directory_entries(directory, limit):
    """Mirror secure_file_io.cpp's list_rooted_directory_utf8 on a pinned fd."""
    entries = []
    with os.scandir(directory) as stream:
        # The SDK counts the two dot entries that scandir filters out.
        for scanned, entry in enumerate(stream, start=3):
            if scanned > _MAX_DIRECTORY_SCAN:
                raise ValueError("directory scan limit exceeded")
            raw = os.fsencode(entry.name)
            try:
                name = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if "\\" in name or ":" in name:
                continue
            try:
                info = os.stat(raw, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(info.st_mode):
                kind, size = "directory", 0
            elif stat.S_ISREG(info.st_mode):
                kind, size = "file", info.st_size
            else:
                continue
            if len(entries) >= limit:
                raise ValueError("directory entry limit exceeded")
            modified_ms = info.st_mtime_ns // 1_000_000
            if not (0 <= info.st_size < 1 << 63 and -(1 << 63) <= modified_ms < 1 << 63):
                raise ValueError("invalid directory entry metadata")
            entries.append((name, kind, size, modified_ms))
    # UTF-8 preserves the code point order of scalar strings.
    entries.sort()
    return entries


def _seed_catalog(directory):
    """Deterministic nonempty fixture, with both entries relative to the held fd."""
    times = (1_700_000_000_123_000_000,) * 2
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open("marker.txt", flags, 0o600, dir_fd=directory), "wb") as marker:
        marker.write(b"A2E\n")
        marker.flush()
        os.utime(marker.fileno(), ns=times)
    os.mkdir("archive", 0o700, dir_fd=directory)
    os.utime("archive", ns=times, dir_fd=directory, follow_symlinks=False)


def _publish(directory, stage, child):
    # Linux renameat2(RENAME_NOREPLACE), as in secure_workspace_mutation.cpp.
    # A checked-then-ordinary rename could silently replace an empty directory.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None or rename(directory, stage.encode(), directory, child.encode(), 1) != 0:
        raise ValueError("cannot publish new private directory without replacement")


def _acquire(directory, create, name=_LOCK):
    """Return a held descriptor or an SDK failure, with no partially held lock."""
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    reason = "cannot open lock file"
    try:
        with ExitStack() as cleanup:
            fd = os.open(name, flags, 0o600, dir_fd=directory)
            cleanup.callback(os.close, fd)
            if create:
                reason = "cannot secure lock file"
                os.fchmod(fd, 0o600)
            reason = "lock file is not private and regular"
            if not _private_file(os.fstat(fd)):
                return None, _LOCK_ERROR + reason
            reason = "cannot acquire lock"
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return None, _LOCK_ERROR + "lock is busy"

            # flock protects an inode. Verify it is still the named file.
            reason = "lock file changed while acquiring"
            held = os.fstat(fd)
            visible = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if not (_private_file(held) and _private_file(visible) and os.path.samestat(held, visible)):
                return None, _LOCK_ERROR + reason
            cleanup.pop_all()
            return fd, ""
    except OSError:
        return None, _LOCK_ERROR + reason


class StateGrant:
    def __init__(self, parent: Path, scenario: str, *, conversation_restart=False, conversation_edit=False,
                 renderer_checkpoint=False, conversation_draft=False, clear_draft=False, stale_draft=False,
                 preserve_clear=False, message_bookmark=False, remove_bookmark=False, draft_revisions=False,
                 multiline_draft=False, thread_rename=False, stale_rename=False, stale_selection=False,
                 empty_selection=False, selection_fallback=False, selection_switch=False):
        if type(multiline_draft) is not bool:
            raise ValueError("invalid multiline draft flag")
        if type(thread_rename) is not bool:
            raise ValueError("invalid thread rename flag")
        if type(stale_rename) is not bool:
            raise ValueError("invalid stale rename flag")
        if type(stale_selection) is not bool:
            raise ValueError("invalid stale selection flag")
        if type(empty_selection) is not bool:
            raise ValueError("invalid empty selection flag")
        if type(selection_fallback) is not bool or (selection_fallback and empty_selection):
            raise ValueError("invalid selection fallback")
        if type(selection_switch) is not bool or (selection_switch and (empty_selection or selection_fallback)):
            raise ValueError("invalid selection switch")
        self.selection_switch = selection_switch
        self.selection_fallback = selection_fallback
        self.empty_selection = empty_selection
        self.stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
        self.stale_rename = stale_rename or self.stale_selection
        self.thread_rename = thread_rename or self.stale_rename
        multiline_draft = multiline_draft or self.thread_rename
        if type(draft_revisions) is not bool or ((draft_revisions or multiline_draft) and
                (message_bookmark or clear_draft or stale_draft or preserve_clear)):
            raise ValueError("invalid draft revisions scope")
        self.multiline_draft = multiline_draft
        self.draft_revisions = draft_revisions = draft_revisions or multiline_draft
        if type(remove_bookmark) is not bool or (remove_bookmark and not message_bookmark):
            raise ValueError("bookmark removal requires a bookmark")
        self.remove_bookmark = remove_bookmark
        if type(message_bookmark) is not bool or (message_bookmark and (clear_draft or stale_draft or preserve_clear)):
            raise ValueError("invalid bookmark and draft scope")
        self.message_bookmark = message_bookmark
        self.preserve_clear = preserve_clear
        stale_draft = stale_draft or preserve_clear
        self.stale_draft = stale_draft
        clear_draft = clear_draft or stale_draft
        self.clear_draft = clear_draft
        conversation_draft = conversation_draft or clear_draft or message_bookmark or draft_revisions
        self.conversation_draft = conversation_draft
        renderer_checkpoint = renderer_checkpoint or conversation_draft
        self._renderer_checkpoint = renderer_checkpoint
        conversation_edit = conversation_edit or renderer_checkpoint
        self.conversation_edit = conversation_edit
        conversation_restart = conversation_restart or conversation_edit
        if conversation_restart and scenario not in _LIVE_SCENARIOS:
            raise ValueError("conversation restart requires a live desktop")
        self.conversation_restart = conversation_restart
        self._history = None
        self._recovery = ()
        if scenario not in ("fresh", "private", "shared", "busy", *_LISTENER_SCENARIOS):
            raise ValueError("unknown state scenario")
        self._parent = parent
        self._scenario = scenario
        self._resources = None
        self._root = self._state = self._lock = None
        self._checked = False
        self._catalog_phase = None
        self._catalog = None
        self._profile_reads = set()
        self._settings = self._settings_lock = self._settings_token = None
        self._store_fd = self._store_data = None
        self._handoff = self._restart = None
        self._relay_dirs = {}
        self._relay_step = None
        self._final_queries = 0
        self._setup = self._initial_setup = self._user = None
        self.setup_phase = self._stamp = None
        self.readback = {}
        self._members = None
        self._pending_reads = set()
        self._fresh_profile = False
        self._surface = self._layout = None
        self.edit_layouts = None
        self._obsolete = self._removal = None
        self._renderer_steps = None

    @property
    def locked(self):
        """Whether the task holds the lock, excluding a competing fixture."""
        return self._lock is not None

    @property
    def starting(self):
        return self._scenario in _STARTUP_SCENARIOS and self.locked and self._resources is not None

    @property
    def settings_locked(self):
        """Report a live settings lock only while both directories and both locks still match."""
        if self._settings_lock is None or not self.starting:
            return False
        try:
            self._verify_child(_SETTINGS, self._settings)
            held = os.fstat(self._settings_lock)
            named = os.stat(_SETTINGS_LOCK, dir_fd=self._settings, follow_symlinks=False)
            return (_private_file(held) and _private_file(named) and os.path.samestat(held, named)
                    and (self._scenario not in _SETTINGS_SCENARIOS or
                         (_exclusive_lock(self._lock) and _exclusive_lock(self._settings_lock))))
        except (OSError, ValueError):
            return False

    def __enter__(self):
        if self._root is not None:
            raise ValueError("state grant already used")
        with ExitStack() as resources:
            try:
                self._root = os.open(self._parent, _DIRECTORY)
            except OSError:
                raise ValueError("cannot open state parent") from None
            resources.callback(os.close, self._root)
            if not _private_dir(os.fstat(self._root)):
                raise ValueError("expected a private state parent")
            if self._scenario in _RELAY_SCENARIOS:
                for name in ("runtime", "home"):
                    if not self._scenario.endswith("-reopen"):
                        os.mkdir(name, 0o700, dir_fd=self._root)
                    fd = os.open(name, _DIRECTORY, dir_fd=self._root)
                    resources.callback(os.close, fd)
                    self._relay_dirs[name] = fd, _generation(os.fstat(fd))
                self._check_relay_dirs()
            if self._scenario in _SETTINGS_SCENARIOS and self._scenario.endswith("-reopen"):
                self._open_restart(resources)
            elif self._status() is not None:
                raise ValueError("state fixture already exists")
            if self._scenario not in ("fresh", *_LISTENER_SCENARIOS):
                self._mkdir(resources)
                os.fchmod(self._state, 0o755 if self._scenario == "shared" else 0o700)
            if self._scenario == "busy":
                competitor, error = _acquire(self._state, True)
                if error:
                    raise ValueError(error)
                resources.callback(os.close, competitor)
            self._resources = resources.pop_all()
        return self

    def __exit__(self, *exc):
        resources, self._resources = self._resources, None
        self._lock = self._settings_lock = self._settings_token = None
        handoff, self._handoff = self._handoff, None
        resources.close()
        if exc[0] is None:
            self._handoff = handoff

    def reopen(self, *, edit=False, completion=False):
        """Transfer the completed publication witness after closing both locks."""
        if (self._resources is not None or self._handoff is None or self._scenario not in _SETTINGS_SCENARIOS
                or (self._scenario in _LIVE_SCENARIOS and not self._layout)
                or (self._scenario.endswith("-reopen") and not (
                    self.edit_layouts or self.short_setup or self.short_history or self.fallback_checkpoint))
                or self.setup_phase == "history_fallback_read"
                or (self.fallback_checkpoint and (not self._history or self._history[1] != self._expected_history()))
                or ((edit or completion) and self._scenario != "live") or (edit and completion)
                or (self.conversation_restart and self._scenario == "live" and not completion)
                or (self.setup_phase == "read" and set(self.readback) != {"user:get", "setup:get"})
                or (self.setup_phase == "history_read" and
                    self.readback.get("conversations:load") != self._expected_history_reply())):
            raise ValueError("no completed settings migration to reopen")
        child = StateGrant(self._parent, self._scenario.removesuffix("-reopen") + "-reopen",
                           conversation_restart=self.conversation_restart, conversation_edit=self.conversation_edit,
                           renderer_checkpoint=self._renderer_checkpoint, conversation_draft=self.conversation_draft,
                           clear_draft=self.clear_draft, stale_draft=self.stale_draft,
                           preserve_clear=self.preserve_clear, message_bookmark=self.message_bookmark,
                           remove_bookmark=self.remove_bookmark, draft_revisions=self.draft_revisions,
                           multiline_draft=self.multiline_draft, thread_rename=self.thread_rename,
                           stale_rename=self.stale_rename, stale_selection=self.stale_selection,
                           empty_selection=self.empty_selection, selection_fallback=self.selection_fallback,
                           selection_switch=self.selection_switch)
        child._history = self._history
        if self._history:
            child._recovery = ("file.exists", "file.is_private_regular_file", "file.read_regular_bytes")
        if edit:
            child.edit_layouts = _desk_edits(self._layout.data)
        child._restart, self._handoff = self._handoff, None
        child._initial_setup = self._initial_setup
        child._setup, child._user = self._setup, self._user
        if completion:
            child.setup_phase = "save"
        elif self.fallback_checkpoint:
            child.setup_phase = "history_fallback_read"
        elif self.short_setup or self.short_history:
            selection = SELECTION_PHASES + (SWITCH_PHASES if self.selection_switch else ())
            child.setup_phase = {"save": "read", "read": "history_save" if self.conversation_restart else "complete",
                                 "history_save": "history_edit" if self.conversation_edit else "history_read",
                                 "history_edit": "history_draft" if self.conversation_draft else "history_read",
                                 "history_draft": ("history_newer" if self.draft_revisions else
                                                   "history_bookmark" if self.message_bookmark else
                                                   "history_clear" if self.clear_draft else "history_read"),
                                 "history_bookmark": "history_unpin" if self.remove_bookmark else "history_stale",
                                 "history_unpin": "history_stale",
                                 "history_clear": "history_stale" if self.stale_draft else "history_read",
                                 "history_newer": "history_stale",
                                 "history_stale": "history_fresh" if self.draft_revisions else "history_read",
                                 "history_fresh": "history_rename" if self.thread_rename else "history_read",
                                 "history_rename": "history_rename_replay" if self.stale_rename else "history_read",
                                 "history_rename_replay": "history_select" if self.stale_selection else "history_read",
                                 **dict(zip(selection, (*selection[1:], "history_read"), strict=True)),
                                 "history_read": "complete"}[self.setup_phase]
            child.readback = self.readback.copy()
        child._members = self._members
        if self._layout:
            child._layout = _Layout(self._layout.data, self._layout.version)
            child._layout.published = True
        return child

    @property
    def short_setup(self):
        return self.setup_phase in ("save", "read")

    @property
    def short_history(self):
        return self.setup_phase in ("history_save", *HISTORY_EDITS, "history_read", "history_fallback_read")

    @property
    def history_revision(self):
        """Expected store generation at the end of this launch."""
        if self.setup_phase == "history_save" or not self.conversation_edit:
            return 1
        if self.setup_phase == "history_edit" or not self.conversation_draft:
            return 2
        if self.setup_phase == "history_draft" or not (self.clear_draft or self.message_bookmark or self.draft_revisions):
            return 3
        if self.fallback_checkpoint or self.setup_phase == "history_fallback_read":
            return 8
        if self.selection_switch and self.setup_phase in (*SWITCH_PHASES, "history_read", "complete"):
            return 8
        if self.stale_selection and self.setup_phase in (*SELECTION_PHASES, "history_read", "complete"):
            return 7
        if self.thread_rename and self.setup_phase in ("history_rename", "history_rename_replay", "history_read", "complete"):
            return 6
        if self.draft_revisions:
            return 4 if self.setup_phase in ("history_newer", "history_stale") else 5
        if self.remove_bookmark:
            return 4 if self.setup_phase == "history_bookmark" else 5
        if self.setup_phase == "history_clear" or not self.stale_draft or self.preserve_clear:
            return 4
        return 5

    @property
    def replay_read_only(self):
        if self.setup_phase in ("history_rename_replay", *SELECTION_REPLAYS, "history_switch_replay"):
            return True
        return self.setup_phase == "history_stale" and (self.preserve_clear or self.message_bookmark or self.draft_revisions)

    @property
    def checkpoint(self):
        return self._renderer_checkpoint and self.setup_phase == "complete"

    @property
    def fallback_checkpoint(self):
        return self.checkpoint and self.selection_fallback

    @property
    def restored_layout(self):
        # The old bytes are only an independent expectation for the HTTP
        # reply. The guest must read its copy from the reopened descriptor.
        return self._layout.data if self._restart and self._layout else None

    def prepare_index(self, setup, *, asset=None, session=None, fresh_profile=False, lambda_desktop=False,
                      lambda_layout=False):
        """Seed the signed default once. Pin it independently of later setup edits."""
        if (self._scenario not in _INDEX_SCENARIOS or self._resources is None or self._renderer_steps is not None or
                type(setup) is not bytes or not 0 < len(setup) <= 32768):
            raise ValueError("unexpected index setup")
        if fresh_profile and self._scenario not in _LIVE_SCENARIOS:
            raise ValueError("fresh profile requires a live session")
        if lambda_desktop and not fresh_profile:
            raise ValueError("Lambda requires a fresh profile")
        self._fresh_profile = fresh_profile
        self._surface = list(_SURFACE_FILES) if lambda_desktop else None
        if self._scenario == "live-reopen" and not (self.restored_layout and lambda_layout):
            raise ValueError("layout restart requires a completed first save")
        if lambda_layout and self._restart is None:
            if not self._surface:
                raise ValueError("layout commit requires a Lambda desktop")
            self._surface.append("surface:commit-layout")
        if self.edit_layouts:
            if not self._surface:
                raise ValueError("edit requires a Lambda desktop")
            self._surface.extend(["surface:commit-layout"] * 2)
        if self.checkpoint:
            initial = self._expected_history(7 if self.fallback_checkpoint else self.history_revision)
            if (not self.restored_layout or not self._surface or not self._history
                    or self._history[1] != initial
                    or self.readback.get("conversations:load") != b'{"ok":true,"result":' + initial + b'}'):
                raise ValueError("checkpoint requires the restored revision")
            self._surface.append("conversations:save")
        if self.short_history:
            if not self._surface or not lambda_layout or not self._user:
                raise ValueError("conversation requires a completed profile")
            self._surface = {"history_save": ["conversations:load", "conversations:save"],
                             "history_edit": ["conversations:save", "conversations:save"],
                             "history_draft": ["conversations:save", "conversations:load"],
                             "history_clear": ["conversations:save", "conversations:save"],
                             "history_bookmark": ["conversations:save",
                                                  "conversations:load" if self.remove_bookmark else "conversations:save"],
                             "history_unpin": ["conversations:save", "conversations:save"],
                             "history_newer": ["conversations:save", "conversations:save"],
                             "history_fresh": ["conversations:save", "conversations:load"],
                             "history_rename": ["conversations:save", "conversations:load"],
                             "history_rename_replay": ["conversations:save", "conversations:load"],
                             **{phase: ["conversations:save", "conversations:load"] for phase in (*SELECTION_PHASES, *SWITCH_PHASES)},
                             "history_stale": ["conversations:save", "conversations:load"],
                             "history_read": ["conversations:load"],
                             "history_fallback_read": ["conversations:load"]}[self.setup_phase]
        if self.short_setup:
            if not self._surface or not lambda_layout:
                raise ValueError("completion requires the saved Lambda desktop")
            self._surface = (["user:set", "setup:complete"] if self.setup_phase == "save"
                             else ["user:get", "setup:get"])
        if (asset is not None) != (self._scenario in _ASSET_SCENARIOS):
            raise ValueError("unexpected renderer asset")
        if (session is not None) != (self._scenario in _SESSION_SCENARIOS):
            raise ValueError("unexpected renderer session")
        members = ("index.html",)
        if asset is not None:
            members = session_members([asset])
        elif session is not None:
            members += session_members(session, live=self._scenario in _LIVE_SCENARIOS)
        if self._restart is not None:
            # The short edit only fetches the first asset. Preserve the
            # full inventory for the following WebView launch.
            expected = self._members[:2] if self.edit_layouts or self.short_setup or self.short_history else self._members
            if expected != members:
                raise ValueError("changed renderer selection")
        if self._restart is None:
            self._mkdir(self._resources)
            fd = os.open("setup.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                         0o600, dir_fd=self._state)
            try:
                if os.write(fd, setup) != len(setup):
                    raise ValueError("incomplete index setup")
                self._initial_setup = setup
                self._setup = _generation(os.fstat(fd)), setup
            finally:
                os.close(fd)
        if self._setup is None or self._initial_setup != setup:
            raise ValueError("wrong setup fixture")
        self._verify_setup()
        if self._restart is None:
            self._members = members
        if self._scenario in _LIVE_SCENARIOS:
            self._pending_reads = set(members)
        steps = list(_PROFILE_STEPS)
        # The POSTs can arrive between static files. Bind their
        # settings reads to the actual turns at net.received.
        for i, name in enumerate((*members, *(self._surface or ()))):
            steps.extend(_HTTP_REQUEST)
            if i == 0:
                steps.extend(_RENDERER_SETUP)
            # In live mode WebView chooses the order after the index. The
            # grant still requires one unused signed member at each step.
            target = "/renderer/" if i and self._scenario in _LIVE_SCENARIOS else "/renderer/" + name
            steps.append(("file.read_rooted_snapshot", target))
            steps.extend(_HTTP_RESPONSE)
        self._renderer_steps = tuple(steps)

    def _verify_setup(self):
        if not self._setup:
            raise ValueError("missing setup fixture")
        if self._fresh_profile:
            # A link, a directory or an inaccessible entry cannot stand in
            # for the missing regular file required by the fresh fallback.
            names = [] if self._user else ["user.json"]
            if self._surface is not None:
                names.extend(_SURFACE_FILES.values())
            if self.conversation_restart and self._history is None:
                names.append(_HISTORY_NAME)
            for name in names:
                try:
                    os.stat(name, dir_fd=self._state, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise ValueError(f"unexpected user profile in fresh state at {name}")
        self._verify_record("setup.json", self._setup)
        if self._user:
            self._verify_record("user.json", self._user)
        if self._history:
            self._verify_record(_HISTORY_NAME, self._history)

    def _verify_record(self, name, record, *, contents=False):
        witness, expected = record
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._state)
        try:
            held = os.fstat(fd)
            if not _private_file(held) or _generation(held) != witness:
                raise ValueError("setup fixture changed")
            data = os.read(fd, len(expected) + 1)
            if (data != expected or
                    _generation(os.stat(name, dir_fd=self._state, follow_symlinks=False)) != witness):
                raise ValueError("setup fixture changed")
            return data if contents else held
        finally:
            os.close(fd)

    def _restart_paths(self):
        paths = ((self._parent, None, self._root), ("state", self._root, self._state),
                 (_CATALOG, self._state, self._catalog), (_SETTINGS, self._state, self._settings),
                 (_LOCK, self._state, self._lock), (_SETTINGS_LOCK, self._settings, self._settings_lock),
                 (_SETTINGS_FILE, self._settings, self._store_fd))
        paths += tuple((name, self._root, fd) for name, (fd, _) in self._relay_dirs.items())
        for blob in (self._layout, self._obsolete):
            if blob and blob.fd is not None:
                paths += ((blob.name, self._settings, blob.fd),)
        return paths

    def _generations(self):
        return {name: _generation(os.fstat(fd)) for name, _, fd in self._restart_paths()}

    def _changed_directory(self):
        # Only staging, publication and retirement may advance the pinned
        # directory timestamps. Keep every other generation pinned.
        if self.edit_layouts:
            current = _generation(os.fstat(self._settings))
            if current[:6] != self._restart[_SETTINGS][:6]:
                raise ValueError("settings directory changed")
            self._restart[_SETTINGS] = current

    def _check_restart(self):
        if self._restart is None:
            return
        paths = self._restart_paths()
        if self._restart.keys() != {name for name, _, _ in paths}:
            raise ValueError("settings restart inventory changed")
        try:
            for name, directory, fd in paths:
                witness = self._restart[name]
                entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if (_generation(entry) != witness or
                        (fd is not None and _generation(os.fstat(fd)) != witness)):
                    raise ValueError("settings restart generation changed")
        except OSError:
            raise ValueError("settings restart entry removed") from None

    def _open_restart(self, resources):
        if self._restart is None:
            raise ValueError("settings restart requires a migration witness")

        def existing(name, directory, flags=_DIRECTORY):
            fd = os.open(name, flags, dir_fd=directory)
            resources.callback(os.close, fd)
            return fd

        try:
            self._state = existing("state", self._root)
            self._catalog = existing(_CATALOG, self._state)
            self._settings = existing(_SETTINGS, self._state)
            self._store_fd = existing(_SETTINGS_FILE, self._settings,
                                      os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            if self._layout:
                self._layout.fd = existing(self._layout.name, self._settings,
                                           os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            self._check_restart()
            self._store_data = self._layout.store if self._layout else MIGRATION_STORE
        except OSError:
            raise ValueError("cannot reopen settings fixture") from None

    def _mkdir(self, resources):
        os.mkdir("state", 0o700, dir_fd=self._root)
        self._state = os.open("state", _DIRECTORY, dir_fd=self._root)
        resources.callback(os.close, self._state)

    def _status(self):
        try:
            info = os.stat("state", dir_fd=self._root, follow_symlinks=False)
        except FileNotFoundError:
            if self._state is None:
                return None
            raise ValueError("state directory removed") from None
        if stat.S_ISLNK(info.st_mode) or (
                self._state is not None and not os.path.samestat(info, os.fstat(self._state))):
            raise ValueError("state directory replaced")
        return info

    def _startup_identity(self):
        if not self.starting or not _private_dir(os.fstat(self._root)):
            raise ValueError("expected locked startup state")
        self._check_restart()
        try:
            info = self._status()
            visible = os.stat(_LOCK, dir_fd=self._state, follow_symlinks=False)
            held = os.fstat(self._lock)
        except OSError:
            raise ValueError("startup state or lock removed") from None
        if not (_private_dir(info) and _private_file(held) and _private_file(visible)
                and os.path.samestat(held, visible)):
            raise ValueError("startup state or lock changed")
        return _identity(info)

    def catalog(self, op: str, root: str, identity: str, child: str) -> str:
        """Allow the guest's ordered catalog, profile and settings operations."""
        if self._layout and op == "file.probe_verified_rooted_path" and root == _SETTINGS_PATH:
            self._layout_target(root, identity, child)
            self._relay_request(op, self._layout.path)
            try:
                os.stat(child, dir_fd=self._settings, follow_symlinks=False)
            except FileNotFoundError:
                return "missing"
            raise ValueError("unexpected existing layout")
        if root != "/state" or identity != self._startup_identity():
            raise ValueError("outside verified catalog grant")
        if self._relay_step is not None and self._scenario in _MOVIE_SCENARIOS:
            if self._scenario in _INDEX_SCENARIOS and child == "setup.json" and op == "file.probe_verified_rooted_path":
                return self._relay_request(op, "/state/setup.json")[0]
            if op != "file.probe_verified_rooted_path" or child not in ("universes", "node-agent"):
                raise ValueError("unexpected movie rooted operation")
            return self._relay_request(op, root + "/" + child)[0]
        if op == "file.probe_verified_rooted_path" and child in ("ny-tools.json", "tasks.json"):
            self._require_missing_profile(child)
            return "missing"
        if self._restart is not None and op == "file.probe_verified_rooted_path":
            if child == _CATALOG and self._catalog_phase == "inspected":
                self._catalog_phase = "catalog-found"
                return "directory"
            if child == _SETTINGS and self._catalog_phase == "journal":
                self._catalog_phase = "settings-created"
                return "directory"
        if (op == "file.inspect_verified_rooted_directory" and child == _SETTINGS
                and self._catalog_phase == "settings-created"):
            child_id = self._verify_child(_SETTINGS, self._settings)
            self._catalog_phase = "settings-inspected"
            return child_id
        probe = op == "file.probe_verified_rooted_path" and (
            (child == _CATALOG and self._catalog_phase == "inspected") or
            (child == _PENSIEVE and self._catalog_phase == "listed") or
            (child == _SETTINGS and self._catalog_phase == "journal"))
        create = op == "file.create_verified_rooted_private_directory" and (
            (child == _CATALOG and self._catalog_phase == "missing") or
            (child == _SETTINGS and self._catalog_phase == "settings-missing"))
        if not (probe or create):
            raise ValueError("unexpected catalog operation or order")
        if create and self._restart is not None:
            raise ValueError("settings restart is read-only")
        self._catalog_phase = "spent"
        try:
            try:
                os.stat(child, dir_fd=self._state, follow_symlinks=False)
            except FileNotFoundError:
                if probe:
                    self._startup_identity()
                    self._catalog_phase = {_CATALOG: "missing", _PENSIEVE: "pensieve-missing",
                                           _SETTINGS: "settings-missing"}[child]
                    return "missing"
            else:
                raise ValueError("unexpected startup catalog entry")
            return self._create_child(identity, child)
        except OSError:
            raise ValueError("cannot securely create or inspect startup catalog") from None

    def _create_child(self, identity, child):
        parent = self._state
        stage = ".catalog-" + os.urandom(16).hex()
        os.mkdir(stage, 0o700, dir_fd=parent)
        fd = os.open(stage, _DIRECTORY, dir_fd=parent)
        published = False
        try:
            stamp = os.fstat(fd)
            if not _private_dir(stamp):
                raise ValueError("expected a private staged catalog directory")
            os.fsync(fd)
            named = os.stat(stage, dir_fd=parent, follow_symlinks=False)
            if (self._startup_identity() != identity or not _private_dir(named)
                    or not os.path.samestat(stamp, named)):
                raise ValueError("catalog changed before publication")
            _publish(parent, stage, child)
            published = True
            os.fsync(parent)
            named = os.stat(child, dir_fd=parent, follow_symlinks=False)
            if (self._startup_identity() != identity or not _private_dir(named)
                    or not os.path.samestat(stamp, named)):
                raise ValueError("catalog changed during publication")
            if child == _SETTINGS:
                self._settings = os.dup(fd)
                self._resources.callback(os.close, self._settings)
                self._catalog_phase = "settings-created"
            elif self._scenario in _CATALOG_SCENARIOS:
                # Retain the actual published inode across the guest round trip.
                self._catalog = os.dup(fd)
                self._resources.callback(os.close, self._catalog)
                if self._scenario == "catalog-seeded":
                    _seed_catalog(self._catalog)
                    self._verify_child(_CATALOG, self._catalog, _identity(stamp))
                self._catalog_phase = "created"
            return _identity(stamp)
        finally:
            try:
                if not published:
                    named = os.stat(stage, dir_fd=parent, follow_symlinks=False)
                    if os.path.samestat(os.fstat(fd), named):
                        os.rmdir(stage, dir_fd=parent)
            finally:
                os.close(fd)

    def _verify_child(self, child, descriptor, identity=None):
        self._startup_identity()
        try:
            held = os.fstat(descriptor)
            named = os.stat(child, dir_fd=self._state, follow_symlinks=False)
        except OSError:
            raise ValueError("private child directory removed") from None
        if not (_private_dir(held) and _private_dir(named) and os.path.samestat(held, named)
                and (identity is None or _identity(held) == identity)):
            raise ValueError("private child identity or permissions changed")
        return _identity(held)

    def list_catalog(self, root: str, identity: str, relative: str, limit: int) -> list[tuple[str, str, int, int]]:
        """Read the new catalog once, with the signed startup arguments."""
        if (self._scenario not in _CATALOG_SCENARIOS or self._catalog_phase != "created" or not self.starting
                or root != "/state/" + _CATALOG or relative != ""
                or type(limit) is not int or limit != _CATALOG_LIMIT):
            raise ValueError("outside verified catalog listing grant")
        try:
            self._verify_child(_CATALOG, self._catalog, identity)
            self._catalog_phase = "spent"
            entries = _directory_entries(self._catalog, limit)
            self._verify_child(_CATALOG, self._catalog, identity)
            self._catalog_phase = "listed"
            return entries
        except OSError:
            raise ValueError("cannot securely list startup catalog") from None

    def inspect_pensieve(self, root: str, identity: str, child: str) -> str:
        """Return the SDK's inspection error only for the verified missing child."""
        if (self._catalog_phase != "pensieve-missing" or root != "/state" or child != _PENSIEVE
                or identity != self._startup_identity()):
            raise ValueError("outside verified Pensieve inspection grant")
        self._catalog_phase = "spent"
        try:
            fd = os.open(_PENSIEVE, _DIRECTORY, dir_fd=self._state)
        except FileNotFoundError:
            self._startup_identity()
            self._catalog_phase = "pensieve-checked"
            return "file.inspect_verified_rooted_directory: cannot open the rooted directory without following links"
        except OSError:
            raise ValueError("cannot securely inspect Pensieve") from None
        os.close(fd)
        raise ValueError("unexpected Pensieve directory")

    def _inspect_vendor(self):
        if self._catalog_phase != "pensieve-checked":
            raise ValueError("unexpected vendor inspection")
        self._startup_identity()
        self._catalog_phase = "spent"
        try:
            with ExitStack() as cleanup:
                directory = self._root
                # The projection includes share/antimatter. Never consult the
                # ambient /share or follow a link out of the projection.
                for part in _VENDOR.lstrip("/").split("/"):
                    directory = os.open(part, _DIRECTORY, dir_fd=directory)
                    cleanup.callback(os.close, directory)
        except FileNotFoundError:
            self._startup_identity()
            self._catalog_phase = "profile"
            return 0, "file.inspect_rooted_directory: cannot open root directory"
        except OSError:
            raise ValueError("cannot securely inspect Pensieve vendor directory") from None
        raise ValueError("unexpected Pensieve vendor directory")

    def _require_missing_profile(self, name):
        if self._catalog_phase != "profile" or name in self._profile_reads:
            raise ValueError("unexpected profile check")
        self._startup_identity()
        try:
            os.stat(name, dir_fd=self._state, follow_symlinks=False)
        except FileNotFoundError:
            self._startup_identity()
            self._profile_reads.add(name)
            return
        except OSError:
            raise ValueError("cannot verify missing profile entry") from None
        raise ValueError("unexpected startup profile entry")

    def read_idle(self, root: str, identity: str, child: str, limit: int) -> str:
        if (root != "/state" or child != _IDLE or type(limit) is not int or limit != 4096
                or identity != self._startup_identity()):
            raise ValueError("outside verified idle preferences grant")
        self._require_missing_profile(_IDLE)
        return "file.read_rooted_snapshot: cannot open singly linked regular file"

    def journal_ready(self):
        """The controller validated the journal's sole 16-byte draw."""
        if self._catalog_phase != "profile" or self._profile_reads != _PROFILE_NAMES:
            raise ValueError("journal requires completed profile checks")
        self._startup_identity()
        self._catalog_phase = "journal"

    def _open_settings_lock(self, create):
        if self._catalog_phase != ("settings-lock-missing" if create else "settings-private"):
            raise ValueError("unexpected settings lock request")
        self._verify_child(_SETTINGS, self._settings)
        self._catalog_phase = "spent"
        if not create and self._restart is None:
            # This fixture admits only a fresh store. A pre-existing lock
            # must never be adopted, even when it looks private and usable.
            try:
                fd = os.open(_SETTINGS_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=self._settings)
            except FileNotFoundError:
                self._verify_child(_SETTINGS, self._settings)
                self._catalog_phase = "settings-lock-missing"
                return 0, _LOCK_ERROR + "cannot open lock file"
            except OSError:
                raise ValueError("cannot securely open settings lock") from None
            os.close(fd)
            raise ValueError("unexpected pre-existing settings lock")
        fd, error = _acquire(self._settings, create, _SETTINGS_LOCK)
        if error:
            raise ValueError("cannot acquire new private settings lock")
        self._resources.callback(os.close, fd)
        self._settings_lock = fd
        if not self.settings_locked:
            raise ValueError("settings directory or lock changed during acquisition")
        self._catalog_phase = "store-created" if self._restart is not None else "settings-locked"
        self._settings_token = next(_tokens)
        return self._settings_token, ""

    def _require_settings(self, path=_STORE_PATH):
        if self._scenario not in _SETTINGS_SCENARIOS or path != _STORE_PATH or not self.settings_locked:
            raise ValueError("outside locked settings grant")

    def settings_lock_held(self, token: int) -> tuple[int, str]:
        if self._surface is not None and self.engine_active:
            if type(token) is not int or token != self._settings_token:
                raise ValueError("wrong surface settings lock")
            self._relay_request("file.file_lock_is_held", "")
            return 1, ""
        if (self._relay_step is not None or type(token) is not int or token != self._settings_token
                or self._catalog_phase not in ("encode-migration", "migrated", "reopened")):
            raise ValueError("unexpected settings lock query")
        self._require_settings()
        if self._catalog_phase in ("migrated", "reopened"):
            self._final_queries += 1
        return 1, ""

    def _check_relay_dirs(self):
        for name, (fd, original) in self._relay_dirs.items():
            held = os.fstat(fd)
            named = os.stat(name, dir_fd=self._root, follow_symlinks=False)
            if not (_private_dir(held) and _generation(held) == original == _generation(named)):
                raise ValueError("relay fixture directory changed")

    def _require_relay(self):
        if (self._scenario not in _RELAY_SCENARIOS
                or self._catalog_phase != ("reopened" if self._restart else "migrated")
                or self._final_queries != (5 if self._restart else 2)
                or self._read_store() != (self._layout.store if self._layout and self._layout.published
                                          else self._obsolete.store if self._obsolete else MIGRATION_STORE)):
            raise ValueError("relay requires completed locked migration")
        self._check_relay_dirs()

    def relay_ready(self):
        self._require_relay()
        if self._relay_step is not None:
            raise ValueError("duplicate relay entropy request")
        self._relay_step = 0

    def _engine_steps(self):
        if self._scenario in _INDEX_SCENARIOS:
            if self._renderer_steps is None:
                raise ValueError("missing renderer setup")
            return self._renderer_steps
        if self._scenario in _REPEAT_SCENARIOS:
            return _REPEAT_STEPS
        if self._scenario in _HEALTH_SCENARIOS:
            return _HEALTH_STEPS
        return _MOVIE_STEPS if self._scenario in _MOVIE_SCENARIOS else _ENGINE_STEPS

    def _relay_request(self, op, path):
        self._require_relay()
        if self._relay_step is None:
            raise ValueError("relay not initialized")
        steps, index = _RELAY_STEPS, self._relay_step
        if self._scenario in _ENGINE_SCENARIOS and index >= _AFTER_SEARCH:
            steps = self._engine_steps()
            index -= _AFTER_SEARCH
        if index >= len(steps) or (op, path) != steps[index]:
            raise ValueError("unexpected relay lookup")
        if not path:
            # The controller samples the clock or waits on the listener
            # only after the ordered check and identity verification.
            self._startup_identity()
            value = 0
        elif self._layout and path == _SETTINGS_PATH:
            self._verify_child(_SETTINGS, self._settings)
            value = 1
        elif self._layout and (path in (_STORE_PATH, self._layout.path)
                               or (self._obsolete and path == self._obsolete.path)):
            # These calls check their operands and pinned files in the
            # corresponding settings or layout handler.
            value = 0
        elif self._layout and op == "checksum.sha256_hex" and type(path) is bytes:
            value = sha256(path).hexdigest()
        elif path == "/state" and op in ("file.inspect_rooted_directory", "file.is_private_directory"):
            identity = self._startup_identity()
            value = identity if op == "file.inspect_rooted_directory" else 1
        elif (self.short_history or self.checkpoint) and path == _HISTORY_PATH:
            self._startup_identity()
            self._verify_setup()
            value = int(self._history is not None)
        elif self.short_setup and path in ("/state/setup.json", "/state/user.json"):
            self._startup_identity()
            self._verify_setup()
            value = int(path == "/state/setup.json" or self._user is not None)
        elif path == "/state/setup.json" or op == "file.read_rooted_snapshot":
            self._startup_identity()
            self._verify_setup()
            value = 0
        elif path == "/runtime":
            fd, _ = self._relay_dirs["runtime"]
            value = 1 if op == "file.is_private_directory" else _identity(os.fstat(fd))
        elif op == "checksum.sha256_hex":
            value = sha256(path.encode()).hexdigest()
        elif path.startswith(("/usr/bin/", "/bin/")):
            # The exact candidate must match the next signed step. This is
            # metadata only. Never start a tool or search the host PATH.
            if path.endswith("/beholdd"):
                if os.path.lexists(path):
                    raise ValueError("engine fixture requires absent system Beholdd")
                value = 0
            else:
                value = int(os.path.isfile(path) and os.access(path, os.X_OK, effective_ids=True))
                if value and path.startswith("/usr/bin/"):
                    self._relay_step += 1  # No /bin fallback after a match.
        else:
            # An absent first component proves the candidate cannot exist.
            # Never resolve virtual absolute names on the host.
            _, parent, name, *_ = path.split("/")
            directory = self._state if parent == "state" else self._relay_dirs["home"][0]
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                value = 0
            else:
                raise ValueError("unexpected relay fixture entry")
        if op == "file.probe_verified_rooted_path":
            self._startup_identity()
            value = "file" if path == "/state/setup.json" else "missing"
        self._relay_step += 1
        return value, ""

    def surface_request(self, channel, layout=None):
        """Bind this turn to one ordered guest bridge call instead of a static file."""
        if (not self._surface or channel != self._surface[0] or not self.engine_active
                or "index.html" in self._pending_reads):
            raise ValueError("unexpected live surface request")
        self._require_relay()
        self._verify_setup()
        steps = self._renderer_steps
        cursor = self._relay_step - _AFTER_SEARCH
        target = cursor + len(_HTTP_REQUEST) - _HTTP_REQUEST.index(("net.received", "")) - 1
        if (steps[cursor - 1:cursor] != (("net.received", ""),)
                or steps[target:target + 1] != (("file.read_rooted_snapshot", "/renderer/"),)):
            raise ValueError("surface read outside guest request")
        if self.short_history or (self.checkpoint and channel == "conversations:save"):
            if layout is not None:
                raise ValueError("unexpected conversation payload")
            exists = ("file.exists", _HISTORY_PATH)
            actions = (exists,)
            if channel == "conversations:save":
                actions += (exists,)
            if self.setup_phase != "history_save":
                actions += (("file.is_private_regular_file", _HISTORY_PATH), ("file.read_regular_bytes", _HISTORY_PATH))
            if self.fallback_checkpoint:
                # This is the sole WebView turn allowed to replace conversation history.
                if not self._history or self._history[1] != self._expected_history(7):
                    raise ValueError("wrong selection before fallback")
                actions += (("file.write_bytes_durable", _HISTORY_PATH),)
            elif self.setup_phase in HISTORY_EDITS:
                # Only the first request can replace the previous generation.
                # The stale edit or following load must read that exact result.
                replacing = len(self._surface) == 2 and not self.replay_read_only
                prior = self.history_revision - 1 if replacing else self.history_revision
                if not self._history or self._history[1] != self._expected_history(prior):
                    raise ValueError("wrong conversation revision before edit")
                if replacing:
                    actions += (("file.write_bytes_durable", _HISTORY_PATH),)
            elif self.setup_phase == "history_save" and channel == "conversations:save":
                actions += (("file.write_bytes_durable", _HISTORY_PATH),)
        elif self.short_setup:
            if layout is not None:
                raise ValueError("unexpected preference payload")
            path = "/state/" + channel.split(":")[0] + ".json"
            actions = (("file.exists", path),)
            if channel == "user:set":
                actions += (("std_time.now", ""), ("file.write_bytes_durable", path))
            else:
                actions += (("file.is_private_regular_file", path), ("file.read_rooted_snapshot", path))
            if channel == "setup:complete":
                actions += (("std_time.now", ""), ("file.inspect_rooted_directory", "/state"),
                            ("file.probe_verified_rooted_path", path),
                            ("file.read_versioned_rooted_snapshot", path),
                            ("file.replace_versioned_owned_rooted_file", path))
        elif channel == "surface:commit-layout":
            if not self.edit_layouts:
                self._layout = _Layout(layout)
                actions = self._layout.steps
            elif self._layout.version == 1 and layout == self.edit_layouts[0]:
                self._obsolete = self._layout
                self._layout = _Layout(layout, 2, self._obsolete)
                actions = self._layout.steps
            elif (self._layout.version == 2 and self._layout.published and not self._obsolete
                  and layout == self.edit_layouts[1]):
                # A stale write may inspect the version but cannot publish.
                actions = (("file.file_lock_is_held", ""),)
            else:
                raise ValueError("unexpected edit payload")
        elif self.restored_layout and channel == "surface:open-layout" and layout is None:
            actions = self._layout.reopen_steps
        elif layout is None:
            actions = (("file.file_lock_is_held", ""), ("file.exists", "/state/" + _SURFACE_FILES[channel]))
        else:
            raise ValueError("unexpected layout payload")
        self._renderer_steps = steps[:target] + actions + steps[target+1:]
        self._surface.pop(0)

    @property
    def recovery_pending(self):
        return bool(self._recovery)

    def recover_history(self, op, path, limit):
        # The application looks for interrupted remote turns before listen.
        # Only the server lock exists at that point. Recheck the generation
        # handed off by the previous launch on each step, including the read.
        if (not self._recovery or self._recovery[0] != op or path != _HISTORY_PATH or
                not self._history or not self.starting or self._settings_lock is not None or
                type(limit) is not int or limit != (32505856 if op == "file.read_regular_bytes" else 0)):
            raise ValueError("unexpected conversation recovery")
        self._startup_identity()
        self._verify_setup()
        value = self._verify_record(_HISTORY_NAME, self._history, contents=True) if limit else 1
        self._recovery = self._recovery[1:]
        return value, ""

    def write_history(self, path, data, replace):
        editing = self.setup_phase in HISTORY_EDITS or self.fallback_checkpoint
        if (self.replay_read_only or path != _HISTORY_PATH or type(data) is not bytes
                or len(data) > 768 or replace is not editing
                or data != self._expected_history()
                or (editing and (not self._history or
                                 self._history[1] != self._expected_history(self.history_revision - 1)))
                or (not editing and (self.setup_phase != "history_save" or self._history is not None))):
            raise ValueError("unexpected conversation publication")
        self._relay_request("file.write_bytes_durable", path)
        self._history = self._publish_preference(_HISTORY_NAME, data, replaced=self._history)
        return 1, ""

    def read_history(self, path, limit):
        if ((self.setup_phase not in (*HISTORY_EDITS, "history_read", "history_fallback_read") and not self.checkpoint)
                or path != _HISTORY_PATH or type(limit) is not int
                or limit != 32505856 or not self._history or not 0 < len(self._history[1]) <= 768):
            raise ValueError("unexpected conversation read")
        self._relay_request("file.read_regular_bytes", path)
        return self._verify_record(_HISTORY_NAME, self._history, contents=True)

    def _expected_history(self, revision=None):
        if revision is None:
            revision = self.history_revision
        return _history_bytes(revision, bookmark=self.message_bookmark, draft_revisions=self.draft_revisions,
                              multiline_draft=self.multiline_draft, empty_selection=self.empty_selection,
                              selection_fallback=self.selection_fallback, selection_switch=self.selection_switch)

    def _expected_history_reply(self):
        return b'{"ok":true,"result":' + self._expected_history() + b'}'

    def history_response(self, channel):
        self._require_relay()
        self._verify_setup()
        if self.setup_phase in HISTORY_EDITS and self.setup_phase != "history_edit":
            save = (bool(self._surface) or self.setup_phase in ("history_clear", "history_unpin", "history_newer")
                    or (self.setup_phase == "history_bookmark" and not self.remove_bookmark))
            expected = "conversations:save" if save else "conversations:load"
            if channel != expected or not self._history or self._history[1] != self._expected_history():
                raise ValueError("wrong draft turn or generation")
            if save:
                return _receipt_reply(json.loads(self._history[1]))
        saved = self.setup_phase != "history_save" or channel == "conversations:save"
        if (not self.short_history or bool(self._history) != saved or
                channel not in ("conversations:load", "conversations:save") or
                (self.setup_phase in ("history_read", "history_fallback_read") and channel != "conversations:load") or
                (self.setup_phase == "history_edit" and channel != "conversations:save")):
            raise ValueError("wrong conversation turn")
        reply = b'{"ok":true,"result":' + (self._history[1] if saved else _history_bytes(0)) + b'}'
        if self.setup_phase != "history_save" and reply != self._expected_history_reply():
            raise ValueError("wrong saved conversation revision")
        return reply

    def history_evidence(self):
        if not self.conversation_restart or not self._history or self.recovery_pending:
            raise ValueError("missing conversation snapshot")
        self._require_relay()
        self._verify_setup()
        witness, data = self._history
        if data != self._expected_history():
            raise ValueError("unexpected final conversation revision")
        return dict(bytes=len(data), sha256=sha256(data).hexdigest(), mode=0o600,
                    modified_ms=witness[7] // 1_000_000, value=json.loads(data))

    def preference_time(self, stamp):
        if self.setup_phase == "save":
            self._stamp = stamp

    def _revision(self, info):
        # SDK workspace_path_revision deliberately excludes parent timestamps.
        parent = os.fstat(self._state)
        fields = (_identity(parent), parent.st_dev, parent.st_ino, info.st_dev, info.st_ino,
                  info.st_mode, info.st_uid, info.st_gid, info.st_size, *divmod(info.st_mtime_ns, 10**9),
                  *divmod(info.st_ctime_ns, 10**9), "setup.json")
        return sha256(":".join(map(str, fields)).encode()).hexdigest()

    def check_setup_target(self, root, identity, name, limit):
        if (self.setup_phase != "save" or root != "/state" or name != "setup.json"
                or limit != 32768 or identity != self._startup_identity()):
            raise ValueError("outside setup grant")

    def preference_snapshot(self, name, limit, *, versioned=False):
        if (not self.short_setup or name not in ("setup.json", "user.json") or type(limit) is not int
                or limit != 32768 or (versioned and (self.setup_phase != "save" or name != "setup.json"))):
            raise ValueError("unexpected preference snapshot")
        op = "file.read_versioned_rooted_snapshot" if versioned else "file.read_rooted_snapshot"
        self._relay_request(op, "/state/" + name)
        record = self._setup if name == "setup.json" else self._user
        if not record or not 0 < len(record[1]) <= 768:
            raise ValueError("missing or oversized preference")
        info = self._verify_record(name, record)
        return record[1], info.st_mtime_ns // 1_000_000, self._revision(info) if versioned else ""

    def _refresh_state(self):
        current = _generation(os.fstat(self._state))
        if current[:6] != self._restart["state"][:6]:
            raise ValueError("changed preference parent")
        self._restart["state"] = current

    def _publish_preference(self, name, data, *, replaced=None, previous=None):
        # Only the fixed, private disposable profile is writable. Hold both
        # application locks and revalidate the names after staging the bytes.
        with ExitStack() as resources:
            if replaced:
                old = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._state)
                resources.callback(os.close, old)
                fcntl.flock(old, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stage = ".setup-" + os.urandom(16).hex()
            fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self._state)
            resources.callback(os.close, fd)
            # The private tree is discarded on any failure. No retries or
            # cleanup by name after a failed generation check.
            if os.write(fd, data) != len(data):
                raise ValueError("short preference publication")
            os.fsync(fd)
            self._refresh_state()
            self._require_relay()
            self._verify_setup()
            held = os.fstat(fd)
            if (not _private_file(held) or
                    _generation(os.stat(stage, dir_fd=self._state, follow_symlinks=False)) != _generation(held)):
                raise ValueError("changed staged preference")
            if replaced:
                info = os.fstat(old)
                if _generation(info) != replaced[0]:
                    raise ValueError("changed preference generation")
                if name == "setup.json" and previous != (sha256(replaced[1]).hexdigest(), self._revision(info)):
                    raise ValueError("changed setup version")
                os.replace(stage, name, src_dir_fd=self._state, dst_dir_fd=self._state)
            else:
                _publish(self._state, stage, name)
            os.fsync(self._state)
            self._refresh_state()
            record = _generation(os.fstat(fd)), data
            self._verify_record(name, record)
            return record

    def write_preference(self, path, data, replace):
        if (self.setup_phase != "save" or not self._stamp or type(data) is not bytes
                or not 0 < len(data) <= 768):
            raise ValueError("unexpected preference publication")
        if path == "/state/user.json" and replace is True and not self._user:
            value = dict(about="", name="Ada", pronouns="", updatedAt=self._stamp)
            expected = json.dumps(value, separators=(",", ":")).encode()
            if data != expected:
                raise ValueError("wrong user edit")
            self._relay_request("file.write_bytes_durable", path)
            self._stamp = None
            self._user = self._publish_preference("user.json", data)
            return 1, ""
        raise ValueError("unexpected user edit")

    def replace_setup(self, data, previous):
        if (self.setup_phase != "save" or not self._user or not self._stamp or not previous
                or type(data) is not bytes or not 0 < len(data) <= 768 or self._setup[1] != self._initial_setup):
            raise ValueError("unexpected setup completion")
        value = json.loads(self._initial_setup)
        value.update(completedAt=self._stamp, showOnStartup=False)
        expected = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        if data != expected:
            raise ValueError("wrong setup completion")
        self._relay_request("file.replace_versioned_owned_rooted_file", "/state/setup.json")
        self._stamp = None
        self._setup = self._publish_preference("setup.json", data, replaced=self._setup, previous=previous)
        return self._revision(self._verify_record("setup.json", self._setup))

    def preference_response(self, channel):
        self._require_relay()
        self._verify_setup()
        record = self._user if channel in ("user:set", "user:get") else self._setup
        if not self.short_setup or not record or (record is self._setup and record[1] == self._initial_setup):
            raise ValueError("missing saved preference")
        return b'{"ok":true,"result":' + record[1].removesuffix(b"\n") + b'}'

    def preferences_evidence(self):
        if not self.setup_phase or not self._user or self._setup[1] == self._initial_setup:
            raise ValueError("incomplete setup publication")
        self._require_relay()
        self._verify_setup()
        return {key: dict(bytes=len(data), sha256=sha256(data).hexdigest(), mode=0o600,
                          modified_ms=witness[7] // 1_000_000, value=json.loads(data))
                for key, (witness, data) in (("setup", self._setup), ("user", self._user))}

    def index_snapshot(self, child, limit):
        if (self._scenario not in _INDEX_SCENARIOS or type(child) is not str or
                type(limit) is not int or limit != 2097152):
            raise ValueError("unexpected renderer snapshot")
        if self._scenario in _LIVE_SCENARIOS:
            if child not in self._pending_reads or ("index.html" in self._pending_reads) != (child == "index.html"):
                raise ValueError("unexpected live renderer snapshot")
            self._relay_request("file.read_rooted_snapshot", "/renderer/" + (child if child == "index.html" else ""))
            self._pending_reads.remove(child)
        else:
            self._relay_request("file.read_rooted_snapshot", "/renderer/" + child)

    def movie_event(self, op):
        if self._scenario not in _MOVIE_SCENARIOS or (op != "std_time.now" and not op.startswith("net.")):
            raise ValueError("unexpected movie event")
        self._relay_request(op, "")

    def engine_manifest(self, path, limit):
        if (self._scenario not in _ENGINE_SCENARIOS or path != _MANIFEST
                or type(limit) is not int or limit != 65536):
            raise ValueError("invalid engine manifest request")
        # The held state directory has no vendor entry. Preserve the SDK's
        # error variant rather than returning a successful empty byte array.
        self._relay_request("file.read_regular_bytes", path)
        return 0, "file.read_regular_bytes: cannot open a no-follow regular file"

    @property
    def engine_active(self):
        return (self._scenario in _ENGINE_SCENARIOS and self._relay_step is not None
                and self._relay_step >= _AFTER_SEARCH)

    def relay_search(self):
        self._require_relay()
        if self._relay_step is None or not len(_RELAY_STEPS) <= self._relay_step < _AFTER_SEARCH:
            raise ValueError("unexpected relay pattern search")
        self._relay_step += 1

    def settings_digest(self, data: bytes) -> str:
        self._require_settings()
        if self._relay_step is not None and type(data) is bytes and data == b"/state":
            return self._relay_request("checksum.sha256_hex", "/state")[0]
        if self._layout and self.engine_active and type(data) is bytes:
            return self._relay_request("checksum.sha256_hex", data)[0]
        expected, phase = _DIGESTS.get(self._catalog_phase, (None, None))
        if self.restored_layout:
            if self._catalog_phase == "decode-migration":
                expected = self._layout.store[:-64]
            elif self._catalog_phase == "verify-migration":
                expected = self._layout.store
        if type(data) is not bytes or data != expected:
            raise ValueError("unexpected settings checksum")
        self._catalog_phase = phase
        return sha256(data).hexdigest()

    def _read_store(self):
        """Read the published inode under both locks, checking its name and generation."""
        self._require_settings()
        if self._store_fd is None:
            raise ValueError("no settings publication")
        try:
            return self._checked_bytes(self._store_fd, _SETTINGS_FILE, self._store_data)
        except OSError:
            raise ValueError("cannot verify published settings") from None

    def _checked_bytes(self, fd, name, expected):
        def generation():
            held = os.fstat(fd)
            named = os.stat(name, dir_fd=self._settings, follow_symlinks=False)
            if not (_private_file(held) and _private_file(named) and os.path.samestat(held, named)
                    and held.st_size == named.st_size == len(expected)
                    and held.st_mtime_ns == named.st_mtime_ns and held.st_ctime_ns == named.st_ctime_ns):
                raise ValueError("settings file changed")
            return held.st_mtime_ns, held.st_ctime_ns

        before = generation()
        data = os.pread(fd, len(expected) + 1, 0)
        if data != expected or generation() != before:
            raise ValueError("settings bytes changed")
        self._require_settings()
        return data

    def private_settings(self, path: str) -> tuple[int, str]:
        self._require_settings(path)
        if self._layout and self.engine_active:
            self._relay_request("file.is_private_regular_file", path)
            self._read_store()
            return 1, ""
        phases = {"store-created": "read-store", "check-file": "reread"}
        if self._catalog_phase not in phases:
            raise ValueError("unexpected settings inspection")
        self._read_store()
        self._catalog_phase = phases[self._catalog_phase]
        return 1, ""

    def read_settings(self, path: str, limit: int) -> bytes:
        self._require_settings(path)
        if self._layout and self.engine_active and type(limit) is int and limit == 262144:
            self._relay_request("file.read_regular_bytes", path)
            return self._read_store()
        phases = {"read-store": "store-read", "reread": "reread-store"}
        if self._catalog_phase not in phases or type(limit) is not int or limit != 262144:
            raise ValueError("unexpected settings read")
        data = self._read_store()
        self._catalog_phase = "decode-migration" if self._restart is not None else phases[self._catalog_phase]
        return data

    def settings_evidence(self) -> dict:
        data = self._read_store()
        if data[-64:] != sha256(data[:-64]).hexdigest().encode():
            raise ValueError("settings checksum mismatch")
        if self._scenario in _INDEX_SCENARIOS:
            self._verify_setup()
            if self._scenario in _LIVE_SCENARIOS and (self._pending_reads or self._surface or self.recovery_pending):
                raise ValueError("incomplete live renderer session")
        if self._layout:
            self.layout_evidence()
        if self._scenario in _RELAY_SCENARIOS:
            self._require_relay()
            if self._scenario in _ENGINE_SCENARIOS:
                steps = self._engine_steps()
                if self._relay_step != _AFTER_SEARCH + len(steps):
                    raise ValueError("incomplete engine startup")
            elif self._relay_step not in (len(_RELAY_STEPS), _AFTER_SEARCH):
                raise ValueError("incomplete relay startup")
        if self._scenario in _SETTINGS_SCENARIOS and self._restart is None and self._catalog_phase == "migrated":
            self._verify_child(_CATALOG, self._catalog)
            self._handoff = self._generations()
        elif self._restart is not None and self._catalog_phase != "reopened":
            raise ValueError("settings restart verification incomplete")
        elif self.short_setup or self.short_history or self.fallback_checkpoint:
            if self.short_history or self.fallback_checkpoint:
                self.history_evidence()
            self.preferences_evidence()
            self._check_restart()
            self._handoff = self._generations()
        elif self.edit_layouts:
            if self._layout.version != 2 or self._obsolete:
                raise ValueError("incomplete layout edit")
            self._check_restart()
            self._handoff = self._generations()
        return {"private": True, "lock_held": True, "published_bytes": len(data),
                "published_sha256": sha256(data).hexdigest(), "checksum_verified": True}

    def write_settings(self, path: str, data: bytes, replace: bool) -> tuple[int, str]:
        """Publish one guest-encoded snapshot, following secure_file_io.cpp."""
        self._require_settings(path)
        if self._layout:
            layout = self._layout
            if (layout.fd is None or layout.published or replace is not True
                    or type(data) is not bytes or data != layout.store or (self._restart and not self._obsolete)):
                raise ValueError("unexpected layout settings")
            self._checked_bytes(layout.fd, layout.name, layout.data)
            self._relay_request("file.write_bytes_durable", path)
            result = self._publish(_SETTINGS_FILE, data, True)
            layout.published = result == (1, "")
            return result
        if (self._restart is not None or type(replace) is not bool or type(data) is not bytes
                or self._catalog_phase != ("replace-store" if replace else "create-store")
                or data != (MIGRATION_STORE if replace else INITIAL_STORE)):
            raise ValueError("unexpected settings publication")
        self._catalog_phase = "spent"
        result = self._publish(_SETTINGS_FILE, data, replace)
        if result == (1, ""):
            self._catalog_phase = "migrated" if replace else "store-created"
        return result

    def _layout_target(self, root, identity, name):
        if not self._layout or root != _SETTINGS_PATH or name != self._layout.name:
            raise ValueError("outside layout grant")
        self._verify_child(_SETTINGS, self._settings, identity)

    def create_layout(self, root, identity, name, data):
        self._layout_target(root, identity, name)
        layout = self._layout
        if ((self._restart and not self._obsolete) or layout.fd is not None
                or type(data) is not bytes or data != layout.data):
            raise ValueError("unexpected layout publication")
        self._relay_request("file.create_verified_rooted_file", layout.path)
        return self._publish(name, data, False)

    def read_layout(self, root, identity, name, limit):
        self._layout_target(root, identity, name)
        if not self.restored_layout or type(limit) is not int or limit != 921600:
            raise ValueError("unexpected layout snapshot")
        layout = self._layout
        self._relay_request("file.read_verified_rooted_snapshot_with_permissions", layout.path)
        data = self._checked_bytes(layout.fd, layout.name, layout.data)
        return data, os.fstat(layout.fd).st_mtime_ns // 1_000_000

    def open_removal(self, root, identity, name, limit):
        old = self._obsolete
        if (not old or not self._layout.published or self._removal is not None
                or root != _SETTINGS_PATH or name != old.name or type(limit) is not int or limit != 921600):
            raise ValueError("outside obsolete layout grant")
        self._verify_child(_SETTINGS, self._settings, identity)
        self._relay_request("file.rooted_stage_removal_open", old.path)
        self._checked_bytes(old.fd, old.name, old.data)
        self._removal = next(_tokens)
        return self._removal

    def unlink_layout(self, token):
        old = self._obsolete
        if not old or type(token) is not int or token != self._removal:
            raise ValueError("wrong obsolete layout handle")
        self._removal = None
        self._relay_request("file.rooted_stage_unlink_file", old.path)
        self.layout_evidence()
        self._checked_bytes(old.fd, old.name, old.data)
        os.unlink(old.name, dir_fd=self._settings)
        os.fsync(self._settings)
        if os.fstat(old.fd).st_nlink:
            raise ValueError("obsolete layout still linked")
        del self._restart[old.name]
        self._obsolete = None
        self._changed_directory()
        self._check_restart()
        return old.path

    def layout_evidence(self):
        layout = self._layout
        if not layout or not layout.published or self._read_store() != layout.store:
            raise ValueError("missing layout publication")
        self._checked_bytes(layout.fd, layout.name, layout.data)
        return dict(version=layout.version, path=layout.path, bytes=len(layout.data), sha256=layout.digest, mode=0o600,
                    modified_ms=os.fstat(layout.fd).st_mtime_ns // 1_000_000)

    def _publish(self, target, data, replace):
        directory = self._settings
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        reason = "cannot create staging file"
        try:
            for _ in range(128):
                stage = ".settings-" + os.urandom(16).hex()
                try:
                    fd = os.open(stage, flags, 0o600, dir_fd=directory)
                    break
                except FileExistsError:
                    continue
            else:
                return 0, _WRITE_ERROR + reason
            self._resources.callback(os.close, fd)
            try:
                self._changed_directory()
                reason = "cannot secure staging file"
                os.fchmod(fd, 0o600)
                reason = "staging write failed"
                offset = 0
                while offset < len(data):
                    written = os.write(fd, data[offset:])
                    if written <= 0:
                        return 0, _WRITE_ERROR + reason
                    offset += written
                reason = "staging flush failed"
                os.fsync(fd)
                reason = "destination or staging path changed before publication"
                self._checked_bytes(fd, stage, data)
                if replace:
                    self._read_store()
                    if self._layout:
                        self._checked_bytes(self._layout.fd, self._layout.name, self._layout.data)
                reason = "cannot publish staging file"
                if replace:
                    os.replace(stage, target, src_dir_fd=directory, dst_dir_fd=directory)
                else:
                    try:
                        os.link(stage, target, src_dir_fd=directory,
                                dst_dir_fd=directory, follow_symlinks=False)
                    except FileExistsError:
                        return 0, _WRITE_ERROR + "destination already exists"
                # Once the new generation is visible even an error during
                # cleanup cannot safely imply that publication was rolled back.
                reason = "publication durability uncertain"
            finally:
                # Never unlink a substituted name. A successful rename already
                # consumed the temporary name. A link must lose its second name.
                try:
                    named = os.stat(stage, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    if os.path.samestat(os.fstat(fd), named):
                        os.unlink(stage, dir_fd=directory)
            os.fsync(directory)
            reason = "file published, but its generation could not be confirmed"
            if self.edit_layouts:
                self._changed_directory()
                self._restart[target] = _generation(os.fstat(fd))
            if target == _SETTINGS_FILE:
                self._store_fd = fd
            else:
                self._layout.fd = fd
            self._checked_bytes(fd, target, data)
        except OSError:
            return 0, _WRITE_ERROR + reason
        if target == _SETTINGS_FILE:
            self._store_data = data
        return 1, ""

    def request(self, op: str, path: str, create: bool = False) -> tuple[int | str, str]:
        if self._resources is None or type(create) is not bool or not _private_dir(os.fstat(self._root)):
            raise ValueError("inactive or invalid state grant")
        if self._relay_step is not None:
            if create or not path or op in ("checksum.sha256_hex", "file.read_regular_bytes",
                                           "file.probe_verified_rooted_path", "file.read_rooted_snapshot"):
                raise ValueError("invalid relay file request")
            return self._relay_request(op, path)
        if self._restart is not None:
            self._check_restart()
            if create:
                raise ValueError("settings restart cannot create locks")
            if op == "file.create_private_directory" and path == "/state":
                return 0, "file.create_private_directory: entry already exists"
            if path == "/state/" + _CATALOG:
                child = self._verify_child(_CATALOG, self._catalog)
                if op == "file.is_private_directory" and self._catalog_phase == "catalog-found":
                    self._catalog_phase = "catalog-private"
                    return 1, ""
                if op == "file.inspect_rooted_directory" and self._catalog_phase == "catalog-private":
                    self._catalog_phase = "catalog-inspected"
                    return child, ""
                raise ValueError("unexpected existing catalog check")
        if op == "file.acquire_file_lock" and path == _SETTINGS_PATH + "/" + _SETTINGS_LOCK:
            return self._open_settings_lock(create)
        if self.starting and not create:
            if op == "file.is_private_directory" and path == _SETTINGS_PATH:
                if self._catalog_phase == "check-directory":
                    self._require_settings()
                    self._catalog_phase = "check-file"
                    return 1, ""
                if self._catalog_phase != "settings-inspected":
                    raise ValueError("unexpected settings directory request")
                self._verify_child(_SETTINGS, self._settings)
                self._catalog_phase = "settings-private"
                return 1, ""
            if op == "file.inspect_rooted_directory" and path == _VENDOR:
                return self._inspect_vendor()
            if op == "file.exists" and path == "/state/" + _SCHEDULE:
                self._require_missing_profile(_SCHEDULE)
                return 0, ""
            # Match the SDK's default PATH search. Never execute the candidate.
            if op == "file.is_executable" and path in ("/usr/bin/git", "/bin/git"):
                self._startup_identity()
                return int(os.path.isfile(path) and os.access(path, os.X_OK, effective_ids=True)), ""
            if op == "file.inspect_rooted_directory" and path == "/state":
                identity = self._startup_identity()
                if self._catalog_phase is None:
                    self._catalog_phase = "inspected"
                elif self._catalog_phase == "catalog-inspected":
                    self._catalog_phase = "created"
                return identity, ""
        if op == "file.acquire_file_lock":
            if (path != "/state/.server.lock" or not self._checked or self._state is None
                    or not _private_dir(self._status())):
                raise ValueError("lock outside checked private state")
            if self.locked:
                # A second request cannot move an acquired grant to a new inode.
                try:
                    visible = os.stat(_LOCK, dir_fd=self._state, follow_symlinks=False)
                except OSError:
                    raise ValueError("state lock removed") from None
                if not os.path.samestat(visible, os.fstat(self._lock)):
                    raise ValueError("state lock replaced")
            fd, error = _acquire(self._state, create)
            if error:
                return 0, error
            self._resources.callback(os.close, fd)
            self._lock = fd
            self._check_restart()
            return next(_tokens), ""

        if op == "file.exists" and not create and (path == "/state/conversations.json" or
                (self._scenario in _LISTENER_SCENARIOS and path == "/state/update-settings.json")):
            if not self.locked or not _private_dir(self._status()):
                raise ValueError("snapshot check requires a locked private directory")
            try:
                os.stat(path.removeprefix("/state/"), dir_fd=self._state, follow_symlinks=False)
            except FileNotFoundError:
                return 0, ""
            raise ValueError("unexpected snapshot in empty state fixture")
        if path != "/state" or create:
            raise ValueError("outside state grant")
        if op == "file.exists":
            try:
                info = self._status()
            except OSError:
                return 0, ""
            return int(info is not None and stat.S_ISREG(info.st_mode)), ""
        if op == "file.create_private_directory":
            try:
                if self._state is not None:
                    self._status()  # Never rebind a removed or replaced grant.
                self._mkdir(self._resources)
            except FileExistsError:
                return 0, "file.create_private_directory: entry already exists"
            except OSError:
                return 0, "file.create_private_directory: cannot create directory"
            return 1, ""
        if op == "file.is_private_directory":
            self._checked = False
            try:
                info = self._status()
            except OSError:
                info = None
            if info is None:
                return 0, "file.is_private_directory: cannot inspect entry"
            self._checked = _private_dir(info)
            return int(self._checked), ""
        raise ValueError("operation outside state grant")
