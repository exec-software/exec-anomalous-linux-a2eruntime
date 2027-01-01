#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Compare guest health or renderer HTTP replies with Linux before and after restart."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from repeat_linux import (BOOKMARK_CHECKPOINT_PAYLOAD, BOOKMARK_HISTORY, BOOKMARK_PAYLOAD, BOOKMARK_PHASES, CHECKPOINT,
                          CLEAR_PAYLOAD, CLEAR_REPLY, COMMIT, COMMITTED, COMPLETION,
                          CONFLICT, DRAFT_PAYLOAD, DRAFT_REPLY, EDITED, EMPTY_HISTORY, HISTORY, HISTORY_PATCH,
                          EMPTY_SELECTED_HISTORY, EMPTY_SELECTION_PAYLOADS,
                          FALLBACK_HISTORY, FALLBACK_PAYLOADS, FALLBACK_PENDING_HISTORY, FALLBACK_PHASES,
                          FALLBACK_REPLY,
                          FRESH_HISTORY, FRESH_PAYLOAD, MULTILINE_CHECKPOINT_PAYLOAD, MULTILINE_HISTORY,
                          MULTILINE_PAYLOAD, NEWER_HISTORY, NEWER_PAYLOAD, OPEN_LAYOUT, RENAMED_HISTORY, RENAME_PAYLOAD,
                          RENAME_PHASES, RENAME_REPLY, REVISIONS_PHASES, SELECTED_HISTORY, SELECTION_PAYLOADS,
                          SELECTION_REPLY, STALE_RENAME_PHASES, STALE_SELECTION_PHASES,
                          STALE_PAYLOAD, STALE_PHASES, STALE_REPLY, SURFACE_BODIES, SURFACE_FILES,
                          SWITCH_HISTORY, SWITCH_PAYLOADS, SWITCH_PHASES, SWITCH_REPLY,
                          UNICODE_ESCAPES_PAYLOAD, UNPIN_HISTORY, UNPIN_PAYLOAD, UNPIN_PHASES, UNPIN_REPLY,
                          check_linux, checkpoint_payload, compact_reply,
                          edited_layout, history_value, layout_evidence, layout_store, message_patch, preference_body,
                          preference_bytes, read_renderer, reopened_body)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a2e import reliquary
from a2e.probe_state import INITIAL_STORE, MIGRATION_STORE


# The bookmark server has different posts in v29 and v30. Never infer its
# second request from the phase name or from the received network trace.
HISTORY_READS = ("history_read", "history_fallback_read")
HISTORY_ACTIONS = (STALE_PHASES.keys() | BOOKMARK_PHASES.keys() | UNPIN_PHASES.keys()
                   | FALLBACK_PHASES.keys() | SWITCH_PHASES.keys())
HISTORY_EDITS = HISTORY_ACTIONS - HISTORY.keys() - {"history_fallback_read"}
DRAFT_REVISION_PHASES = ("history_newer", "history_stale", "history_fresh", "history_rename",
                         "history_rename_replay", *SELECTION_PAYLOADS, *SWITCH_PAYLOADS, *HISTORY_READS)
SELECTION_REPLAYS = SELECTION_PAYLOADS.keys() - {"history_select"}
# The switch itself starts from revision 7. Only its response and later launches see revision 8.
SWITCH_RESULTS = (*SWITCH_PAYLOADS, "history_read", "restart")


def history_channels(phase, remove_bookmark, draft_revisions=False, thread_rename=False, stale_rename=False,
                     stale_selection=False, selection_fallback=False, selection_switch=False):
    if selection_switch:
        return SWITCH_PHASES.get(phase, ())
    if selection_fallback:
        return FALLBACK_PHASES.get(phase, ())
    if stale_selection:
        return STALE_SELECTION_PHASES.get(phase, ())
    if stale_rename:
        return STALE_RENAME_PHASES.get(phase, ())
    if thread_rename:
        return RENAME_PHASES.get(phase, ())
    if draft_revisions:
        return REVISIONS_PHASES.get(phase, ())
    if remove_bookmark:
        return UNPIN_PHASES.get(phase, ())
    return BOOKMARK_PHASES.get(phase, STALE_PHASES.get(phase, ()))


def selection_payloads(empty_selection, selection_fallback, selection_switch=False):
    require(sum((empty_selection, selection_fallback, selection_switch)) <= 1, "conflicting selection profiles")
    if selection_switch:
        return {**SELECTION_PAYLOADS, **SWITCH_PAYLOADS}
    if selection_fallback:
        return FALLBACK_PAYLOADS
    return EMPTY_SELECTION_PAYLOADS if empty_selection else SELECTION_PAYLOADS


def require(condition, message):
    if not condition:
        raise ValueError(message)


def network(run, clients=2):
    rows = [event for event in run["services"] if event["operation"].startswith("net.")]
    require(len(rows) == 3 + clients * 17, "wrong listener setup or exchange count")
    return rows


def received_layout(events):
    """Recover exactly the values selected by the browser, including the generated view ID."""
    commits = []
    for row in events:
        if row["operation"] != "net.received":
            continue
        require(type(row["value"]) is str, "expected a textual HTTP request")
        if not row["value"].startswith("POST "):
            continue
        request = row["value"].encode()
        require(len(request) <= 4096, "oversized guest bridge request")
        body = request.partition(b"\r\n\r\n")[2]
        query = json.loads(body.decode())
        require(type(query) is dict, "invalid bridge envelope")
        if query.get("channel") != COMMIT:
            continue
        args = query.get("args")
        require(type(args) is list and len(args) == 2 and type(args[1]) is int and args[1] == 0,
                "expected first Lambda commit against version zero")
        data = json.dumps(args[0], ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
        layout_evidence(data)
        require(body == b'{"channel":"surface:commit-layout","args":[' + data + b',0]}',
                "noncanonical Lambda layout request")
        commits.append(data)
    require(len(commits) == 1, "expected one guest layout commit")
    return commits[0]


def check_preferences(records, setup):
    """Bind the only two variable application values to the exact private file bytes."""
    require(type(records) is dict and set(records) == {"user", "setup"}
            and all(type(r) is dict and type(r.get("value")) is dict for r in records.values()),
            "missing preference records")
    user = records["user"]["value"].get("updatedAt")
    completed = records["setup"]["value"].get("completedAt")
    require(type(user) is int and type(completed) is int and 0 < user <= completed, "incorrect preference clocks")
    expected = {"user": dict(about="", name="Ada", pronouns="", updatedAt=user),
                "setup": dict(json.loads(setup), completedAt=completed, showOnStartup=False)}
    for kind, value in expected.items():
        data = preference_bytes(value) + (b"\n" if kind == "setup" else b"")
        modified = records[kind].get("modified_ms")
        record = dict(bytes=len(data), sha256=sha256(data).hexdigest(), mode=0o600, value=value, modified_ms=modified)
        require(type(modified) is int and modified > 0 and len(data) <= 768
                and reliquary.canonical(record) == reliquary.canonical(records[kind]), "wrong saved " + kind)


def check_history(record, *, edited=False, draft=False, cleared=False, stale_draft=False,
                  preserve_clear=False, message_bookmark=False, remove_bookmark=False,
                  draft_revisions=False, newer_draft=False, multiline_draft=False,
                  unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
                  empty_selection=False, selection_fallback=False, fallback_applied=False, selection_switch=False):
    require(not fallback_applied or selection_fallback, "unexpected applied selection")
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    value = history_value(edited=edited, draft=draft, cleared=cleared or preserve_clear,
                          stale_draft=stale_draft and not preserve_clear, message_bookmark=message_bookmark,
                          remove_bookmark=remove_bookmark, draft_revisions=draft_revisions, newer_draft=newer_draft,
                          multiline_draft=multiline_draft, thread_rename=thread_rename,
                          stale_selection=stale_selection, empty_selection=empty_selection,
                          selection_fallback=selection_fallback, fallback_applied=fallback_applied,
                          selection_switch=selection_switch)
    data = preference_bytes(value)
    modified = record.get("modified_ms") if type(record) is dict else None
    expected = dict(bytes=len(data), sha256=sha256(data).hexdigest(), mode=0o600,
                    value=value, modified_ms=modified)
    require(type(modified) is int and modified > 0 and len(data) <= 768
            and reliquary.canonical(record) == reliquary.canonical(expected), "wrong conversation checkpoint")


def timed_response(linux, channel, records, guest):
    """Keep the Linux wire header, replacing only one validated application timestamp in its JSON."""
    kind = channel.split(":")[0]
    field = "updatedAt" if kind == "user" else "completedAt"
    value = records[kind]["value"]
    stamp = value[field]
    start, end = linux["start_ms"], linux["end_ms"]
    require(type(start) is int and type(end) is int and 0 < start <= end and stamp <= end
            and (stamp <= start if channel in COMPLETION["setup_read"] else start <= stamp),
            "Linux preference clock out of range")
    header = linux["header"].encode("ascii")
    body = preference_body(value)
    require(header.startswith(b"HTTP/1.1 200 OK\r\n") and header.endswith(b"\r\n\r\n")
            and header.count(b"\r\n\r\n") == 1 and b"Content-Length: " + str(len(body)).encode() + b"\r\n" in header
            and linux["response_bytes"] == len(header + body) and linux["body_bytes"] == len(body)
            and linux["response_sha256"] == sha256(header + body).hexdigest()
            and linux["body_sha256"] == sha256(body).hexdigest()
            and reliquary.canonical(linux["value"]) == reliquary.canonical(value), "wrong Linux preference response")
    translated = dict(value, **{field: guest[kind]["value"][field]})
    current = preference_body(translated)
    require(len(current) == len(body) and current == preference_body(guest[kind]["value"]),
            "preference replies differ beyond their timestamps")
    return dict(linux, value=translated, response_sha256=sha256(header + current).hexdigest(),
                body_sha256=sha256(current).hexdigest())


def compare_sockets(rows, reference, *, index=None, asset=None, assets=None, layout=None, reopen=False,
                    edit=False, version=1, completion=None, preferences=None, edited_history=False,
                    renderer_checkpoint=False, draft=False, cleared=False, stale_draft=False, preserve_clear=False,
                    message_bookmark=False, remove_bookmark=False, draft_revisions=False, multiline_draft=False,
                    unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
                    empty_selection=False, selection_fallback=False, selection_switch=False):
    """Reconstruct the expected trace using Linux bytes and the guest's chosen handles."""
    if preserve_clear:
        require(completion in ("history_stale", "history_read", "restart") and cleared,
                "unexpected clear preservation phase")
        stale_draft = False
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    message_bookmark = message_bookmark or remove_bookmark
    if message_bookmark:
        require(completion in ("history_bookmark", "history_unpin", "history_stale", "history_read", "restart")
                and edited_history and draft and not (cleared or preserve_clear or stale_draft),
                "unexpected bookmark phase")
    if draft_revisions:
        require(completion in (*DRAFT_REVISION_PHASES, "restart")
                and edited_history and draft and not (message_bookmark or cleared or preserve_clear or stale_draft),
                "unexpected draft revision phase")
    channels = history_channels(completion, remove_bookmark, draft_revisions, thread_rename, stale_rename,
                                stale_selection, selection_fallback, selection_switch)
    selected = stale_selection and completion in (*SELECTION_PAYLOADS, *SWITCH_PAYLOADS, *HISTORY_READS, "restart")
    state = dict(draft=draft, cleared=cleared, stale_draft=stale_draft, message_bookmark=message_bookmark,
                 remove_bookmark=remove_bookmark and completion != "history_bookmark", draft_revisions=draft_revisions,
                 newer_draft=draft_revisions and completion in ("history_newer", "history_stale"),
                 multiline_draft=multiline_draft,
                 thread_rename=thread_rename and completion in (
                     "history_rename", "history_rename_replay", "history_read", "restart"),
                 stale_selection=selected, empty_selection=empty_selection and selected,
                 selection_switch=selection_switch and completion in SWITCH_RESULTS)
    port = reference["port"]
    requests = [(asset, index)] if index is not None else [(None, None)] * 2
    if assets is not None:
        requests.extend(assets.items())
    if renderer_checkpoint:
        require(completion == "restart" and reopen and edited_history and not edit and assets is not None
                and [k for k in assets if k in (OPEN_LAYOUT, CHECKPOINT)] == [OPEN_LAYOUT, CHECKPOINT]
                and assets[CHECKPOINT] == (FALLBACK_REPLY if selection_fallback else compact_reply(**state)),
                "missing or misplaced renderer checkpoint")
    elif assets is not None:
        require(CHECKPOINT not in assets, "unexpected renderer checkpoint")
    if completion in COMPLETION:
        require(reopen and len(requests) == 2 and not edit, "invalid setup session")
        for channel in COMPLETION[completion]:
            requests.append((channel, preference_body(preferences[channel.split(":")[0]]["value"])))
    if completion in HISTORY_ACTIONS:
        require(channels and reopen and len(requests) == 2 and not edit, "invalid conversation session")
        if completion not in HISTORY_READS:
            replay_clear = completion == "history_stale" and not (message_bookmark or draft_revisions)
            require(edited_history == (completion != "history_save")
                    and draft == (completion not in ("history_save", "history_edit"))
                    and cleared == (completion == "history_clear" or replay_clear)
                    and (message_bookmark or completion != "history_bookmark")
                    and (stale_draft or preserve_clear) == replay_clear,
                    "unexpected conversation revision")
        stored = history_value(edited=edited_history, **state, selection_fallback=selection_fallback,
                               fallback_applied=completion == "history_fallback_read")
        for channel in channels:
            empty = completion == "history_save" and channel == "conversations:load"
            if draft and channel == CHECKPOINT:
                body = compact_reply(**state)
            else:
                body = preference_body(EMPTY_HISTORY if empty else stored)
            requests.append((channel, body))
    if edit:
        require(reopen and layout is not None and version == 1 and len(requests) == 2, "invalid edit session")
        requests.extend([("surface:get", SURFACE_BODIES["surface:get"]), (OPEN_LAYOUT, reopened_body(layout)),
                         (COMMIT, EDITED), (COMMIT, CONFLICT)])
    clients = len(requests)
    require(len(rows) == 3 + clients * 17 and len(reference["exchanges"]) == clients, "wrong exchange count")
    ports = [e["client_port"] for e in reference["exchanges"]]
    require(all(type(p) is int and 1 <= p <= 65535 for p in ports) and len(set(ports)) == clients,
            "unexpected or reused Linux peer")
    expected = []

    def step(op, value, handle=None, argument=0, **fields):
        if handle is not None:
            fields.update(handle=handle, argument=argument)
        expected.append(dict(operation="net." + op, value=value, error="", **fields))

    listener = rows[0]["value"]
    handles = (listener, *(rows[5 + i * 17]["value"] for i in range(clients)))
    require(all(type(h) is int and 0 < h < 1 << 60 for h in handles) and len(set(handles)) == clients + 1,
            "expected distinct listener and peer handles")
    step("listen", listener, port=port)
    step("set_blocking", 0, listener)
    step("watch", 1, listener, 1)
    endpoints = set()
    for i, (peer, linux, (name, body)) in enumerate(zip(handles[1:], reference["exchanges"], requests, strict=True)):
        timed = name in COMPLETION.get(completion, ())
        history = name in channels
        checkpoint = renderer_checkpoint and name == CHECKPOINT
        if timed or history or checkpoint or name in SURFACE_BODIES or name == COMMIT:
            payload = '{"channel":"' + name + '","args":[]}'
            read_back = reopen and name == OPEN_LAYOUT
            if timed:
                if name == "user:set":
                    payload = '{"channel":"user:set","args":[{"name":"Ada"}]}'
                expected_body = body
                linux = timed_response(linux, name, reference["preferences"], preferences)
            elif checkpoint:
                payload = checkpoint_payload(**state).decode()
                expected_body = FALLBACK_REPLY if selection_fallback else compact_reply(**state)
            elif completion == "history_stale" and name == CHECKPOINT:
                payload = (BOOKMARK_CHECKPOINT_PAYLOAD if remove_bookmark else STALE_PAYLOAD).decode()
                expected_body = (UNPIN_REPLY if remove_bookmark else
                                 CLEAR_REPLY if preserve_clear or message_bookmark or draft_revisions else STALE_REPLY)
            elif completion == "history_newer" and name == CHECKPOINT:
                payload = (NEWER_PAYLOAD if i == 2 else STALE_PAYLOAD).decode()
                expected_body = CLEAR_REPLY
            elif completion == "history_fresh" and name == CHECKPOINT:
                payload = (UNICODE_ESCAPES_PAYLOAD if unicode_escapes else
                           MULTILINE_PAYLOAD if multiline_draft else FRESH_PAYLOAD).decode()
                expected_body = UNPIN_REPLY
            elif completion in ("history_rename", "history_rename_replay") and name == CHECKPOINT:
                payload = (RENAME_PAYLOAD if completion == "history_rename" else MULTILINE_CHECKPOINT_PAYLOAD).decode()
                expected_body = RENAME_REPLY
            elif completion in (*SELECTION_PAYLOADS, *SWITCH_PAYLOADS) and name == CHECKPOINT:
                payload = selection_payloads(empty_selection, selection_fallback, selection_switch)[completion].decode()
                expected_body = SWITCH_REPLY if completion in SWITCH_PAYLOADS else SELECTION_REPLY
            elif completion == "history_unpin" and name == CHECKPOINT:
                payload = (UNPIN_PAYLOAD if i == 2 else BOOKMARK_CHECKPOINT_PAYLOAD).decode()
                expected_body = UNPIN_REPLY
            elif completion == "history_bookmark" and name == CHECKPOINT:
                payload = (BOOKMARK_PAYLOAD if i == 2 else STALE_PAYLOAD).decode()
                expected_body = CLEAR_REPLY
            elif completion == "history_clear" and name == CHECKPOINT:
                payload = CLEAR_PAYLOAD.decode()
                expected_body = CLEAR_REPLY
            elif completion == "history_draft" and name == CHECKPOINT:
                payload = DRAFT_PAYLOAD.decode()
                expected_body = DRAFT_REPLY
            elif history:
                if name == "conversations:save":
                    patch = message_patch(stale=i == clients - 1) if edited_history else HISTORY_PATCH
                    payload = json.dumps(dict(channel=name, args=[patch]), separators=(",", ":"))
                expected_body = body
            elif name == COMMIT:
                require(layout is not None and (edit or not reopen), "unexpected commit or missing layout")
                stale = edit and i == clients - 1
                values = edited_layout(layout, stale=stale) if edit else layout
                payload = '{"channel":"surface:commit-layout","args":[' + values.decode() + (',1]}' if edit else ',0]}')
                expected_body = CONFLICT if stale else EDITED if edit else COMMITTED
            else:
                expected_body = reopened_body(layout, version) if read_back else SURFACE_BODIES[name]
            request = (f"POST /api/bridge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n"
                       f"Content-Type: application/json\r\nContent-Length: {len(payload.encode())}\r\n"
                       f"Connection: close\r\n\r\n{payload}")
            require(len(request.encode()) <= (4096 if name == COMMIT else 1024 if history or checkpoint else 256)
                    and linux.get("channel") == name and "value" in linux and body == expected_body
                    and reliquary.canonical(linux.get("value")) == reliquary.canonical(json.loads(body)["result"]),
                    "wrong Linux desktop bridge exchange")
            limit = 4096 if read_back else 1024
        else:
            require("channel" not in linux and "value" not in linux, "unexpected Linux bridge response")
            path = "/" + (name or "") if body is not None else "/healthz"
            request = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            limit = (2 << 20) + 1024 if name else 2816
        require(linux["client_eof"] is True and linux["status"] == 200
                and linux["request_bytes"] == len(request.encode())
                and linux["request_sha256"] == sha256(request.encode()).hexdigest(),
                "Linux request or connection close mismatch")
        if body is not None:
            require(linux["body_bytes"] == len(body) and linux["body_sha256"] == sha256(body).hexdigest()
                    and len(body) < linux["response_bytes"] <= limit,
                    "wrong Linux renderer response")
        step("wait", 1, timeout_ms=100)
        step("next_ready", listener * 8 + 1)
        step("accept", peer, listener)
        step("set_blocking", 0, peer)
        step("set_no_delay", 1, peer, 1)
        address = rows[len(expected)]["value"]
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", address)
        require(match and int(match[1]) <= 65535 and address not in endpoints, "unexpected or reused guest peer")
        endpoints.add(address)
        step("peer_address", address, peer)
        step("watch", 2, peer, 1)
        step("accept", 0, listener)
        step("next_ready", 0)
        step("wait", 1, timeout_ms=100)
        step("next_ready", peer * 8 + 1)
        step("receive", len(request.encode()), peer, 65536)
        step("received", request)
        step("next_ready", 0)
        step("send_some", linux["response_bytes"], sha256=linux["response_sha256"],
             status=linux["status"], body_bytes=linux["body_bytes"], body_sha256=linux["body_sha256"])
        step("unwatch", 1, peer)
        step("close", 1, peer)
    for index, (actual, wanted) in enumerate(zip(rows, expected, strict=True)):
        require(reliquary.canonical(actual) == reliquary.canonical(wanted),
                f"network operation {index + 1} differs from {wanted['operation']}")


def check_settings(run, scenario, settings, *, layout=None, reopen=False, edit=False, version=1, completion=None,
                   selection_fallback=False):
    store = run["settings"]
    original = layout_store(layout, version) if layout is not None else MIGRATION_STORE
    target = layout_store(edited_layout(layout), 2) if edit else original
    require(run["locked"] is True and store["private"] is True and store["lock_held"] is True
            and store["checksum_verified"] is True and store["published_bytes"] == len(target)
            and store["published_sha256"] == sha256(target).hexdigest(), "bad settings state")
    path = settings["path"]
    initial = dict(path=path, error="", bytes=len(INITIAL_STORE), sha256=settings["create_sha256"])
    migrated = dict(path=path, error="", bytes=len(MIGRATION_STORE), sha256=settings["replace_sha256"])
    write, read = "file.write_bytes_durable", "file.read_regular_bytes"
    separate = "/state/user.json" if completion == "setup_save" else None
    if completion == "history_save" or completion in HISTORY_EDITS or (selection_fallback and completion == "restart"):
        separate = "/state/conversations.json"
    events = [row for row in run["services"]
              if (row["operation"] == write and row["path"] != separate)
              or (row["operation"] == read and row["path"] == path)]
    if reopen:
        require(layout is not None and scenario == "live", "unexpected Lambda restart")
        expected = [dict(path=path, operation=read, limit=settings["read_limit"], error="",
                         bytes=len(original), sha256=sha256(original).hexdigest())]
        if edit:
            expected.extend([expected[0], dict(path=path, operation=write, replace=True, value=1, error="",
                                               bytes=len(target), sha256=sha256(target).hexdigest())])
    elif scenario in ("repeat", "index", "asset", "session", "live"):
        verify = dict(initial, operation=read, limit=settings["read_limit"])
        expected = [dict(initial, operation=write, replace=False, value=1), verify, verify,
                    dict(migrated, operation=write, replace=True, value=1)]
        if layout is not None:
            expected.extend([dict(migrated, operation=read, limit=settings["read_limit"]),
                             dict(path=path, operation=write, replace=True, value=1, error="", bytes=len(target),
                                  sha256=sha256(target).hexdigest())])
    else:
        expected = [dict(migrated, operation=read, limit=settings["read_limit"])]
    require(reliquary.canonical(events) == reliquary.canonical(expected), "incorrect settings migration or reopen")
    if reopen:
        offset = run["services"].index(events[0])
        proof = [dict(operation="file.is_private_regular_file", path=path, value=1, error=""),
                 expected[0], digest_event(original[:-64]), digest_event(original)]
        require(offset > 0 and reliquary.canonical(run["services"][offset-1:offset+3]) == reliquary.canonical(proof),
                "incorrect reopened settings checksums")
        if edit or version == 2 or completion:
            # Later restarts must acquire the setting lock before loading the prior store.
            services = run["services"]
            begin = next((i for i, row in enumerate(services) if row["operation"] == "net.wait"), None)
            require(begin is not None and offset >= 2, "missing settings lock or HTTP phase")
            token = services[offset-2].get("value")
            require(type(token) is int and token > 0, "missing restart lock token")
            lock = dict(operation="file.acquire_file_lock", path="/state/dimension-settings/settings.lock",
                        value=token, error="")
            held = dict(operation="file.file_lock_is_held", handle=token, value=1, error="")
            require(reliquary.canonical(services[offset-2:offset+8]) ==
                    reliquary.canonical([lock, *proof, *([held] * 5)]), "incorrect locked restart sequence")
            checks = [row for row in services[:begin]
                      if row["operation"] in ("file.file_lock_is_held", "checksum.sha256_hex")]
            require(reliquary.canonical(checks) ==
                    reliquary.canonical([*proof[2:], *([held] * 5), *([digest_event(b"/state")] * 2)]),
                    "incorrect restart lock probes or state root digests")


def check_launch(run, scenario, receipt, report, *, layout=None, reopen=False, edit=False, version=1, completion=None):
    policy = report["linux_probe"]
    family = scenario.removesuffix("-reopen")
    fallback = family == "live" and policy["schema"] == "a2e.linux.probe.v38"
    require(completion != "history_fallback_read" or fallback, "unexpected fallback read")
    require(completion not in SWITCH_PAYLOADS or (family == "live" and policy["schema"] == "a2e.linux.probe.v39"),
            "unexpected selection switch")
    require(family in ("repeat", "index", "asset", "session", "live") and scenario in policy[family]["fixtures"],
            "wrong HTTP scenario")
    require(run["status"] == "blocked" and run["scenario"] == scenario and run["role"] == "server"
            and run["execution"] == "anpg-native-nil" and run["network"] == "private-loopback"
            and run["sha256"] == report["roles"]["server"]["sha256"]
            and run["reliquary_sha256"] == receipt["sha256"], "wrong guest launch identity")
    require(run["blocked"]["interop"] == "net.wait" and run["blocked"]["function"] == "nil__std__net__wait"
            and type(run["blocked"]["line"]) is int and run["blocked"]["line"] > 0,
            "guest stopped outside the listener wait")
    samples = run["anpg"]["monotonic_ms"]
    require(run["anpg"]["grants"] == ["edition_read", "clock_read"] and len(samples) >= 4
            and all(type(t) is int and t >= 0 for t in samples) and samples == sorted(samples),
            "incorrect clock service receipt")
    signed = policy[family]
    usage = dict(step_limit=run["steps"], call_limit=run["calls"], clock_limit=len(samples))
    if family in ("session", "live"):
        members = [signed["edit"]["member"]] if edit else signed["members"]
        if completion in COMPLETION:
            members = [signed["completion"]["member"]]
        elif completion in HISTORY_ACTIONS:
            members = [signed[completion if completion in HISTORY_EDITS else "history"]["member"]]
        require(run["members"] == members and "asset" not in run, "wrong renderer session selection")
        usage.update(service_limit=len(run["services"]), text_limit=run["text_bytes"], cell_limit=run["cells_used"])
    for key, value in usage.items():
        require(type(run[key]) is int and run[key] == signed[key] and type(value) is int and 0 < value <= run[key],
                f"invalid {key} accounting")
    clients = signed["clients"]
    if family == "live" and "layout" in signed:
        modified = run.get("layout", {}).get("modified_ms")
        published = layout_evidence(edited_layout(layout), 2) if edit else layout_evidence(layout, version)
        require(type(modified) is int and modified > 0 and layout is not None
                and reliquary.canonical(run["layout"]) ==
                reliquary.canonical(dict(published, modified_ms=modified)),
                "wrong guest layout publication")
        if completion in COMPLETION:
            clients = signed["completion"]["clients"]
        elif completion in HISTORY_EDITS:
            clients = signed[completion]["clients"]
        elif completion in HISTORY_READS:
            clients = signed["history"]["read_clients"]
        elif completion == "history_save":
            clients = signed["history"]["save_clients"]
        elif edit:
            clients = signed["edit"]["clients"]
        elif reopen:
            clients = signed["layout"]["reopen"]["clients"]
    else:
        require(layout is None and "layout" not in run and not reopen, "unexpected guest layout")
    check_settings(run, scenario, policy["settings"], layout=layout, reopen=reopen,
                   edit=edit, version=version, completion=completion, selection_fallback=fallback)
    return network(run, clients)


def digest_event(data):
    return dict(operation="checksum.sha256_hex", bytes=len(data), value=sha256(data).hexdigest(), error="")


def layout_events(layout, held, *, modified_ms=None, previous=None):
    """Rebuild the expected state transition independently of the grant implementation."""
    info = layout_evidence(layout)
    directory = "/state/dimension-settings"
    path = directory + "/settings.bin"
    store = layout_store(layout, 2 if previous is not None else 1)
    old = MIGRATION_STORE if previous is None else layout_store(previous)

    scoped = digest_event(("default/v1." + info["sha256"]).encode())
    if modified_ms is not None:
        return [held, scoped, dict(operation="file.read_verified_rooted_snapshot_with_permissions",
                                  path=info["path"], limit=921600, bytes=len(layout), sha256=info["sha256"],
                                  mode=0o600, modified_ms=modified_ms, error="")]

    events = [
        held, digest_event(layout), scoped,
        dict(operation="file.probe_verified_rooted_path", path=info["path"], value="missing", error=""),
        dict(operation="file.create_verified_rooted_file", path=info["path"], bytes=len(layout), mode=0o600,
             sha256=info["sha256"], value=1, error=""),
        held, digest_event(store[:-64]), digest_event(store),
        dict(operation="file.is_private_directory", path=directory, value=1, error=""),
        dict(operation="file.is_private_regular_file", path=path, value=1, error=""),
        dict(operation="file.read_regular_bytes", path=path, bytes=len(old), limit=262144,
             sha256=sha256(old).hexdigest(), error=""),
        digest_event(old),
        dict(operation="file.write_bytes_durable", path=path, bytes=len(store), replace=True,
             sha256=sha256(store).hexdigest(), value=1, error=""),
    ]
    if previous is not None:
        prior = layout_evidence(previous)
        events.extend([digest_event(("default/v1." + prior["sha256"]).encode()),
                       dict(operation="file.rooted_stage_removal_open", path=prior["path"], limit=921600, error=""),
                       dict(operation="file.rooted_stage_unlink_file", path=prior["path"], error="")])
    return events


def preference_events(channel, records, seed, root, actual):
    """Rebuild the exact state operations expected between a request and its reply."""
    kind = channel.split(":")[0]
    path = "/state/" + kind + ".json"
    record = records[kind]
    exists = dict(operation="file.exists", path=path, value=int(channel != "user:set"), error="")
    if channel == "user:set":
        return [exists, dict(operation="std_time.now", value=record["value"]["updatedAt"], error=""),
                dict(operation="file.write_bytes_durable", path=path, replace=True, value=1, error="",
                     bytes=record["bytes"], sha256=record["sha256"])]
    snapshot = dict(operation="file.read_rooted_snapshot", path=path, limit=32768, error="",
                    bytes=record["bytes"], sha256=record["sha256"], modified_ms=record["modified_ms"])
    expected = [exists, dict(operation="file.is_private_regular_file", path=path, value=1, error=""), snapshot]
    if channel == "setup:complete":
        require(len(actual) >= 8, "truncated setup publication")
        modified = actual[2].get("modified_ms")
        old, new = actual[6].get("revision"), actual[7].get("revision")
        require(type(modified) is int and modified > 0 and old != new
                and all(type(rev) is str and re.fullmatch("[0-9a-f]{64}", rev) for rev in (old, new)),
                "invalid setup file revisions")
        snapshot.update(bytes=len(seed), sha256=sha256(seed).hexdigest(), modified_ms=modified)
        expected.extend([
            dict(operation="std_time.now", value=record["value"]["completedAt"], error=""),
            root, dict(operation="file.probe_verified_rooted_path", path=path, value="file", error=""),
            dict(snapshot, operation="file.read_versioned_rooted_snapshot", revision=old),
            dict(operation="file.replace_versioned_owned_rooted_file", path=path, limit=32768, error="",
                 bytes=record["bytes"], sha256=record["sha256"], previous_sha256=snapshot["sha256"],
                 previous_revision=old, revision=new),
        ])
    return expected


def history_events(phase, channel, *, edited=False, stale=False, draft=False, cleared=False, duplicate=False,
                   stale_draft=False, preserve_clear=False, message_bookmark=False, remove_bookmark=False,
                   draft_revisions=False, newer_draft=False, multiline_draft=False,
                   unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
                   empty_selection=False, selection_fallback=False, selection_switch=False):
    """Only the v27 diagnostic publishes a new generation when a stale draft is replayed."""
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    message_bookmark = message_bookmark or remove_bookmark
    second_save = "history_newer" if draft_revisions else "history_unpin" if remove_bookmark else "history_bookmark"
    require(channel in history_channels(phase, remove_bookmark, draft_revisions, thread_rename, stale_rename,
                                        stale_selection, selection_fallback, selection_switch)
            and (not stale or phase in ("history_edit", second_save))
            and (not duplicate or phase == "history_clear")
            and (phase != "history_bookmark" or message_bookmark), "unexpected conversation channel")
    path = "/state/conversations.json"
    exists = dict(operation="file.exists", path=path, value=int(phase != "history_save"), error="")
    events = [exists]
    if channel == "conversations:save":
        events.append(exists)
    if phase != "history_save":
        current = MULTILINE_HISTORY if multiline_draft else FRESH_HISTORY
        selected = (FALLBACK_PENDING_HISTORY if selection_fallback else
                    EMPTY_SELECTED_HISTORY if empty_selection else SELECTED_HISTORY)
        if phase == "history_newer":
            previous = NEWER_HISTORY if stale else history_value(draft=True)
        elif phase == "history_fresh":
            previous = NEWER_HISTORY if channel == CHECKPOINT else current
        elif phase == "history_rename":
            previous = MULTILINE_HISTORY if channel == CHECKPOINT else RENAMED_HISTORY
        elif phase == "history_select":
            previous = RENAMED_HISTORY if channel == CHECKPOINT else selected
        elif phase == "history_fallback_read":
            previous = FALLBACK_HISTORY
        elif phase == "history_switch":
            previous = SELECTED_HISTORY if channel == CHECKPOINT else SWITCH_HISTORY
        elif selection_switch and phase in ("history_switch_replay", "history_read", "history_edit"):
            previous = SWITCH_HISTORY
        elif stale_selection and phase in (*SELECTION_REPLAYS, "history_read", "history_edit"):
            previous = selected
        elif newer_draft or (draft_revisions and phase == "history_stale"):
            previous = NEWER_HISTORY
        elif draft_revisions:
            previous = RENAMED_HISTORY if thread_rename else current
        elif phase == "history_bookmark":
            previous = history_value(draft=True) if channel == CHECKPOINT and not stale else BOOKMARK_HISTORY
        elif remove_bookmark:
            previous = BOOKMARK_HISTORY if phase == "history_unpin" and not stale else UNPIN_HISTORY
        elif message_bookmark:
            previous = BOOKMARK_HISTORY
        elif phase == "history_stale":
            previous = history_value(cleared=True, stale_draft=channel == "conversations:load" and not preserve_clear)
        elif phase == "history_clear":
            previous = history_value(draft=True, cleared=duplicate)
        elif phase == "history_draft":
            previous = history_value(edited=True, draft=channel == "conversations:load")
        else:
            previous = history_value(edited=stale or (phase == "history_read" and edited), draft=draft,
                                     cleared=cleared, stale_draft=stale_draft)
        data = preference_bytes(previous)
        events += [dict(operation="file.is_private_regular_file", path=path, value=1, error=""),
                   dict(operation="file.read_regular_bytes", path=path, bytes=len(data), error="",
                        sha256=sha256(data).hexdigest(), limit=32505856)]
    replay = phase in (*SELECTION_REPLAYS, "history_rename_replay", "history_switch_replay") or (
        phase == "history_stale" and (preserve_clear or message_bookmark or draft_revisions))
    if channel == "conversations:save" and not (stale or duplicate or replay):
        data = preference_bytes(history_value(edited=phase == "history_edit", draft=phase == "history_draft",
                                              cleared=phase == "history_clear", stale_draft=phase == "history_stale",
                                              message_bookmark=message_bookmark,
                                              remove_bookmark=phase == "history_unpin",
                                              newer_draft=phase == "history_newer",
                                              draft_revisions=phase == "history_fresh",
                                              multiline_draft=multiline_draft and phase == "history_fresh",
                                              thread_rename=phase == "history_rename",
                                              stale_selection=phase == "history_select",
                                              empty_selection=empty_selection and phase == "history_select",
                                              selection_fallback=selection_fallback and phase == "history_select",
                                              selection_switch=phase == "history_switch"))
        events.append(dict(operation="file.write_bytes_durable", path=path, bytes=len(data), error="",
                           sha256=sha256(data).hexdigest(), replace=phase != "history_save", value=1))
    return events


def check_history_startup(events, settings_lock, *, saved, edited=False, draft=False, cleared=False, stale_draft=False,
                          message_bookmark=False, remove_bookmark=False, draft_revisions=False, newer_draft=False,
                          multiline_draft=False, unicode_escapes=False, thread_rename=False, stale_rename=False,
                          stale_selection=False, empty_selection=False, selection_fallback=False,
                          fallback_applied=False, selection_switch=False):
    """Recovery may read this one file after acquiring .server.lock and before listen."""
    require(len(events) >= (10 if saved else 8), "missing conversation startup events")
    handle, stamp = events[3].get("value"), events[4].get("value")
    require(type(handle) is int and handle > 0 and handle != settings_lock
            and type(stamp) is int and stamp > 0, "invalid server lock or startup clock")
    phase = "history_fallback_read" if fallback_applied else "history_read"
    recovery = (history_events(phase, "conversations:load", edited=edited, draft=draft,
                               cleared=cleared, stale_draft=stale_draft, message_bookmark=message_bookmark,
                               remove_bookmark=remove_bookmark, draft_revisions=draft_revisions,
                               newer_draft=newer_draft, multiline_draft=multiline_draft or unicode_escapes,
                               thread_rename=thread_rename or stale_rename, stale_selection=stale_selection,
                               empty_selection=empty_selection, selection_fallback=selection_fallback,
                               selection_switch=selection_switch)
                if saved else [dict(operation="file.exists", error="", value=0)])
    expected = [dict(operation="file.acquire_file_lock", value=handle, error=""),
                dict(operation="std_time.now", value=stamp, error=""), *recovery]
    listen = 3 + len(expected)
    require(reliquary.canonical(events[3:listen]) == reliquary.canonical(expected)
            and events[listen]["operation"] == "net.listen", "wrong locked conversation recovery")
    return events[:5] + events[listen:]


def check_lambda_services(events, order, *, layout=None, modified_ms=None, edit=False,
                          completion=None, preferences=None, seed=None, restored_history=False, edited_history=False,
                          renderer_checkpoint=False, draft=False, cleared=False, stale_draft=False, preserve_clear=False,
                          message_bookmark=False, remove_bookmark=False, draft_revisions=False, multiline_draft=False,
                          unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
                          empty_selection=False, selection_fallback=False, selection_switch=False):
    """Check the entire HTTP phase, including wall clocks and locked missing-file decisions."""
    if preserve_clear:
        require(completion in ("history_stale", "history_read") or restored_history,
                "unexpected clear preservation phase")
        cleared, stale_draft = True, False
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    message_bookmark = message_bookmark or remove_bookmark
    if draft_revisions:
        phase = completion in DRAFT_REVISION_PHASES
        require((phase or restored_history) and not (cleared or stale_draft or preserve_clear or message_bookmark),
                "unexpected draft revision phase")
    channels = history_channels(completion, remove_bookmark, draft_revisions, thread_rename, stale_rename,
                                stale_selection, selection_fallback, selection_switch)
    if completion in HISTORY_ACTIONS:
        require(channels and order[-len(channels):] == channels, "wrong conversation request order")
    if message_bookmark:
        phase = completion in ("history_bookmark", "history_unpin", "history_stale", "history_read")
        require((phase or restored_history) and not (cleared or stale_draft or preserve_clear),
                "unexpected bookmark phase")
    begin = next((i for i, row in enumerate(events) if row["operation"] == "net.wait"), None)
    require(begin is not None, "missing guest HTTP phase")
    if renderer_checkpoint:
        require(restored_history and edited_history and completion is None
                and [name for name in order if name in (OPEN_LAYOUT, CHECKPOINT)] == [OPEN_LAYOUT, CHECKPOINT],
                "expected one renderer checkpoint after opening the layout")
    require(not any(row["operation"] in ("file.create_verified_rooted_file",
                                         "file.read_verified_rooted_snapshot_with_permissions",
                                         "file.rooted_stage_removal_open", "file.rooted_stage_unlink_file")
                    or str(row.get("path", "")).startswith("/state/dimension-settings/layout-")
                    for row in events[:begin]), "unexpected layout access before HTTP")
    locks = [row["value"] for row in events[:begin] if row["operation"] == "file.acquire_file_lock"
             and row.get("path") == "/state/dimension-settings/settings.lock" and row["error"] == ""]
    require(len(locks) == 1 and type(locks[0]) is int and locks[0] > 0, "missing guest settings lock")
    held = dict(operation="file.file_lock_is_held", handle=locks[0], value=1, error="")
    missing = [dict(operation="file.exists", path=path, value=0, error="") for path in SURFACE_FILES]
    if modified_ms is not None:
        require(type(modified_ms) is int and modified_ms > 0 and layout is not None, "invalid layout restart")
        missing = missing[:1]  # The versioned settings reference supersedes the legacy layout file.
    if completion in (*COMPLETION, *HISTORY_ACTIONS):
        missing = []
    startup = events[:begin]
    if completion in HISTORY_ACTIONS or restored_history:
        replay_clear = completion == "history_stale" and not (message_bookmark or draft_revisions)
        selected = stale_selection and (completion in (*SELECTION_REPLAYS, *SWITCH_PAYLOADS, *HISTORY_READS)
                                        or restored_history)
        renamed = thread_rename and (completion in ("history_rename_replay", "history_select", "history_read")
                                     or restored_history)
        fresh_draft = draft_revisions and (completion in (
            "history_rename", "history_rename_replay", "history_read") or restored_history)
        startup = check_history_startup(startup, locks[0], saved=completion != "history_save",
                                        edited=edited_history and completion != "history_edit",
                                        draft=completion in ("history_clear", "history_bookmark", "history_newer")
                                        or (draft and completion != "history_draft"),
                                        cleared=replay_clear or (cleared and completion != "history_clear"),
                                        stale_draft=stale_draft and completion != "history_stale",
                                        message_bookmark=message_bookmark and completion != "history_bookmark",
                                        remove_bookmark=remove_bookmark and completion not in (
                                            "history_bookmark", "history_unpin"),
                                        newer_draft=draft_revisions and completion in ("history_stale", "history_fresh"),
                                        draft_revisions=fresh_draft, multiline_draft=multiline_draft and fresh_draft,
                                        thread_rename=renamed, stale_selection=selected,
                                        empty_selection=empty_selection and selected,
                                        selection_fallback=selection_fallback and selected,
                                        fallback_applied=completion == "history_fallback_read",
                                        selection_switch=selection_switch and (restored_history or completion in (
                                            "history_switch_replay", "history_read")))
    require(not any(row.get("path") in ("/state/user.json", "/state/setup.json", "/state/conversations.json") or
                    row["operation"] in ("file.read_versioned_rooted_snapshot",
                                         "file.replace_versioned_owned_rooted_file")
                    for row in startup), "preference access before HTTP")
    probes = [row for row in events if row.get("path") in SURFACE_FILES]
    require(reliquary.canonical(probes) == reliquary.canonical(missing), "unexpected Lambda file access")
    clock = "std_time.now"
    request = ["net.wait", "net.next_ready", "net.accept", "net.set_blocking", "net.set_no_delay", clock,
               "net.peer_address", "net.watch", "net.accept", "net.next_ready", *([clock] * 6),
               "net.wait", "net.next_ready", "net.receive", "net.received", clock, "net.next_ready", clock]
    response = [clock, "net.send_some", clock, "net.unwatch", "net.close", *([clock] * 5)]
    cursor = begin
    for i, name in enumerate(order):
        reads = ["file.read_rooted_snapshot"]
        if name == "index.html":
            reads[:0] = ["file.inspect_rooted_directory", "file.probe_verified_rooted_path"]
        elif (name in SURFACE_BODIES or name == COMMIT or name in COMPLETION.get(completion, ())
              or name in channels or (renderer_checkpoint and name == CHECKPOINT)):
            offset = cursor + len(request)
            if name in COMPLETION.get(completion, ()):
                expected = preference_events(name, preferences, seed, events[begin+len(request)], events[offset:])
            elif renderer_checkpoint and name == CHECKPOINT:
                # Only v38 changes the active thread on the first WebView save.
                # The server must read the pending revision before replacing it.
                expected = history_events("history_edit", name, stale=True, draft=draft, cleared=cleared,
                                          stale_draft=stale_draft, message_bookmark=message_bookmark,
                                          remove_bookmark=remove_bookmark, draft_revisions=draft_revisions,
                                          multiline_draft=multiline_draft, thread_rename=thread_rename,
                                          stale_selection=stale_selection, empty_selection=empty_selection,
                                          selection_fallback=selection_fallback, selection_switch=selection_switch)
                if selection_fallback:
                    data = preference_bytes(FALLBACK_HISTORY)
                    expected.append(dict(operation="file.write_bytes_durable", path="/state/conversations.json",
                                         bytes=len(data), error="", sha256=sha256(data).hexdigest(),
                                         replace=True, value=1))
            elif name in channels:
                late_save = name == CHECKPOINT and i == len(order) - 1 and completion in (
                    "history_edit", "history_bookmark", "history_unpin", "history_newer")
                expected = history_events(completion, name, edited=edited_history, draft=draft, cleared=cleared,
                                          stale_draft=stale_draft, preserve_clear=preserve_clear,
                                          message_bookmark=message_bookmark, remove_bookmark=remove_bookmark,
                                          stale=late_save, draft_revisions=draft_revisions,
                                          multiline_draft=multiline_draft, thread_rename=thread_rename,
                                          stale_rename=stale_rename, stale_selection=stale_selection,
                                          empty_selection=empty_selection, selection_fallback=selection_fallback,
                                          selection_switch=selection_switch,
                                          duplicate=completion == "history_clear" and i == len(order) - 1)
            elif name == COMMIT and edit:
                # The stale request can only check the current setting, with no I/O or publication.
                expected = [held] if i == len(order) - 1 else layout_events(edited_layout(layout), held, previous=layout)
            elif name == COMMIT or (name == OPEN_LAYOUT and modified_ms is not None):
                expected = layout_events(layout, held, modified_ms=modified_ms)
            else:
                expected = [held, missing[list(SURFACE_BODIES).index(name)]]
            reads = [row["operation"] for row in expected]
            require(reliquary.canonical(events[offset:offset+len(expected)]) == reliquary.canonical(expected),
                    f"wrong lock or state read for {name}")
        operations = request + reads + response
        rows = events[cursor:cursor+len(operations)]
        require([row["operation"] for row in rows] == operations, f"incorrect HTTP service order for {name}")
        cursor += len(operations)
    require(cursor == len(events), "extra services after the final HTTP exchange")
    for row in events[begin:]:
        if row["operation"] == clock:
            require(set(row) == {"operation", "value", "error"} and row["error"] == ""
                    and type(row["value"]) is int and row["value"] > 0, "invalid HTTP wall clock")


def check_snapshot(run, policy, index, setup, *, asset=None, assets=None, layout=None, reopen=False,
                   edit_ms=None, completion=None, empty_selection=False, selection_fallback=False,
                   selection_switch=False):
    """Bind each read to its response and the one seeded setup decision."""
    require(run["setup"] == dict(bytes=len(setup), sha256=sha256(setup).hexdigest()), "wrong setup seed")
    snapshot = policy["snapshot"]
    events = run["services"]
    if asset is not None:
        require(asset in policy["members"] and run["asset"] == asset and run["text_limit"] == policy["text_limit"],
                "wrong asset selection or text limit")
    requests = [(asset or "index.html", index)]
    sends = [i for i, row in enumerate(events) if row["operation"] == "net.send_some"]
    if assets is not None:
        static = assets
        bookmarking = "history_bookmark" in policy
        removing = "history_unpin" in policy
        revising = "history_newer" in policy
        renaming = "history_rename" in policy
        stale_rename = "history_rename_replay" in policy
        selection = "history_select" in policy
        payloads = selection_payloads(empty_selection, selection_fallback, selection_switch)
        require(all((phase in policy) == selection for phase in SELECTION_PAYLOADS)
                and all((phase in policy) == selection_switch for phase in SWITCH_PAYLOADS)
                and (not selection or stale_rename)
                and (not (empty_selection or selection_fallback or selection_switch) or selection)
                and (completion not in SWITCH_PAYLOADS or selection_switch)
                and (completion != "history_fallback_read" or selection_fallback),
                "incomplete signed selection sequence")
        require(not renaming or revising, "missing draft before rename")
        if stale_rename:
            replay = policy["history_rename_replay"]
            require(renaming and replay.get("allow_replace") is False
                    and replay.get("body_sha256") == sha256(MULTILINE_CHECKPOINT_PAYLOAD).hexdigest(),
                    "unexpected signed rename replay")
        # The v32 and v33 wire encodings produce the same native document.
        multiline = False
        if revising:
            digest = policy.get("history_fresh", {}).get("body_sha256")
            multiline = digest in (sha256(MULTILINE_PAYLOAD).hexdigest(), sha256(UNICODE_ESCAPES_PAYLOAD).hexdigest())
            require(multiline or digest == sha256(FRESH_PAYLOAD).hexdigest(), "unknown signed fresh draft")
            if renaming:
                require(digest == sha256(UNICODE_ESCAPES_PAYLOAD).hexdigest()
                        and policy["history_rename"].get("body_sha256") == sha256(RENAME_PAYLOAD).hexdigest(),
                        "wrong signed rename or prior edit")
        replay_clear = not (bookmarking or revising) and "history_stale" in policy
        preserve_clear = replay_clear and policy["history_stale"].get("allow_replace") is False
        clients = policy["layout"]["reopen"]["clients"] if reopen else policy["clients"]
        members = policy["members"]
        if completion in (*COMPLETION, *HISTORY_ACTIONS):
            if completion in HISTORY_EDITS:
                plan = policy[completion]
                count = plan["clients"]
                posts = history_channels(completion, removing, revising, renaming, stale_rename, selection,
                                         selection_fallback, selection_switch)
                if completion in payloads:
                    require(plan.get("body_sha256") == sha256(payloads[completion]).hexdigest()
                            and plan.get("allow_replace") is (completion in ("history_select", "history_switch")),
                            "wrong signed selection request or write permission")
            elif completion in HISTORY_READS or completion == "history_save":
                plan = policy["history"]
                count = plan["save_clients" if completion == "history_save" else "read_clients"]
                posts = HISTORY["history_save" if completion == "history_save" else "history_read"]
            else:
                plan, count = policy["completion"], policy["completion"]["clients"]
                posts = COMPLETION[completion]
            members = [plan["member"]]
            order = ["index.html", *members, *posts]
            require(reopen and list(static) == members and run.get("order") == order
                    and len(sends) == len(order) == count, "wrong checkpoint request order")
            pin_phase = completion in ("history_bookmark", "history_unpin", "history_stale", "history_read")
            draft_phase = completion in DRAFT_REVISION_PHASES
            selected = selection and completion in (*payloads, *HISTORY_READS)
            check_lambda_services(events, order, completion=completion, preferences=run["preferences"], seed=setup,
                                  edited_history="history_edit" in policy and completion in ("history_draft", "history_read"),
                                  draft="history_draft" in policy and completion == "history_read",
                                  cleared="history_clear" in policy and completion == "history_read",
                                  stale_draft=replay_clear and completion == "history_read",
                                  draft_revisions=revising and draft_phase, multiline_draft=multiline and draft_phase,
                                  thread_rename=renaming and completion in ("history_rename", "history_read"),
                                  stale_rename=stale_rename and completion == "history_rename_replay",
                                  stale_selection=selected, empty_selection=empty_selection and selected,
                                  selection_fallback=selection_fallback and selected,
                                  selection_switch=selection_switch and completion in SWITCH_RESULTS,
                                  message_bookmark=bookmarking and pin_phase, remove_bookmark=removing and pin_phase,
                                  preserve_clear=preserve_clear and completion in ("history_stale", "history_read"))
            sends = sends[:2]
            clients = 2
        elif edit_ms is not None:
            members = [policy["edit"]["member"]]
            order = ["index.html", *members, *SURFACE_BODIES, COMMIT, COMMIT]
            require(reopen and list(static) == members and run.get("order") == order
                    and len(sends) == len(order) == policy["edit"]["clients"], "incomplete Lambda edit sequence")
            check_lambda_services(events, order, layout=layout, modified_ms=edit_ms, edit=True)
            sends = sends[:2]
            clients = 2
        elif "guest_bridge" in policy:
            order = ["index.html", *assets]
            channels = list(SURFACE_BODIES) + ([COMMIT] if layout is not None and not reopen else [])
            checkpoint = reopen and "checkpoint" in policy
            if checkpoint:
                channels.append(CHECKPOINT)
            require([name for name in order if name in channels] == channels
                    and len(sends) == len(order), "incomplete Lambda desktop sequence")
            check_lambda_services(events, order, layout=layout, restored_history=reopen and "history" in policy,
                                  edited_history=reopen and "history_edit" in policy, renderer_checkpoint=checkpoint,
                                  draft=reopen and "history_draft" in policy, cleared=reopen and "history_clear" in policy,
                                  stale_draft=reopen and replay_clear, draft_revisions=reopen and revising,
                                  preserve_clear=reopen and preserve_clear, message_bookmark=reopen and bookmarking,
                                  remove_bookmark=reopen and removing, multiline_draft=reopen and multiline,
                                  thread_rename=reopen and renaming, stale_selection=reopen and selection,
                                  empty_selection=reopen and empty_selection,
                                  selection_fallback=reopen and selection_fallback,
                                  selection_switch=reopen and selection_switch,
                                  modified_ms=run["layout"]["modified_ms"] if reopen else None)
            static = {name: data for name, data in assets.items() if name not in channels}
            sends = [i for i, name in zip(sends, order, strict=True) if name not in channels]
        names = sorted(static) if policy.get("order") == "index-then-browser" else list(static)
        require(asset is None and names == members and len(assets) + 1 == clients,
                "wrong session sequence")
        requests.extend(static.items())
    positions = [i for i, row in enumerate(events) if row["operation"] == "file.read_rooted_snapshot"
                 and (completion not in COMPLETION or row.get("path", "").startswith("/renderer/"))]
    require(len(positions) == len(requests) and sends == [i + 2 for i in positions],
            "expected one renderer snapshot per response")
    for i, (name, body) in zip(positions, requests, strict=True):
        expected = dict(operation="file.read_rooted_snapshot", path="/renderer/" + name, limit=snapshot["read_limit"],
                        modified_ms=snapshot["modified_ms"], bytes=len(body), sha256=sha256(body).hexdigest(), error="")
        # Only the first request consults /state/setup.json. The application
        # caches the decision until this process exits.
        ready = i - (4 if i == positions[0] else 2)
        require(ready >= 0 and events[ready]["operation"] == "net.next_ready"
                and events[ready+1]["operation"] == events[i+1]["operation"] == "std_time.now"
                and reliquary.canonical(events[i]) == reliquary.canonical(expected),
                f"wrong renderer snapshot or order for {name}")
    pos = positions[0]
    root = events[pos-2]
    roots = [row for row in events if row["operation"] == "file.inspect_rooted_directory"
             and row["path"] == "/state"]
    require(len(roots) >= 2 and all(row == root for row in roots) and not root["error"]
            and re.fullmatch(r"[0-9]+:[0-9]+", root["value"]), "missing or changed setup root")
    decision = dict(operation="file.probe_verified_rooted_path", path=policy["setup"]["path"], value="file", error="")
    startup = events[:sends[-1]] if completion in COMPLETION else events
    require(events[pos-1] == decision and [row for row in startup if row.get("path") == decision["path"]] == [decision],
            "wrong setup decision")
    return root["value"]


def default_bytes(bundle, image, report, folder, function):
    """Reference a server default via ordinary edition-only execution."""
    result = subprocess.run([bundle / "a2e", "call", image, "server", function],
                            cwd=folder, env={"HOME": folder, "PATH": os.defpath}, capture_output=True,
                            check=True, timeout=30)
    reply = json.loads(result.stdout)
    require(not result.stderr and reply["event"] == "nil.executed" and reply["role"] == "server"
            and reply["function"] == function and reply["execution"] == "anpg-native-nil"
            and reply["sha256"] == report["roles"]["server"]["sha256"]
            and isinstance(reply["value"], str), "wrong signed default function")
    return (reply["value"] + "\n").encode()


def setup_bytes(bundle, image, report, folder):
    return default_bytes(bundle, image, report, folder, report["linux_probe"]["index"]["setup"]["function"])


def check(pair, *, renderer_index=False, renderer_assets=False, renderer_session=False, asset=None):
    linux, bundle = pair / "linux", pair / "anomalous"
    image = bundle / "antimatter-next.re"
    receipt, report, spans = reliquary.admit(image.read_bytes(), (bundle / "libexec/reliquary.pub").read_bytes())
    policy = report["linux_probe"]
    require(policy["schema"] in {f"a2e.linux.probe.v{version}" for version in range(12, 40)},
            "package with --repeat-health first")
    require(sum((renderer_index, renderer_assets, renderer_session, asset is not None)) <= 1, "choose one comparison")
    renderer = renderer_index or renderer_assets or renderer_session or asset is not None
    if renderer_session:
        require("session" in policy, "package with --renderer-session first")
    index = None
    if renderer:
        require("index" in policy, "package with --renderer-index first")
        index = bytes(spans["share/antimatter/renderer/index.html"])
        require(read_renderer(linux / "share/antimatter/renderer", None) == index,
                "Linux renderer differs from the signed index")
    if renderer_assets or renderer_session or asset is not None:
        require("asset" in policy, "package with --renderer-assets first")
        members = policy["asset"]["members"]
        require(asset is None or asset in members, "expected a directly referenced renderer asset")
    for name, digest in (("bin/nilinterpreter", report["runtime"]["bin/nilinterpreter"]),
                         ("share/antimatter/server.nil", report["roles"]["server"]["sha256"])):
        require(sha256((linux / name).read_bytes()).hexdigest() == digest, f"mismatched Linux {name}")
    setup = None
    if renderer:
        with tempfile.TemporaryDirectory(prefix="a2e-setup-") as folder:
            setup = setup_bytes(bundle, image, report, folder)

    def verified_asset(name):
        body = bytes(spans["share/antimatter/renderer/" + name])
        require(read_renderer(linux / "share/antimatter/renderer", name) == body,
                f"Linux renderer differs from signed {name}")
        return body

    if renderer_session:
        require(policy["session"]["members"] == members, "wrong session members")
        assets = {name: verified_asset(name) for name in members}
        return check_resource(linux, bundle, image, receipt, report, setup, index, None, assets=assets)

    def compare(member):
        body = verified_asset(member) if member else index
        return check_resource(linux, bundle, image, receipt, report, setup, body, member)

    if not renderer_assets:
        return compare(asset)
    # Each worker has fresh guest processes, private namespaces and independent
    # Linux controls. Only its two launches share their disposable profile.
    with ThreadPoolExecutor(max_workers=min(4, len(os.sched_getaffinity(0)))) as pool:
        results = dict(zip(members, pool.map(compare, members), strict=True))
    return {"matches_linux": True, "reliquary": receipt, "assets": results}


def check_resource(linux, bundle, image, receipt, report, setup, index, asset, *, assets=None):
    policy = report["linux_probe"]
    if assets is not None:
        family = "session"
    else:
        family = "asset" if asset else "index" if index is not None else "repeat"
    command = [bundle / "a2e", "probe", image, "server", family + "-reopen"]
    if asset:
        command.append(asset)
    with tempfile.TemporaryDirectory(prefix="a2e-repeat-") as folder:
        task = subprocess.run(command,
                              cwd=folder, env={"HOME": folder, "PATH": os.defpath}, capture_output=True,
                              text=True, timeout=90)
    # Exit 1 is meaningful only with the complete receipt for the denied next wait.
    require(task.returncode == 1 and not task.stderr, task.stderr or "unexpected guest exit")
    restart = json.loads(task.stdout)
    fresh = restart.pop("first_launch")
    runs = [fresh, restart]
    traces = [check_launch(run, scenario, receipt, report)
              for run, scenario in zip(runs, (family, family + "-reopen"), strict=True)]
    require(fresh["settings"] == restart["settings"], "guest store changed on restart")
    if index is not None:
        roots = [check_snapshot(run, policy[family], index, setup, asset=asset, assets=assets) for run in runs]
        require(roots[0] == roots[1], "guest setup root changed on restart")
    controls = check_linux(linux, ports=[rows[0]["port"] for rows in traces], setup=setup, asset=asset,
                           members=list(assets) if assets is not None else None)
    for run, rows, control in zip(runs, traces, controls, strict=True):
        require(run["settings"]["published_sha256"] == control["settings_sha256"]
                and run["settings"]["published_bytes"] == control["settings_bytes"],
                f"{control['phase']} settings differ from Linux")
        compare_sockets(rows, control, index=index, asset=asset, assets=assets)
    require(all(first["response_sha256"] == second["response_sha256"] for first, second in
                zip(controls[0]["exchanges"], controls[1]["exchanges"], strict=True)), "response changed on restart")
    return {"matches_linux": True, "reliquary": receipt, "guest": runs, "linux": controls}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path, help="directory containing linux/ and anomalous/")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--renderer-index", action="store_true", help="compare the signed index instead of health")
    mode.add_argument("--renderer-assets", action="store_true", help="compare every direct JS and CSS dependency")
    mode.add_argument("--renderer-session", action="store_true", help="compare index and dependencies on one server")
    mode.add_argument("--asset", metavar="assets/NAME", help="compare one signed direct dependency")
    args = parser.parse_args()
    print(json.dumps(check(args.pair.resolve(strict=True), renderer_index=args.renderer_index,
                           renderer_assets=args.renderer_assets, renderer_session=args.renderer_session,
                           asset=args.asset), indent=2))
