#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Compare live guest WebView traffic, first-run defaults and Lambda desktop state with Linux."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

from check_repeat import (HISTORY_ACTIONS, HISTORY_READS, SELECTION_REPLAYS, SWITCH_RESULTS, check_history,
                          check_launch, check_preferences, check_snapshot, compare_sockets, default_bytes,
                          received_layout, reliquary, require, selection_payloads, setup_bytes)
from repeat_linux import (BOOKMARK, BOOKMARK_CHECKPOINT_PAYLOAD, BOOKMARK_HISTORY, BOOKMARK_PAYLOAD, BOOKMARK_PHASES,
                          CHECKPOINT, CLEARED_HISTORY, CLEAR_PAYLOAD, CLEAR_PHASES, CLEAR_REPLY, COMMIT, COMMITTED,
                          COMPLETION, DRAFT, DRAFT_HISTORY, DRAFT_PAYLOAD, DRAFT_PHASES, DRAFT_REPLY, EDITED_HISTORY,
                          EMPTY_SELECTED_HISTORY, FALLBACK_HISTORY, FALLBACK_PENDING_HISTORY, FALLBACK_REPLY,
                          FRESH_HISTORY, FRESH_PAYLOAD, HISTORY, HISTORY_PHASES, HISTORY_THREAD, MESSAGE,
                          MULTILINE_CHECKPOINT_PAYLOAD, MULTILINE_HISTORY, MULTILINE_PAYLOAD,
                          NEWER_HISTORY, NEWER_PAYLOAD, OPEN_LAYOUT, RENAMED_HISTORY, RENAME_PAYLOAD, RENAME_PHASES,
                          RENAME_REPLY, REVISIONS_PHASES, SAVED_HISTORY, SELECTED_HISTORY, SELECTION_PAYLOADS,
                          SELECTION_REPLY, STALE_CONTENT, STALE_RENAME_PHASES, STALE_SELECTION_PHASES,
                          STALE_HISTORY, STALE_PAYLOAD, STALE_PHASES, STALE_REPLY, SURFACE_BODIES, SURFACE_FILES,
                          SWITCH_HISTORY, SWITCH_PAYLOADS, SWITCH_PHASES, SWITCH_REPLY,
                          UNICODE_ESCAPES_PAYLOAD, UNPIN_HISTORY, UNPIN_PAYLOAD, UNPIN_PHASES, UNPIN_REPLY,
                          check_linux, checkpoint_payload, compact_reply, edited_layout,
                          history_value, layout_evidence, preference_body, read_renderer, reopened_body)


GUEST_FILES = (
    "a2e", "antimatter-next.re", "bin/a2e-nil", "lib/libnilwebview.so",
    "libexec/reliquary.pub", "libexec/probe-pattern", "libexec/probe-webview",
    "libexec/a2e_probe.py", "libexec/probe_listener.py", "libexec/probe_live.py",
    "libexec/probe_renderer.py", "libexec/probe_state.py",
)


def stage_guest(source, target):
    """Relocate the guest without the hosted launcher, Linux NIL VM or unpacked renderer."""
    target.mkdir(mode=0o700)
    for name in GUEST_FILES:
        file = source / name
        require(file.is_file() and not file.is_symlink(), f"missing regular guest file {name}")
        dest = target / name
        dest.parent.mkdir(exist_ok=True)
        shutil.copy2(file, dest)


def run_webview(bundle, image):
    """Run only the packaged launch path, isolated from the user's display and session bus."""
    tools = os.environ.get("X11_TEST_BIN")
    xvfb = shutil.which("xvfb-run", path=f"{tools}:{os.defpath}" if tools else None)
    dbus = shutil.which("dbus-run-session", path=os.defpath)
    require(xvfb and dbus, "live comparison requires xvfb-run and dbus-run-session")
    xvfb = Path(xvfb).absolute()
    with tempfile.TemporaryDirectory(prefix="a2e-live-", dir="/tmp") as folder:
        root = Path(folder)
        cookie = root / "Xauthority"
        cookie.touch(mode=0o600)
        env = dict(HOME=folder, TMPDIR=folder, XDG_RUNTIME_DIR=folder, LANG="C.UTF-8",
                   PATH=f"{xvfb.parent}:{os.defpath}", GTK_A11Y="none")
        # Capture inside the wrapper so D-Bus diagnostics cannot change the receipt.
        command = [dbus, "--", xvfb, "-a", "-f", cookie, "/bin/sh", "-c",
                   'exec "$@" >receipt.json 2>probe.stderr', "probe",
                   bundle / "a2e", "probe", image, "desktop", "live"]
        wall_start = time.time_ns() // 1_000_000
        before = time.monotonic_ns() // 1_000_000
        process = subprocess.Popen(command, cwd=root, env=env, start_new_session=True,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            diagnostics, _ = process.communicate(timeout=120)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
            raise
        after = time.monotonic_ns() // 1_000_000
        wall_end = time.time_ns() // 1_000_000
        errors = root / "probe.stderr"
        require(errors.is_file(), diagnostics.decode(errors="replace") or "WebView launch failed")
        require(process.returncode == 0 and not errors.stat().st_size,
                errors.read_text(errors="replace") or f"desktop live exited with {process.returncode}")
        guest = json.loads((root / "receipt.json").read_bytes())
        launches = [guest, guest["reopen"]] if "reopen" in guest else [guest]
        runs = [run for launch in launches for run in (launch, launch["live_server"])]
        runs.extend(guest[key] for key in ("edit", *COMPLETION, *HISTORY_ACTIONS) if key in guest)
        for key in HISTORY_ACTIONS:
            if key in guest:
                modified = guest[key]["history"]["modified_ms"]
                require(type(modified) is int and wall_start <= modified <= wall_end,
                        "conversation checkpoint timestamp outside guest launch")
        if "setup_save" in guest:
            records = guest["setup_save"]["preferences"]
            times = [records["user"]["value"]["updatedAt"], records["setup"]["value"]["completedAt"],
                     records["user"]["modified_ms"], records["setup"]["modified_ms"]]
            require(all(type(t) is int and wall_start <= t <= wall_end for t in times),
                    "saved preference timestamp outside guest launch")
        for run in runs:
            require(all(before <= t <= after for t in run["anpg"]["monotonic_ms"]),
                    "clock sample outside the live launch")
        return guest


def check_window(guest, address, smoke):
    """Consume every WebView event, binding navigation and readiness to this window."""
    samples = guest["anpg"]["monotonic_ms"]
    require(guest["anpg"]["grants"] == ["edition_read", "clock_read"] and 3 <= len(samples) <= 16
            and all(type(t) is int and t >= 0 for t in samples) and samples == sorted(samples)
            and all(b - a >= smoke["sleep_ms"] for a, b in zip(samples[2:], samples[3:]))
            and len(guest["services"]) <= 256, "invalid desktop clock or service accounting")
    rows = iter(guest["services"])
    handles, operations = set(), set()
    sequence = 0

    def call(name, expected=None, **fields):
        row = next(rows, None)
        require(row is not None, f"missing WebView {name}")
        value = row["value"]
        operation = "TIME_SLEEP" if name == "TIME_SLEEP" else "webview.v1." + name
        wanted = dict(operation=operation, value=value, error="", **fields)
        require(reliquary.canonical(row) == reliquary.canonical(wanted)
                and type(value) is (str if name == "event_text" else int)
                and (expected is None or value == expected), f"incorrect WebView {name}")
        return value

    def event(kind, operation):
        nonlocal sequence
        handle = call("poll")
        require(handle > 0 and handle not in handles, "invalid WebView event handle")
        handles.add(handle)
        call("event_number", window, field="window")
        call("event_number", kind, field="kind")
        current = call("event_number", field="sequence")
        require(current > sequence, "out-of-order WebView event")
        sequence = current
        call("event_number", operation, field="operation")
        call("event_number", int(kind != 1), field="value_kind")
        for field in ("source_kind", "frame_kind", "failure_kind"):
            call("event_number", 0, field=field)
        payload = call("event_text", field="payload_json")
        for field in ("source_url", "source_origin", "detail"):
            call("event_text", "", field=field)
        call("release_event", 1)
        return payload

    def completion(name, kind, **fields):
        operation = call(name, **fields)
        require(operation > 0 and operation not in operations, "invalid WebView operation")
        operations.add(operation)
        return json.loads(event(kind, operation))

    require(0 <= call("configure") <= 7, "WebView configuration failed")
    window = call("window")
    handles.add(window)
    require(window > 0 and event(1, 0) == "", "invalid window creation")
    call("set_minimum_window_size", 1)
    require(completion("navigate", 3, address=address) == address, "wrong WebView destination")
    call("show", 1)
    # One clock for creation, one for navigation and one for each page check.
    for i in range(2, len(samples)):
        result = completion("evaluate_function", 5, script_sha256=smoke["script_sha256"])
        if i == len(samples) - 1:
            require(result == "ready", "WebView did not read setup")
        else:
            require(result in ("Renderer not mounted", "Setup request pending"), "unexpected readiness retry")
            call("TIME_SLEEP", 0, ms=smoke["sleep_ms"])
    call("close", 1)
    require(next(rows, None) is None, "unexpected services after WebView close")


def bridge_body(value):
    return json.dumps({"ok": True, "result": value}, separators=(",", ":"), allow_nan=False).encode()


def check_default(decision, report, function, expected):
    def fields(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate field in guest default")
        return obj

    require(set(decision) == {"event", "execution", "role", "sha256", "function", "value", "steps", "reads", "calls"}
            and decision["event"] == "nil.executed" and decision["execution"] == "anpg-native-nil"
            and decision["role"] == "server" and decision["sha256"] == report["roles"]["server"]["sha256"]
            and decision["function"] == function and type(decision["value"]) is str
            and all(type(decision[k]) is int and decision[k] > 0 for k in ("steps", "reads", "calls"))
            and (decision["value"] + "\n").encode() == expected, f"wrong live result for {function}")
    return json.loads(expected, object_pairs_hook=fields)


def compare_bridge(control, setup, profile, *, saved=False, history=False, edited_history=False,
                   draft=False, cleared=False, stale_draft=False, preserve_clear=False, message_bookmark=False,
                   remove_bookmark=False, draft_revisions=False, multiline_draft=False,
                   unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
                   empty_selection=False, selection_fallback=False, selection_switch=False):
    """Bind each Linux POST to its original default or the exact persisted response."""
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    multiline_draft = multiline_draft or unicode_escapes or thread_rename
    require(control.get("user_json_absent") is (not saved), "unexpected Linux profile state")
    expected = {}
    for channel, default in (("setup:get", setup), ("user:get", profile)):
        value = control["preferences"][channel.split(":")[0]]["value"] if saved else json.loads(default)
        body = preference_body(value) if saved else bridge_body(value)
        expected[channel] = dict(status=200, value=value, body_bytes=len(body), body_sha256=sha256(body).hexdigest())
    if history:
        value = history_value(edited=edited_history, draft=draft, cleared=cleared or preserve_clear,
                              stale_draft=stale_draft and not preserve_clear, message_bookmark=message_bookmark,
                              remove_bookmark=remove_bookmark, draft_revisions=draft_revisions,
                              multiline_draft=multiline_draft, thread_rename=thread_rename,
                              stale_selection=stale_selection, empty_selection=empty_selection,
                              selection_fallback=selection_fallback, selection_switch=selection_switch)
        body = preference_body(value)
        expected["conversations:load"] = dict(status=200, value=value,
                                               body_bytes=len(body), body_sha256=sha256(body).hexdigest())
    require(reliquary.canonical(control.get("bridge")) == reliquary.canonical(expected),
            "first-run bridge replies differ from Linux")


def check_desktop(guest, receipt, report, files, setup, port, *, profile=None, layout=None, reopen=False):
    policy = report["linux_probe"]
    require(guest["event"] == "linux.probe" and guest["scenario"] == "live" and guest["role"] == "desktop"
            and guest["network"] == "private-loopback" and guest["execution"] == "anpg-native-nil"
            and guest["sha256"] == report["roles"]["desktop"]["sha256"]
            and guest["reliquary_sha256"] == receipt["sha256"] and "paired_server" not in guest
            and guest["status"] == "returned" and type(guest["value"]) is int and guest["value"] == 0
            and guest["stdout"] == "Antimatter WebView loaded the renderer and read application setup.\n"
            and all(type(guest[k]) is int and guest[k] > 0 for k in ("steps", "calls", "globals", "patterns")),
            "wrong live desktop identity or exit")
    signed = policy["live"]
    require(policy["smoke"]["setup_function"] == signed["setup"]["function"], "wrong live setup function")
    value = check_default(guest["setup"], report, signed["setup"]["function"], setup)
    require(value["showOnStartup"] is True, "expected fresh setup")
    renderer = guest["renderer"]
    setup_body = bridge_body(value)
    profile_requests = profile_bytes = 0
    editing = policy.get("schema") == "a2e.linux.probe.v20"
    empty = policy.get("schema") == "a2e.linux.probe.v37"
    fallback = policy.get("schema") == "a2e.linux.probe.v38"
    switching = policy.get("schema") == "a2e.linux.probe.v39"
    selecting = empty or fallback or switching or policy.get("schema") == "a2e.linux.probe.v36"
    rename_replay = selecting or policy.get("schema") == "a2e.linux.probe.v35"
    renaming = rename_replay or policy.get("schema") == "a2e.linux.probe.v34"
    escaped = renaming or policy.get("schema") == "a2e.linux.probe.v33"
    multiline = escaped or policy.get("schema") == "a2e.linux.probe.v32"
    revising = multiline or policy.get("schema") == "a2e.linux.probe.v31"
    removing = policy.get("schema") == "a2e.linux.probe.v30"
    bookmarking = removing or policy.get("schema") == "a2e.linux.probe.v29"
    preserving = policy.get("schema") == "a2e.linux.probe.v28"
    replaying = preserving or policy.get("schema") == "a2e.linux.probe.v27"
    clearing = replaying or policy.get("schema") == "a2e.linux.probe.v26"
    drafting = revising or bookmarking or clearing or policy.get("schema") == "a2e.linux.probe.v25"
    checkpoint = drafting or policy.get("schema") == "a2e.linux.probe.v24"
    editing_history = checkpoint or policy.get("schema") == "a2e.linux.probe.v23"
    history = editing_history or policy.get("schema") == "a2e.linux.probe.v22"
    completing = history or policy.get("schema") == "a2e.linux.probe.v21"
    persist = completing or editing or policy.get("schema") == "a2e.linux.probe.v19"
    surface = persist or policy.get("schema") == "a2e.linux.probe.v18"
    saved = completing and reopen
    history_requests = history_bytes = 0
    if history:
        expected = dict(member=signed["members"][0], save=HISTORY["history_save"], read=HISTORY["history_read"],
                        save_clients=4, read_clients=3, save_waits=8, read_waits=6, request_limit=1024,
                        response_limit=1024, max_bytes=768, read_limit=32505856, drain_ms=10000, thread=HISTORY_THREAD)
        require(reliquary.canonical(signed.get("history")) == reliquary.canonical(expected),
                "wrong signed conversation scope")
    else:
        require("history" not in signed, "unexpected conversation scope")
    if editing_history:
        expected = dict(member=signed["members"][0], save=HISTORY_PHASES["history_edit"], clients=4, waits=8,
                        base_revision=1, request_limit=1024, response_limit=1024, message=MESSAGE,
                        stale_content=STALE_CONTENT)
        require(reliquary.canonical(signed.get("history_edit")) == reliquary.canonical(expected),
                "wrong signed conversation edit scope")
    else:
        require("history_edit" not in signed, "unexpected conversation edit scope")
    if drafting:
        expected = dict(member=signed["members"][0], save=DRAFT_PHASES["history_draft"], clients=4, waits=8,
                        base_revision=2, thread_revision=2, request_limit=1024, response_limit=1024,
                        draft=DRAFT, mode="receipt", body_sha256=sha256(DRAFT_PAYLOAD).hexdigest())
        require(reliquary.canonical(signed.get("history_draft")) == reliquary.canonical(expected),
                "wrong signed conversation draft scope")
    else:
        require("history_draft" not in signed, "unexpected conversation draft scope")
    if clearing:
        expected = dict(member=signed["members"][0], save=CLEAR_PHASES["history_clear"], clients=4, waits=8,
                        base_revision=3, thread_revision=2, request_limit=1024, response_limit=1024,
                        drafts={}, mode="receipt", body_sha256=sha256(CLEAR_PAYLOAD).hexdigest())
        require(reliquary.canonical(signed.get("history_clear")) == reliquary.canonical(expected),
                "wrong signed draft clear scope")
    else:
        require("history_clear" not in signed, "unexpected draft clear scope")
    if bookmarking:
        phases = UNPIN_PHASES if removing else BOOKMARK_PHASES
        expected = dict(member=signed["members"][0], save=phases["history_bookmark"], clients=4, waits=8,
                        base_revision=3, thread_revision=2, request_limit=1024, response_limit=1024,
                        bookmark=BOOKMARK, mode="receipt", body_sha256=sha256(BOOKMARK_PAYLOAD).hexdigest())
        if not removing:
            expected["delayed_sha256"] = sha256(STALE_PAYLOAD).hexdigest()
        require(reliquary.canonical(signed.get("history_bookmark")) == reliquary.canonical(expected),
                "wrong signed message bookmark scope")
    else:
        require("history_bookmark" not in signed, "unexpected message bookmark scope")
    if removing:
        expected = dict(member=signed["members"][0], save=UNPIN_PHASES["history_unpin"], clients=4, waits=8,
                        base_revision=4, thread_revision=2, request_limit=1024, response_limit=1024,
                        pinned=[], mode="receipt", body_sha256=sha256(UNPIN_PAYLOAD).hexdigest(),
                        delayed_sha256=sha256(BOOKMARK_CHECKPOINT_PAYLOAD).hexdigest())
        require(reliquary.canonical(signed.get("history_unpin")) == reliquary.canonical(expected),
                "wrong signed bookmark removal scope")
    else:
        require("history_unpin" not in signed, "unexpected bookmark removal scope")
    current = (FRESH_HISTORY, FRESH_PAYLOAD)
    if multiline:
        current = (MULTILINE_HISTORY, UNICODE_ESCAPES_PAYLOAD if escaped else MULTILINE_PAYLOAD)
    for phase, revision, snapshot, request in (("history_newer", 3, NEWER_HISTORY, NEWER_PAYLOAD),
                                               ("history_fresh", 4, *current)):
        if revising:
            expected = dict(member=signed["members"][0], save=REVISIONS_PHASES[phase], clients=4, waits=8,
                            base_revision=revision, thread_revision=2, request_limit=1024, response_limit=1024,
                            draft=snapshot["drafts"]["desk-1"], mode="receipt", body_sha256=sha256(request).hexdigest())
            if phase == "history_newer":
                expected["delayed_sha256"] = sha256(STALE_PAYLOAD).hexdigest()
            require(reliquary.canonical(signed.get(phase)) == reliquary.canonical(expected),
                    f"wrong signed {phase} scope")
        else:
            require(phase not in signed, f"unexpected {phase} scope")
    if renaming:
        expected = dict(member=signed["members"][0], save=RENAME_PHASES["history_rename"], clients=4, waits=8,
                        base_revision=5, thread_revision=2, request_limit=1024, response_limit=1024,
                        title=RENAMED_HISTORY["threads"][0]["title"], mode="receipt",
                        body_sha256=sha256(RENAME_PAYLOAD).hexdigest())
        require(reliquary.canonical(signed.get("history_rename")) == reliquary.canonical(expected),
                "wrong signed thread rename scope")
    else:
        require("history_rename" not in signed, "unexpected thread rename scope")
    if replaying or bookmarking or revising:
        prior = 4 if removing else 3
        delayed = BOOKMARK_CHECKPOINT_PAYLOAD if removing else STALE_PAYLOAD
        expected = dict(member=signed["members"][0], save=STALE_PHASES["history_stale"], clients=4, waits=8,
                        base_revision=prior, current_revision=prior + 1, thread_revision=2, request_limit=1024,
                        response_limit=1024, mode="receipt", body_sha256=sha256(delayed).hexdigest())
        if preserving or bookmarking or revising:
            expected["allow_replace"] = False
        require(reliquary.canonical(signed.get("history_stale")) == reliquary.canonical(expected),
                "wrong signed stale draft scope")
    else:
        require("history_stale" not in signed, "unexpected stale draft scope")
    if rename_replay:
        replay = dict(signed["history_stale"], base_revision=5, current_revision=6, current_thread_revision=3,
                      body_sha256=sha256(MULTILINE_CHECKPOINT_PAYLOAD).hexdigest())
        require(reliquary.canonical(signed.get("history_rename_replay")) == reliquary.canonical(replay),
                "wrong signed stale rename scope")
    else:
        require("history_rename_replay" not in signed, "unexpected stale rename scope")
    payloads = selection_payloads(empty, fallback)
    for phase, payload in payloads.items():
        if selecting:
            publish = phase == "history_select"
            expected = dict(signed["history_rename_replay"], base_revision=6 if publish else 5,
                            current_revision=6 if publish else 7, active_thread_id=None if fallback else "desk-2",
                            body_sha256=sha256(payload).hexdigest(), allow_replace=publish)
            del expected["thread_revision"], expected["current_thread_revision"]
            require(reliquary.canonical(signed.get(phase)) == reliquary.canonical(expected),
                    f"wrong signed {phase} scope")
        else:
            require(phase not in signed, f"unexpected {phase} scope")
    for phase, payload in SWITCH_PAYLOADS.items():
        if switching:
            publish = phase == "history_switch"
            expected = dict(signed["history_selection_only"], base_revision=7, current_revision=7 if publish else 8,
                            active_thread_id="desk-1", body_sha256=sha256(payload).hexdigest(), allow_replace=publish)
            require(reliquary.canonical(signed.get(phase)) == reliquary.canonical(expected),
                    f"wrong signed {phase} scope")
        else:
            require(phase not in signed, f"unexpected {phase} scope")
    state = dict(draft=drafting, cleared=clearing, stale_draft=replaying and not preserving,
                 message_bookmark=bookmarking, remove_bookmark=removing, draft_revisions=revising,
                 multiline_draft=multiline, thread_rename=renaming, stale_selection=selecting, empty_selection=empty,
                 selection_switch=switching)
    if checkpoint:
        payload = checkpoint_payload(**state)
        reply = FALLBACK_REPLY if fallback else compact_reply(**state)
        revision = history_value(edited=True, **state)["revision"]
        expected = dict(channel=CHECKPOINT, mode="receipt", revision=revision, requests=1,
                        request_limit=1024, response_limit=1024, body_sha256=sha256(payload).hexdigest(),
                        reply_sha256=sha256(reply).hexdigest())
        if fallback:
            expected.update(allow_replace=True, result_revision=8, active_thread_id="desk-2")
        require(reliquary.canonical(signed.get("checkpoint")) == reliquary.canonical(expected),
                "wrong signed renderer checkpoint scope")
    else:
        require("checkpoint" not in signed, "unexpected renderer checkpoint scope")
    if not checkpoint or not reopen:
        require("checkpoint_requests" not in renderer, "unexpected renderer checkpoint")
    if not history or not reopen:
        require("history" not in guest["live_server"] and "history_requests" not in renderer,
                "unexpected conversation read")
    if completing:
        expected = dict(clients=4, waits=8, member=signed["members"][0], save=COMPLETION["setup_save"],
                        read=COMPLETION["setup_read"], name="Ada", read_limit=32768, max_bytes=768,
                        request_limit=256, response_limit=1024)
        require(reliquary.canonical(signed.get("completion")) == reliquary.canonical(expected),
                "wrong signed completion scope")
    else:
        require("completion" not in signed, "unexpected setup completion")
    if surface or policy.get("schema") == "a2e.linux.probe.v17":
        require(signed["bridge"] == ["setup:get", "user:get"]
                and signed.get("profile_function") == "antimatter__preferences__default_profile"
                and profile is not None and "profile" in guest
                and guest["live_server"].get("user_json_absent") is (not saved),
                "missing first-run profile evidence")
        person = check_default(guest["profile"], report, signed["profile_function"], profile)
        fresh = dict(name="", pronouns="", about="", updatedAt=0)
        require(reliquary.canonical(person) == reliquary.canonical(fresh), "expected an empty first-run profile")
        profile_requests = renderer.get("profile_requests")
        require(type(profile_requests) is int and profile_requests > 0, "missing live profile read")
        profile_body = bridge_body(person)
        if saved:
            prefs = guest["live_server"].get("preferences")
            check_preferences(prefs, setup)
            setup_body = preference_body(prefs["setup"]["value"])
            profile_body = preference_body(prefs["user"]["value"])
        else:
            require("preferences" not in guest["live_server"], "unexpected saved preferences")
        profile_bytes = len(profile_body) * profile_requests
        expected = {"setup:get": sha256(setup_body).hexdigest(), "user:get": sha256(profile_body).hexdigest()}
        if history and reopen:
            # Only v38 changes the selection between loading the saved state and recording the final file.
            check_history(guest["live_server"].get("history"), edited=editing_history, **state,
                          selection_fallback=fallback, fallback_applied=fallback)
            history_requests = renderer.get("history_requests")
            require(type(history_requests) is int and history_requests > 0, "missing conversation read")
            if fallback or switching:
                require(history_requests == 1, "expected one load before the selection checkpoint")
            history_body = preference_body(history_value(edited=editing_history, **state, selection_fallback=fallback))
            history_bytes = len(history_body) * history_requests
            expected["conversations:load"] = sha256(history_body).hexdigest()
            if checkpoint:
                require(type(renderer.get("checkpoint_requests")) is int and renderer["checkpoint_requests"] == 1,
                        "expected one renderer checkpoint")
                expected[CHECKPOINT] = sha256(reply).hexdigest()
        require(renderer.get("bridge_sha256") == expected, "wrong delivered first-run bridge digests")
    else:
        require(signed["bridge"] == ["setup:get"] and "profile_function" not in signed and profile is None
                and "profile" not in guest and "profile_requests" not in renderer and "bridge_sha256" not in renderer,
                "unexpected profile read in v16")
    order = renderer["order"]
    clients = signed["clients"]
    responses = dict(files)
    channels = dict(SURFACE_BODIES)
    if editing:
        expected = dict(clients=6, waits=12, member=signed["members"][0], expected_version=1,
                        commits=2, name="Plan", stale_name="Old!")
        require(reliquary.canonical(signed.get("edit")) == reliquary.canonical(expected),
                "wrong signed Lambda edit scope")
    else:
        require("edit" not in signed and "edit" not in guest, "unexpected Lambda edit")
    if persist:
        count = len(files) + len(channels)
        reopened = count + int(checkpoint)
        expected = dict(expected_version=0, max_bytes=3072, commits=1,
                        reopen=dict(clients=reopened, waits=2*reopened, response_limit=4096, read_limit=921600))
        require(layout is not None and clients == count + 1
                and reliquary.canonical(signed.get("layout")) == reliquary.canonical(expected),
                "wrong signed Lambda layout scope")
        if reopen:
            clients = reopened
            channels[OPEN_LAYOUT] = reopened_body(layout, 2 if editing else 1)
            if checkpoint:
                channels[CHECKPOINT] = reply
        else:
            channels[COMMIT] = COMMITTED
    else:
        require(not reopen and layout is None and "layout" not in signed and "layout" not in guest["live_server"],
                "unexpected Lambda layout")
    require(type(order) is list and all(type(name) is str for name in order)
            and order[:1] == ["index.html"] and len(order) == clients, "wrong live renderer order")
    if surface:
        expected = dict(channels=list(SURFACE_BODIES) + ([COMMIT] if persist else []),
                        method="POST", path="/api/bridge", max_bytes=4096 if persist else 256,
                        response_limit=1024, missing=SURFACE_FILES)
        require(reliquary.canonical(signed.get("guest_bridge")) == reliquary.canonical(expected)
                and guest["live_server"].get("surface_files_absent") == SURFACE_FILES
                and [name for name in order if name in channels] == list(channels),
                "wrong Lambda desktop traffic or state")
        responses.update(channels)
    else:
        require("guest_bridge" not in signed and "surface_files_absent" not in guest["live_server"],
                "unexpected Lambda desktop reads")
    require(sorted(name for name in files if name != "index.html") == signed["members"]
            and sorted(order) == sorted(responses)
            and renderer["files"] == {name: sha256(body).hexdigest() for name, body in files.items()},
            "wrong live renderer order or body digests")
    require(all(type(renderer[k]) is int for k in ("bytes", "requests", "setup_requests", "rejected"))
            and renderer["setup_requests"] > 0 and renderer["rejected"] >= 0, "invalid renderer counters")
    replies = renderer["setup_requests"] + profile_requests + history_requests
    delivered = (sum(map(len, responses.values())) + len(setup_body) * renderer["setup_requests"]
                 + profile_bytes + history_bytes)
    require(renderer["requests"] == len(order) + replies + renderer["rejected"] <= 512
            and renderer["bytes"] == delivered, "wrong live renderer transfer counts")
    address = f"http://127.0.0.1:{port}/"
    require(type(port) is int and 1 <= port <= 65535 and renderer["address"] == address,
            "WebView and guest server used different listeners")
    check_window(guest, address, policy["smoke"])
    # The server reaches its first wait before the window starts. At least
    # one subsequent server sample must cover a request from this window.
    server_times = guest["live_server"]["anpg"]["monotonic_ms"]
    require(server_times[0] <= guest["anpg"]["monotonic_ms"][0] <= server_times[-1],
            "server and WebView clocks do not overlap")
    return {name: responses[name] for name in order[1:]}


def check_restart(first, second, *, preserve_clear=False, message_bookmark=False, remove_bookmark=False,
                  draft_revisions=False, multiline_draft=False, unicode_escapes=False, thread_rename=False,
                  stale_rename=False, stale_selection=False, empty_selection=False, selection_fallback=False,
                  selection_switch=False):
    """Bind the windows and optional edit to sequential launches on one private profile."""
    def directory(run):
        rows = [row for row in run["services"] if row["operation"] == "file.inspect_verified_rooted_directory"
                and row.get("path") == "/state/dimension-settings"]
        require(len(rows) == 1 and rows[0]["error"] == "" and type(rows[0]["value"]) is str
                and len(rows[0]["value"].split(":")) == 2 and all(x.isdecimal() for x in rows[0]["value"].split(":")),
                "missing guest Dimension directory identity")
        return rows[0]["value"]

    before, after = first["live_server"], second["live_server"]
    saved = first.get("edit", before)
    require(directory(before) == directory(saved) == directory(after) and saved["layout"] == after["layout"]
            and saved["settings"] == after["settings"], "guest layout changed on restart")
    end = max(run["anpg"]["monotonic_ms"][-1] for run in (first, before))
    start = min(run["anpg"]["monotonic_ms"][0] for run in (second, after))
    if "edit" in first:
        require(before["layout"]["path"] != saved["layout"]["path"]
                and before["settings"] != saved["settings"], "missing guest layout replacement")
        require(end <= saved["anpg"]["monotonic_ms"][0], "edit started before desktop shutdown")
        end = saved["anpg"]["monotonic_ms"][-1]
    editing_history = "history_edit" in first
    drafting = "history_draft" in first
    clearing = "history_clear" in first
    replaying = "history_stale" in first
    require(not drafting or editing_history, "missing edit before draft")
    require(not clearing or drafting, "missing draft before clear")
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    multiline_draft = multiline_draft or unicode_escapes or thread_rename
    draft_revisions = draft_revisions or multiline_draft
    message_bookmark = message_bookmark or remove_bookmark
    require(("history_rename" in first) == thread_rename, "wrong thread rename phase")
    require(("history_rename_replay" in first) == stale_rename, "wrong delayed rename phase")
    require(all((phase in first) == stale_selection for phase in SELECTION_PAYLOADS), "wrong selection phases")
    require(("history_fallback_read" in first) == selection_fallback and not (selection_fallback and empty_selection),
            "wrong fallback read phase")
    require(all((phase in first) == selection_switch for phase in SWITCH_PAYLOADS)
            and not (selection_switch and (selection_fallback or empty_selection)), "wrong selection switch phases")
    history_phases = (SWITCH_PHASES if selection_switch else STALE_SELECTION_PHASES if stale_selection else
                      STALE_RENAME_PHASES if stale_rename else
                      RENAME_PHASES if thread_rename else REVISIONS_PHASES if draft_revisions
                      else UNPIN_PHASES if remove_bookmark else BOOKMARK_PHASES if message_bookmark else STALE_PHASES)
    require(("history_newer" in first) == ("history_fresh" in first) == draft_revisions,
            "wrong draft revision phases")
    require(not draft_revisions or (history_phases.keys() <= first.keys()
                                    and not (message_bookmark or clearing or preserve_clear)),
            "missing or conflicting draft revision phase")
    require(("history_bookmark" in first) == message_bookmark, "wrong bookmark phase")
    require(("history_unpin" in first) == remove_bookmark, "wrong bookmark removal phase")
    require(not message_bookmark or (history_phases.keys() <= first.keys() and not clearing and not preserve_clear),
            "missing or conflicting bookmark phase")
    require(not replaying or clearing or message_bookmark or draft_revisions, "missing edit before delayed save")
    require(not preserve_clear or replaying, "missing stale draft replay after clear")
    read_only = preserve_clear or message_bookmark or draft_revisions
    previous_history = None
    for phase in (*COMPLETION, *history_phases):
        if phase not in first:
            continue
        run = first[phase]
        require(directory(before) == directory(run) and run["layout"] == after["layout"]
                and run["settings"] == after["settings"]
                and reliquary.canonical(run["preferences"]) == reliquary.canonical(after["preferences"]),
                "guest preferences or layout changed on restart")
        if phase in history_phases:
            selected = stale_selection and phase in (*SELECTION_PAYLOADS, *SWITCH_PAYLOADS, "history_read")
            check_history(run.get("history"), edited=editing_history and phase != "history_save",
                          draft=drafting and phase not in ("history_save", "history_edit"),
                          cleared=clearing and phase in ("history_clear", "history_stale", "history_read"),
                          stale_draft=replaying and not read_only and phase in ("history_stale", "history_read"),
                          message_bookmark=message_bookmark and phase in (
                              "history_bookmark", "history_stale", "history_read"),
                          remove_bookmark=remove_bookmark and phase in (
                              "history_unpin", "history_stale", "history_read"),
                          newer_draft=draft_revisions and phase in ("history_newer", "history_stale"),
                          draft_revisions=draft_revisions and phase in ("history_fresh", "history_read"),
                          multiline_draft=multiline_draft and phase in ("history_fresh", "history_read"),
                          thread_rename=thread_rename and phase in ("history_rename", "history_read"),
                          stale_rename=stale_rename and phase == "history_rename_replay",
                          stale_selection=selected, empty_selection=empty_selection and selected,
                          selection_fallback=selection_fallback and selected,
                          selection_switch=selection_switch and phase in SWITCH_RESULTS)
            if phase in ("history_read", "history_rename_replay", "history_switch_replay", *SELECTION_REPLAYS) or (
                    phase == "history_stale" and read_only):
                require(reliquary.canonical(run["history"]) == reliquary.canonical(previous_history),
                        "guest conversation changed during read-only replay")
            elif phase != "history_save":
                require(previous_history is not None and previous_history["modified_ms"] < run["history"]["modified_ms"],
                        "conversation publication did not follow the previous save")
            previous_history = run["history"]
        else:
            require("history" not in run, "conversation checkpoint appeared before save")
        require(end <= run["anpg"]["monotonic_ms"][0], "overlapping preference servers")
        end = run["anpg"]["monotonic_ms"][-1]
    if selection_fallback:
        reader = first["history_fallback_read"]
        check_history(after.get("history"), selection_fallback=True, fallback_applied=True)
        require(previous_history["modified_ms"] < after["history"]["modified_ms"],
                "fallback did not advance the published conversation")
        require(directory(before) == directory(reader) and reader["layout"] == after["layout"]
                and reader["settings"] == after["settings"]
                and reliquary.canonical(reader["preferences"]) == reliquary.canonical(after["preferences"])
                and reliquary.canonical(reader.get("history")) == reliquary.canonical(after["history"]),
                "fallback reader changed the saved state")
        require(max(run["anpg"]["monotonic_ms"][-1] for run in (second, after))
                <= reader["anpg"]["monotonic_ms"][0], "fallback read overlaps the reopened desktop")
        require("checkpoint_requests" in second["renderer"], "missing fallback checkpoint")
    elif previous_history is not None:
        require(reliquary.canonical(previous_history) == reliquary.canonical(after.get("history")),
                "guest conversation changed on restart")
        require(not selection_switch or "checkpoint_requests" in second["renderer"], "missing switch checkpoint")
    if "setup_read" in first:
        saved = [row["body_sha256"] for row in first["setup_save"]["services"] if row["operation"] == "net.send_some"]
        reads = [row["body_sha256"] for row in first["setup_read"]["services"] if row["operation"] == "net.send_some"]
        require(len(saved) == len(reads) == 4 and saved == reads, "preferences changed on read-back")
        expected = dict(zip(COMPLETION["setup_read"], reads[2:], strict=True))
        if "history_read" in first:
            checkpoint, restored = [[row["body_sha256"] for row in first[phase]["services"]
                                     if row["operation"] == "net.send_some"] for phase in HISTORY]
            if editing_history:
                edits = [row["body_sha256"] for row in first["history_edit"]["services"]
                         if row["operation"] == "net.send_some"]
                require(len(checkpoint) == len(edits) == 4 and checkpoint[:2] == edits[:2]
                        and checkpoint[-1] == sha256(preference_body(SAVED_HISTORY)).hexdigest()
                        and edits[-2:] == [sha256(preference_body(EDITED_HISTORY)).hexdigest()] * 2,
                        "conversation edit and stale reply do not match the checkpoints")
                checkpoint = edits
            if drafting:
                drafts = [row["body_sha256"] for row in first["history_draft"]["services"]
                          if row["operation"] == "net.send_some"]
                require(drafts == [*checkpoint[:2], sha256(DRAFT_REPLY).hexdigest(),
                                   sha256(preference_body(DRAFT_HISTORY)).hexdigest()],
                        "wrong compact draft receipt or saved conversation body")
                checkpoint = drafts
            require(len(checkpoint) == 4, "incomplete conversation publication")
            full = checkpoint[-1]
            if clearing or message_bookmark or draft_revisions:
                if draft_revisions:
                    phase, value = "history_newer", NEWER_HISTORY
                elif message_bookmark:
                    phase, value = "history_bookmark", BOOKMARK_HISTORY
                else:
                    phase, value = "history_clear", CLEARED_HISTORY
                sends = [row for row in first[phase]["services"] if row["operation"] == "net.send_some"]
                full = sha256(preference_body(value)).hexdigest()
                if remove_bookmark:
                    pinned = [*checkpoint[:2], sha256(CLEAR_REPLY).hexdigest(), full]
                    require([row["body_sha256"] for row in sends] == pinned,
                            "missing revision 4 bookmark receipt or full read-back")
                    sends = [row for row in first["history_unpin"]["services"] if row["operation"] == "net.send_some"]
                    full = sha256(preference_body(UNPIN_HISTORY)).hexdigest()
                receipt_digest = sha256(UNPIN_REPLY if remove_bookmark else CLEAR_REPLY).hexdigest()
                require([row["body_sha256"] for row in sends] == [*checkpoint[:2], receipt_digest, receipt_digest]
                        and reliquary.canonical(sends[-1]) == reliquary.canonical(sends[-2]),
                        "wrong compact receipt or second reply")
            if replaying:
                replay = [row["body_sha256"] for row in first["history_stale"]["services"]
                          if row["operation"] == "net.send_some"]
                if not read_only:
                    full = sha256(preference_body(STALE_HISTORY)).hexdigest()
                receipt = UNPIN_REPLY if remove_bookmark else CLEAR_REPLY if read_only else STALE_REPLY
                require(replay == [*checkpoint[:2], sha256(receipt).hexdigest(), full],
                        "wrong stale draft receipt or conversation body")
            if draft_revisions:
                fresh = [row["body_sha256"] for row in first["history_fresh"]["services"]
                         if row["operation"] == "net.send_some"]
                full = sha256(preference_body(MULTILINE_HISTORY if multiline_draft else FRESH_HISTORY)).hexdigest()
                require(fresh == [*checkpoint[:2], sha256(UNPIN_REPLY).hexdigest(), full],
                        "wrong fresh draft receipt or conversation body")
            if thread_rename:
                renamed = [row["body_sha256"] for row in first["history_rename"]["services"]
                           if row["operation"] == "net.send_some"]
                full = sha256(preference_body(RENAMED_HISTORY)).hexdigest()
                require(renamed == [*checkpoint[:2], sha256(RENAME_REPLY).hexdigest(), full],
                        "wrong rename receipt or conversation body")
                if stale_rename:
                    replayed = [row["body_sha256"] for row in first["history_rename_replay"]["services"]
                                if row["operation"] == "net.send_some"]
                    require(replayed == renamed, "delayed rename changed the receipt or conversation body")
            if stale_selection:
                selected_history = (FALLBACK_PENDING_HISTORY if selection_fallback else
                                    EMPTY_SELECTED_HISTORY if empty_selection else SELECTED_HISTORY)
                full = sha256(preference_body(selected_history)).hexdigest()
                for phase in SELECTION_PAYLOADS:
                    replies = [row["body_sha256"] for row in first[phase]["services"]
                               if row["operation"] == "net.send_some"]
                    require(replies == [*checkpoint[:2], sha256(SELECTION_REPLY).hexdigest(), full],
                            f"wrong selection receipt or conversation body in {phase}")
            if selection_switch:
                full = sha256(preference_body(SWITCH_HISTORY)).hexdigest()
                for phase in SWITCH_PAYLOADS:
                    replies = [row["body_sha256"] for row in first[phase]["services"]
                               if row["operation"] == "net.send_some"]
                    require(replies == [*checkpoint[:2], sha256(SWITCH_REPLY).hexdigest(), full],
                            f"wrong switch receipt or conversation body in {phase}")
            require(restored == [*checkpoint[:2], full],
                    "conversation response changed on read-back")
            if selection_fallback:
                readback = [row["body_sha256"] for row in first["history_fallback_read"]["services"]
                            if row["operation"] == "net.send_some"]
                require(readback == [*checkpoint[:2], sha256(preference_body(FALLBACK_HISTORY)).hexdigest()],
                        "wrong conversation after the fallback save")
            expected["conversations:load"] = restored[-1]
            renderer = second["renderer"]
            if "checkpoint_requests" in renderer:
                order = renderer["order"]
                reply = compact_reply(draft=drafting, cleared=clearing, stale_draft=replaying and not read_only,
                                      message_bookmark=message_bookmark, remove_bookmark=remove_bookmark,
                                      draft_revisions=draft_revisions, multiline_draft=multiline_draft,
                                      thread_rename=thread_rename, stale_selection=stale_selection,
                                      empty_selection=empty_selection, selection_fallback=selection_fallback,
                                      fallback_applied=selection_fallback, selection_switch=selection_switch)
                sent = [row["body_sha256"] for row in after["services"] if row["operation"] == "net.send_some"]
                require(editing_history and type(renderer["checkpoint_requests"]) is int
                        and renderer["checkpoint_requests"] == 1 and order.count(CHECKPOINT) == 1
                        and OPEN_LAYOUT in order and order.index(OPEN_LAYOUT) < order.index(CHECKPOINT)
                        and len(sent) == len(order)
                        and sent[order.index(CHECKPOINT)] == sha256(reply).hexdigest(),
                        "missing renderer checkpoint or incorrect compact reply")
                expected[CHECKPOINT] = sent[order.index(CHECKPOINT)]
        require(second["renderer"]["bridge_sha256"] == expected,
                "bridge bodies changed between save, read-back and final WebView")
    require(end <= start, "overlapping desktop launches")


def check(pair, *, first_run_profile=False, lambda_desktop=False, lambda_layout=False, lambda_edit=False,
          setup_completion=False, conversation_restart=False, conversation_edit=False, renderer_checkpoint=False,
          conversation_draft=False, clear_draft=False, stale_draft=False, preserve_clear=False, message_bookmark=False,
          remove_bookmark=False, draft_revisions=False, multiline_draft=False,
          unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
          empty_selection=False, selection_fallback=False, selection_switch=False):
    linux, bundle = pair / "linux", pair / "anomalous"
    image = bundle / "antimatter-next.re"
    receipt, report, spans = reliquary.admit(reliquary.snapshot(image, reliquary.LIMIT),
                                              reliquary.snapshot(bundle / "libexec/reliquary.pub", 32))
    policy = report.get("linux_probe", {})
    editing = policy.get("schema") == "a2e.linux.probe.v20"
    empty = policy.get("schema") == "a2e.linux.probe.v37"
    fallback = policy.get("schema") == "a2e.linux.probe.v38"
    switching = policy.get("schema") == "a2e.linux.probe.v39"
    selecting = empty or fallback or switching or policy.get("schema") == "a2e.linux.probe.v36"
    rename_replay = selecting or policy.get("schema") == "a2e.linux.probe.v35"
    renaming = rename_replay or policy.get("schema") == "a2e.linux.probe.v34"
    escaped = renaming or policy.get("schema") == "a2e.linux.probe.v33"
    multiline = escaped or policy.get("schema") == "a2e.linux.probe.v32"
    revising = multiline or policy.get("schema") == "a2e.linux.probe.v31"
    removing = policy.get("schema") == "a2e.linux.probe.v30"
    bookmarking = removing or policy.get("schema") == "a2e.linux.probe.v29"
    preserving = policy.get("schema") == "a2e.linux.probe.v28"
    replaying = preserving or policy.get("schema") == "a2e.linux.probe.v27"
    clearing = replaying or policy.get("schema") == "a2e.linux.probe.v26"
    drafting = revising or bookmarking or clearing or policy.get("schema") == "a2e.linux.probe.v25"
    checkpoint = drafting or policy.get("schema") == "a2e.linux.probe.v24"
    editing_history = checkpoint or policy.get("schema") == "a2e.linux.probe.v23"
    history = editing_history or policy.get("schema") == "a2e.linux.probe.v22"
    completing = history or policy.get("schema") == "a2e.linux.probe.v21"
    persist = completing or editing or policy.get("schema") == "a2e.linux.probe.v19"
    surface = persist or policy.get("schema") == "a2e.linux.probe.v18"
    fresh = surface or policy.get("schema") == "a2e.linux.probe.v17"
    require(fresh or policy.get("schema") == "a2e.linux.probe.v16", "expected a signed live renderer probe")
    require(fresh or not first_run_profile, "package with --first-run-profile first")
    require(surface or not lambda_desktop, "package with --lambda-desktop first")
    require(persist or not lambda_layout, "package with --lambda-layout first")
    require(editing or not lambda_edit, "package with --lambda-edit first")
    require(completing or not setup_completion, "package with --setup-completion first")
    require(history or not conversation_restart, "package with --conversation-restart first")
    require(editing_history or not conversation_edit, "package with --conversation-edit first")
    require(checkpoint or not renderer_checkpoint, "package with --renderer-checkpoint first")
    require(drafting or not conversation_draft, "package with --conversation-draft first")
    require(clearing or not clear_draft, "package with --clear-draft first")
    require(not stale_draft or (replaying and not preserving), "package with --stale-draft first")
    require(preserving or not preserve_clear, "package with --preserve-clear first")
    require(not message_bookmark or (bookmarking and not removing), "package with --message-bookmark first")
    require(not remove_bookmark or removing, "package with --remove-bookmark first")
    require(not draft_revisions or (revising and not multiline), "package with --draft-revisions first")
    require(not multiline_draft or (multiline and not escaped), "package with --multiline-draft first")
    require(not unicode_escapes or (escaped and not renaming), "package with --unicode-escapes first")
    require(not thread_rename or (renaming and not rename_replay), "package with --thread-rename first")
    require(not stale_rename or (rename_replay and not selecting), "package with --stale-rename first")
    require(not stale_selection or (selecting and not empty and not fallback and not switching),
            "package with --stale-selection first")
    require(not empty_selection or empty, "package with --empty-selection first")
    require(not selection_fallback or fallback, "package with --selection-fallback first")
    require(not selection_switch or switching, "package with --selection-switch first")
    for name in ("bin/nilinterpreter", "lib/libnilwebview.so"):
        require(sha256((linux / name).read_bytes()).hexdigest() == report["runtime"][name], f"mismatched {name}")
    for role in ("server", "desktop"):
        edition = linux / f"share/antimatter/{role}.nil"
        require(sha256(edition.read_bytes()).hexdigest() == report["roles"][role]["sha256"],
                f"mismatched Linux {role}")
    files = {}
    for name in ("index.html", *policy["live"]["members"]):
        body = bytes(spans[reliquary.DATA + "renderer/" + name])
        target = None if name == "index.html" else name
        require(body == read_renderer(linux / "share/antimatter/renderer", target, live=True),
                f"Linux renderer differs from signed {name}")
        files[name] = body
    with tempfile.TemporaryDirectory(prefix="a2e-live-guest-") as folder:
        minimal = Path(folder) / "guest"
        stage_guest(bundle, minimal)
        setup = setup_bytes(minimal, minimal / image.name, report, folder)
        profile = None
        if fresh:
            profile = default_bytes(minimal, minimal / image.name, report, folder, policy["live"]["profile_function"])
        guest = run_webview(minimal, minimal / image.name)
    index = files["index.html"]
    launches = {"fresh": guest}
    initial = restored = None
    require(("edit" in guest) == editing, "unexpected or missing edit launch")
    require(all((key in guest) == completing for key in COMPLETION), "wrong setup launch count")
    require(all((key in guest) == history for key in HISTORY), "wrong conversation launch count")
    require(("history_edit" in guest) == editing_history, "wrong conversation edit count")
    require(("history_draft" in guest) == drafting, "wrong conversation draft count")
    require(("history_clear" in guest) == clearing, "wrong draft clear count")
    require(("history_bookmark" in guest) == bookmarking, "wrong message bookmark count")
    require(("history_unpin" in guest) == removing, "wrong bookmark removal count")
    require(("history_newer" in guest) == ("history_fresh" in guest) == revising, "wrong draft revision count")
    require(("history_stale" in guest) == (replaying or bookmarking or revising), "wrong delayed save count")
    require(("history_rename" in guest) == renaming, "wrong thread rename count")
    require(("history_rename_replay" in guest) == rename_replay, "wrong delayed rename count")
    require(all((phase in guest) == selecting for phase in SELECTION_PAYLOADS), "wrong selection launch count")
    require(("history_fallback_read" in guest) == fallback, "wrong fallback read count")
    require(all((phase in guest) == switching for phase in SWITCH_PAYLOADS), "wrong selection switch launch count")
    history_phases = (SWITCH_PHASES if switching else STALE_SELECTION_PHASES if selecting else
                      STALE_RENAME_PHASES if rename_replay else
                      RENAME_PHASES if renaming else REVISIONS_PHASES if revising
                      else UNPIN_PHASES if removing else BOOKMARK_PHASES if bookmarking
                      else STALE_PHASES if replaying else CLEAR_PHASES if clearing
                      else DRAFT_PHASES if drafting else HISTORY_PHASES if editing_history else HISTORY)
    if persist:
        nested = {"edit", "reopen", *COMPLETION, *HISTORY_ACTIONS}
        require(type(guest.get("reopen")) is dict and not nested.intersection(guest["reopen"]),
                "expected exactly two live desktops")
        initial = received_layout(guest["live_server"]["services"])
        if editing:
            require(type(guest["edit"]) is dict and not {"edit", "reopen", "live_server"} & guest["edit"].keys(),
                    "expected one edit server")
            launches["edit"] = None
        if completing:
            for phase in (*COMPLETION, *history_phases) if history else COMPLETION:
                require(type(guest[phase]) is dict and not (nested | {"live_server"}).intersection(guest[phase]),
                        "expected an independent preference server")
                launches[phase] = None
        launches["restart"] = guest["reopen"]
        if fallback:
            reader = guest["history_fallback_read"]
            require(type(reader) is dict and not (nested | {"live_server"}).intersection(reader),
                    "expected an independent server after the fallback save")
            launches["history_fallback_read"] = None
        restored = edited_layout(initial) if editing else initial
        check_restart(guest, guest["reopen"], preserve_clear=preserving, message_bookmark=bookmarking,
                      remove_bookmark=removing, draft_revisions=revising, multiline_draft=multiline,
                      unicode_escapes=escaped, thread_rename=renaming, stale_rename=rename_replay,
                      stale_selection=selecting, empty_selection=empty, selection_fallback=fallback,
                      selection_switch=switching)
    else:
        require("reopen" not in guest, "unexpected second live desktop")

    traces, orders, roots, options = {}, {}, [], {}
    for phase, desktop in launches.items():
        edit, restart = phase == "edit", phase == "restart"
        layout = restored if restart else initial
        reopen = phase != "fresh"
        server = guest[phase] if desktop is None else desktop["live_server"]
        completion = phase if completing and reopen else None
        require(server["event"] == "linux.probe" and "first_launch" not in server, "expected one guest server")
        options[phase] = dict(layout=layout, reopen=reopen, edit=edit, version=2 if restart and editing else 1,
                              completion=completion)
        rows = check_launch(server, "live", receipt, report, **options[phase])
        modified = None
        if phase in (*COMPLETION, *history_phases, "history_fallback_read"):
            require(server.get("user_json_absent") is False and server.get("surface_files_absent") == SURFACE_FILES,
                    "missing private user or unexpected desktop files")
            check_preferences(server.get("preferences"), setup)
            scope = ("history" if phase in (*HISTORY, "history_fallback_read") else
                     "completion" if phase in COMPLETION else phase)
            member = policy["live"][scope]["member"]
            assets = {member: files[member]}
        elif edit:
            require(server.get("user_json_absent") is True and server.get("surface_files_absent") == SURFACE_FILES,
                    "edit published unrelated state")
            member = policy["live"]["edit"]["member"]
            assets = {member: files[member]}
            modified = guest["live_server"]["layout"]["modified_ms"]
        else:
            assets = check_desktop(desktop, receipt, report, files, setup, rows[0]["port"],
                                   profile=profile, layout=layout, reopen=reopen)
        roots.append(check_snapshot(server, policy["live"], index, setup, assets=assets,
                                    layout=layout, reopen=reopen, edit_ms=modified, completion=completion,
                                    empty_selection=empty, selection_fallback=fallback, selection_switch=switching))
        traces[phase], orders[phase] = rows, assets
    require(len(set(roots)) == 1, "guest setup root changed on restart")

    controls = check_linux(linux, ports=[rows[0]["port"] for rows in traces.values()], setup=setup,
                           members=list(orders["fresh"]), live=True, first_run_profile=fresh,
                           lambda_desktop=surface, layout=initial, lambda_edit=editing, setup_completion=completing,
                           conversation_restart=history, conversation_edit=editing_history, renderer_checkpoint=checkpoint,
                           conversation_draft=drafting, clear_draft=clearing, stale_draft=replaying,
                           preserve_clear=preserving, message_bookmark=bookmarking, remove_bookmark=removing,
                           draft_revisions=revising, multiline_draft=multiline, unicode_escapes=escaped,
                           thread_rename=renaming, stale_rename=rename_replay, stale_selection=selecting,
                           empty_selection=empty, selection_fallback=fallback, selection_switch=switching,
                           reopen_members=list(orders["restart"]) if persist else None)
    previous_history = None
    for (phase, desktop), control in zip(launches.items(), controls, strict=True):
        server = guest[phase] if desktop is None else desktop["live_server"]
        require(control["phase"] == phase and server["settings"]["published_sha256"] == control["settings_sha256"]
                and server["settings"]["published_bytes"] == control["settings_bytes"], "settings differ from Linux")
        saved = completing and phase != "fresh"
        if saved:
            check_preferences(control.get("preferences"), setup)
            require(reliquary.canonical(control["preferences"]) == reliquary.canonical(controls[1]["preferences"]),
                    "Linux preferences changed on restart")
        replay = replaying and phase in ("history_stale", "history_read", "restart")
        cleared = replay or clearing and phase in ("history_clear", "history_read", "restart")
        bookmarked = bookmarking and phase in (
            "history_bookmark", "history_unpin", "history_stale", "history_read", "restart")
        selected = selecting and phase in (*SELECTION_PAYLOADS, *SWITCH_PAYLOADS, *HISTORY_READS, "restart")
        renamed = selected or renaming and phase in (
            "history_rename", "history_rename_replay", "history_read", "restart")
        revised = renamed or revising and phase in (
            "history_newer", "history_stale", "history_fresh", "history_read", "restart")
        draft = revised or bookmarked or cleared or drafting and phase in ("history_draft", "history_read", "restart")
        edited = draft or editing_history and phase in ("history_edit", "history_read", "restart")
        state = dict(draft=draft, cleared=cleared, stale_draft=replay, preserve_clear=preserving and replay,
                     message_bookmark=bookmarked, draft_revisions=revised, multiline_draft=multiline and revised,
                     unicode_escapes=escaped and revised, thread_rename=renamed,
                     stale_rename=rename_replay and phase == "history_rename_replay", stale_selection=selected,
                     empty_selection=empty and selected, selection_fallback=fallback and selected,
                     selection_switch=switching and phase in SWITCH_RESULTS)
        if history and phase in (*history_phases, "restart", "history_fallback_read"):
            check_history(control.get("history"), edited=edited, **state,
                          fallback_applied=fallback and phase in ("restart", "history_fallback_read"),
                          remove_bookmark=removing and bookmarked and phase != "history_bookmark",
                          newer_draft=revised and phase in ("history_newer", "history_stale"))
            if phase in ("history_edit", "history_draft", "history_clear", "history_bookmark", "history_unpin",
                         "history_newer", "history_fresh", "history_rename", "history_select", "history_switch") or (
                    phase == "history_stale" and not (preserving or bookmarking or revising)) or (
                    fallback and phase == "restart"):
                require(previous_history["modified_ms"] < control["history"]["modified_ms"],
                        "Linux conversation publication did not follow the previous save")
            elif phase in ("history_stale", "history_rename_replay", "history_switch_replay",
                           *SELECTION_REPLAYS, *HISTORY_READS, "restart"):
                require(control["history"] == previous_history, "Linux conversations changed on restart")
            previous_history = control["history"]
        else:
            require("history" not in control, "unexpected Linux conversation checkpoint")
        compare_sockets(traces[phase], control, index=index, assets=orders[phase],
                        preferences=server.get("preferences"), edited_history=edited,
                        renderer_checkpoint=checkpoint and phase == "restart", remove_bookmark=removing and bookmarked,
                        **state, **options[phase])
        if fresh and desktop is not None:
            compare_bridge(control, setup, profile, saved=saved, history=history and saved,
                           edited_history=edited, remove_bookmark=removing and bookmarked, **state)
        if surface:
            require(control.get("surface_files_absent") == SURFACE_FILES
                    and control.get("user_json_absent") is (not saved), "Linux published unrelated desktop state")
    scope = "live renderer static HTTP responses"
    if fresh:
        scope += " and first-run setup:get and user:get replies"
    if surface:
        scope += " plus guest surface:get and surface:open-layout HTTP responses"
    result = {"guest_bundle_files": list(GUEST_FILES), "reliquary": receipt, "guest": guest, "linux": controls[0]}
    if persist:
        require(len({r["pid"] for r in controls}) == len(controls), "expected distinct Linux server processes")
        for i, control in enumerate(controls):
            changed = editing and i > 0
            evidence = layout_evidence(restored if changed else initial, 2 if changed else 1)
            modified = control["layout"]["modified_ms"]
            require(type(modified) is int and modified > 0 and reliquary.canonical(control["layout"]) ==
                    reliquary.canonical(dict(evidence, modified_ms=modified)), "wrong Linux layout publication")
        require(controls[-2]["layout"] == controls[-1]["layout"], "Linux layout did not survive restart")
        reopened_index = -2 if fallback else -1
        result["linux_reopen"] = controls[reopened_index]
        if fallback:
            result["linux_history_fallback_read"] = controls[-1]
        if completing:
            require(all(control["layout"] == controls[0]["layout"] for control in controls),
                    "setup changed the original Linux layout")
            result["linux_setup_save"], result["linux_setup_read"] = controls[1:3]
            scope += ", setup completion and profile read-back with only updatedAt and completedAt normalized"
            if history:
                for phase, control in zip(history_phases, controls[3:reopened_index], strict=True):
                    result["linux_" + phase] = control
                if revising:
                    current = MULTILINE_HISTORY if multiline else FRESH_HISTORY
                    publication = ("history_switch" if switching else "history_select" if selecting else
                                   "history_rename" if renaming else "history_fresh")
                    final = (SWITCH_HISTORY if switching else FALLBACK_PENDING_HISTORY if fallback else
                             EMPTY_SELECTED_HISTORY if empty else SELECTED_HISTORY if selecting else
                             RENAMED_HISTORY if renaming else current)
                    result["draft_revisions_preserved"] = all(
                        runs[prefix + "history_newer"]["history"]["value"] == NEWER_HISTORY
                        and runs[prefix + "history_newer"]["history"] == runs[prefix + "history_stale"]["history"]
                        and runs[prefix + "history_fresh"]["history"]["value"] == current
                        and runs[prefix + publication]["history"] == runs[prefix + "history_read"]["history"]
                        and runs[prefix + "history_read"]["history"]["value"] == final
                        and (reopened["history"]["value"]["drafts"] == final["drafts"] if fallback else
                             reopened["history"] == runs[prefix + "history_read"]["history"])
                        for runs, prefix, reopened in ((guest, "", guest["reopen"]["live_server"]),
                                                       (result, "linux_", result["linux_reopen"])))
                    require(result["draft_revisions_preserved"], "newer or fresh draft changed on restart")
                    scope += ", and two stale saves preserved the newer draft at revision 4 before one fresh edit "
                    scope += "reached revision 5" if renaming else "survived restart at revision 5"
                    if multiline:
                        result["multiline_draft_preserved"] = True
                        scope += ", including the exact multiline UTF-8 draft"
                    if escaped:
                        result["unicode_escapes_preserved"] = True
                        scope += " submitted with JSON Unicode escapes"
                    if renaming:
                        result["thread_renamed"] = True
                        reached = "reached" if selecting else "survived restart at"
                        scope += f", then the renamed thread {reached} store revision 6 and thread revision 3"
                    if rename_replay:
                        result["stale_rename_preserved"] = all(
                            runs[prefix + "history_rename"]["history"]
                            == runs[prefix + "history_rename_replay"]["history"]
                            for runs, prefix in ((guest, ""), (result, "linux_")))
                        require(result["stale_rename_preserved"], "delayed save changed the renamed thread")
                        scope += ", and replaying the old title left the renamed thread and draft unchanged"
                    if selecting:
                        result["stale_selection_preserved"] = all(
                            runs[prefix + "history_select"]["history"] == runs[prefix + phase]["history"]
                            for runs, prefix in ((guest, ""), (result, "linux_")) for phase in SELECTION_REPLAYS)
                        require(result["stale_selection_preserved"], "delayed save changed the selected thread")
                        if fallback:
                            result["selection_fallback_applied"] = all(
                                runs[prefix + "history_read"]["history"]["value"] == FALLBACK_PENDING_HISTORY
                                and reopened["history"]["value"] == FALLBACK_HISTORY
                                and reopened["history"] == runs[prefix + "history_fallback_read"]["history"]
                                for runs, prefix, reopened in ((guest, "", guest["reopen"]["live_server"]),
                                                              (result, "linux_", result["linux_reopen"])))
                            require(result["selection_fallback_applied"], "fallback did not survive restart")
                            scope += (", and four delayed saves preserved a null selection at revision 7 before "
                                      "the WebView selected the first stored thread at revision 8 and a new "
                                      "server read back that selection without rewriting it")
                        elif switching:
                            result["selection_switch_preserved"] = all(
                                runs[prefix + "history_select"]["history"]["value"] == SELECTED_HISTORY
                                and runs[prefix + "history_switch"]["history"]["value"] == SWITCH_HISTORY
                                and runs[prefix + "history_switch"]["history"]
                                == runs[prefix + "history_switch_replay"]["history"]
                                == runs[prefix + "history_read"]["history"] == reopened["history"]
                                for runs, prefix, reopened in ((guest, "", guest["reopen"]["live_server"]),
                                                              (result, "linux_", result["linux_reopen"])))
                            require(result["selection_switch_preserved"], "selection switch did not survive replay")
                            scope += (", and four delayed saves left the selection at revision 7 before a current "
                                      "selection-only save chose the second stored row at revision 8. The old "
                                      "WebView save and restart preserved that choice without reordering the chats")
                        else:
                            scope += (", and four delayed saves preserved the second thread selection "
                                      "at revision 7 through restart")
                        if empty:
                            result["empty_selection_preserved"] = all(
                                reopened["history"]["value"]["activeThreadId"] == "desk-2"
                                and reopened["history"]["value"]["threads"][0]["messages"] == []
                                for reopened in (guest["reopen"]["live_server"], result["linux_reopen"]))
                            require(result["empty_selection_preserved"], "empty chat changed on restart")
                            scope += " with the active chat still empty"
                elif bookmarking:
                    outcome = "message_bookmark_removed" if removing else "message_bookmark_preserved"
                    publication = "history_unpin" if removing else "history_bookmark"
                    result[outcome] = all(
                        runs[prefix + "history_bookmark"]["history"]["value"] == BOOKMARK_HISTORY
                        and runs[prefix + publication]["history"] == runs[prefix + "history_stale"]["history"]
                        == runs[prefix + "history_read"]["history"] == reopened["history"]
                        and reopened["history"]["value"] == (UNPIN_HISTORY if removing else BOOKMARK_HISTORY)
                        for runs, prefix, reopened in ((guest, "", guest["reopen"]["live_server"]),
                                                       (result, "linux_", result["linux_reopen"])))
                    require(result[outcome], "message bookmark changed after delayed save")
                    action = "revision 5 bookmark removal" if removing else "revision 4 message bookmark"
                    scope += f", and the {action} and draft survived two delayed saves, "
                    scope += "read-back and a WebView checkpoint without rewriting the conversation"
                elif replaying:
                    result["stale_draft_restored"] = all(
                        not runs[prefix + "history_clear"]["history"]["value"]["drafts"]
                        and runs[prefix + "history_draft"]["history"]["value"]["drafts"]
                        == runs[prefix + "history_stale"]["history"]["value"]["drafts"]
                        == reopened["history"]["value"]["drafts"] == {"desk-1": DRAFT}
                        for runs, prefix, reopened in ((guest, "", guest["reopen"]["live_server"]),
                                                       (result, "linux_", result["linux_reopen"])))
                    require(result["stale_draft_restored"] is not preserving, "wrong stale draft outcome")
                    if preserving:
                        scope += ", and a stale revision 3 save left the draft cleared at revision 4 and the note "
                        scope += "at revision 2 without rewriting the conversation"
                    else:
                        scope += ", and a known application bug reproduced on both runs. A stale revision 3 save "
                        scope += "restored the cleared draft at revision 5 and the note stayed at revision 2"
                elif clearing:
                    scope += ", and a saved draft cleared once with the accepted note unchanged through a duplicate "
                    scope += "clear, read-back and renderer checkpoint"
                elif drafting:
                    scope += ", and a pinned conversation with a stale edit refused, an unsent draft saved and the "
                    scope += "same draft restored without rewriting it during the renderer checkpoint"
                elif editing_history:
                    scope += ", and a pinned conversation edited once and restored unchanged after a stale save"
                    if checkpoint:
                        scope += " with one compact renderer checkpoint and no new publication"
                else:
                    scope += ", and a pinned conversation saved and read back byte for byte"
        elif editing:
            result["linux_edit"] = controls[1]
            scope += ", initial save, server edit, stale commit refusal and version-two desktop read-back"
        else:
            scope += ", one surface:commit-layout and full desktop read-back after restart"
    return {"matches_linux": True, "scope": scope, **result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path, help="directory containing linux/ and anomalous/")
    parser.add_argument("--first-run-profile", action="store_true", help="require signed v17 or later first-run reads")
    parser.add_argument("--lambda-desktop", action="store_true", help="require signed v18 Lambda desktop reads")
    parser.add_argument("--lambda-layout", action="store_true", help="require signed v19 Lambda layout commit")
    parser.add_argument("--lambda-edit", action="store_true", help="require signed v20 edit and conflict replay")
    parser.add_argument("--setup-completion", action="store_true", help="require signed v21 setup save and read-back")
    parser.add_argument("--conversation-restart", action="store_true", help="require signed v22 conversation restart")
    parser.add_argument("--conversation-edit", action="store_true", help="require signed v23 edit and stale save")
    parser.add_argument("--renderer-checkpoint", action="store_true", help="require signed v24 renderer receipt")
    parser.add_argument("--conversation-draft", action="store_true", help="require signed v25 draft restoration")
    parser.add_argument("--clear-draft", action="store_true", help="require signed v26 draft clear and duplicate")
    parser.add_argument("--stale-draft", action="store_true", help="reproduce signed v27 stale draft restoration bug")
    parser.add_argument("--preserve-clear", action="store_true", help="require signed v28 stale save without replacement")
    variants = parser.add_mutually_exclusive_group()
    variants.add_argument("--message-bookmark", action="store_true", help="require signed v29 message bookmark replay")
    variants.add_argument("--remove-bookmark", action="store_true", help="require signed v30 bookmark removal replay")
    variants.add_argument("--draft-revisions", action="store_true", help="require v31 stale and fresh draft saves")
    variants.add_argument("--multiline-draft", action="store_true", help="require v32 multiline UTF-8 draft restoration")
    variants.add_argument("--unicode-escapes", action="store_true", help="require v33 JSON Unicode escape decoding")
    variants.add_argument("--thread-rename", action="store_true", help="require v34 thread rename and restart")
    variants.add_argument("--stale-rename", action="store_true", help="require v35 replay of the old thread title")
    variants.add_argument("--stale-selection", action="store_true", help="require v36 stale selection replays")
    variants.add_argument("--empty-selection", action="store_true", help="require v37 with an empty active chat")
    variants.add_argument("--selection-fallback", action="store_true", help="require v38 with no saved selection")
    variants.add_argument("--selection-switch", action="store_true", help="require v39 with a current selection switch")
    args = parser.parse_args()
    print(json.dumps(check(args.pair.resolve(strict=True), first_run_profile=args.first_run_profile,
                           lambda_desktop=args.lambda_desktop, lambda_layout=args.lambda_layout,
                           lambda_edit=args.lambda_edit, setup_completion=args.setup_completion,
                           conversation_restart=args.conversation_restart, conversation_edit=args.conversation_edit,
                           renderer_checkpoint=args.renderer_checkpoint, conversation_draft=args.conversation_draft,
                           clear_draft=args.clear_draft, stale_draft=args.stale_draft,
                           preserve_clear=args.preserve_clear, message_bookmark=args.message_bookmark,
                           remove_bookmark=args.remove_bookmark, draft_revisions=args.draft_revisions,
                           multiline_draft=args.multiline_draft, unicode_escapes=args.unicode_escapes,
                           thread_rename=args.thread_rename, stale_rename=args.stale_rename,
                           stale_selection=args.stale_selection, empty_selection=args.empty_selection,
                           selection_fallback=args.selection_fallback,
                           selection_switch=args.selection_switch), indent=2))
