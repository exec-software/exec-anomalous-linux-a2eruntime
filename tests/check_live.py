#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Compare live guest WebView traffic, first-run defaults and Lambda desktop reads with Linux."""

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

from check_repeat import check_launch, check_snapshot, compare_sockets, default_bytes, reliquary, require, setup_bytes
from repeat_linux import SURFACE_BODIES, SURFACE_FILES, check_linux, read_renderer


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
        errors = root / "probe.stderr"
        require(errors.is_file(), diagnostics.decode(errors="replace") or "WebView launch failed")
        require(process.returncode == 0 and not errors.stat().st_size,
                errors.read_text(errors="replace") or f"desktop live exited with {process.returncode}")
        guest = json.loads((root / "receipt.json").read_bytes())
        for run in (guest, guest["live_server"]):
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


def compare_bridge(control, setup, profile):
    """Bind each fresh Linux POST to both the decoded value and the exact guest reply body."""
    require(control.get("user_json_absent") is True, "Linux did not preserve the missing profile")
    expected = {}
    for channel, default in (("setup:get", setup), ("user:get", profile)):
        value = json.loads(default)
        body = bridge_body(value)
        expected[channel] = dict(status=200, value=value, body_bytes=len(body), body_sha256=sha256(body).hexdigest())
    require(reliquary.canonical(control.get("bridge")) == reliquary.canonical(expected),
            "first-run bridge replies differ from Linux")


def check_desktop(guest, receipt, report, files, setup, port, *, profile=None):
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
    surface = policy.get("schema") == "a2e.linux.probe.v18"
    if surface or policy.get("schema") == "a2e.linux.probe.v17":
        require(signed["bridge"] == ["setup:get", "user:get"]
                and signed.get("profile_function") == "antimatter__preferences__default_profile"
                and profile is not None and "profile" in guest and guest["live_server"].get("user_json_absent") is True,
                "missing first-run profile evidence")
        person = check_default(guest["profile"], report, signed["profile_function"], profile)
        fresh = dict(name="", pronouns="", about="", updatedAt=0)
        require(reliquary.canonical(person) == reliquary.canonical(fresh), "expected an empty first-run profile")
        profile_requests = renderer.get("profile_requests")
        require(type(profile_requests) is int and profile_requests > 0, "missing live profile read")
        profile_body = bridge_body(person)
        profile_bytes = len(profile_body) * profile_requests
        expected = {"setup:get": sha256(setup_body).hexdigest(), "user:get": sha256(profile_body).hexdigest()}
        require(renderer.get("bridge_sha256") == expected, "wrong delivered first-run bridge digests")
    else:
        require(signed["bridge"] == ["setup:get"] and "profile_function" not in signed and profile is None
                and "profile" not in guest and "profile_requests" not in renderer and "bridge_sha256" not in renderer,
                "unexpected profile read in v16")
    order = renderer["order"]
    require(type(order) is list and all(type(name) is str for name in order)
            and order[:1] == ["index.html"] and len(order) == signed["clients"], "wrong live renderer order")
    responses = dict(files)
    if surface:
        expected = dict(channels=list(SURFACE_BODIES), method="POST", path="/api/bridge",
                        max_bytes=256, response_limit=1024, missing=SURFACE_FILES)
        require(reliquary.canonical(signed.get("guest_bridge")) == reliquary.canonical(expected)
                and guest["live_server"].get("surface_files_absent") == SURFACE_FILES
                and [name for name in order if name in SURFACE_BODIES] == list(SURFACE_BODIES),
                "wrong Lambda desktop reads or state")
        responses.update(SURFACE_BODIES)
    else:
        require("guest_bridge" not in signed and "surface_files_absent" not in guest["live_server"],
                "unexpected Lambda desktop reads")
    require(sorted(name for name in files if name != "index.html") == signed["members"]
            and sorted(order) == sorted(responses)
            and renderer["files"] == {name: sha256(body).hexdigest() for name, body in files.items()},
            "wrong live renderer order or body digests")
    require(all(type(renderer[k]) is int for k in ("bytes", "requests", "setup_requests", "rejected"))
            and renderer["setup_requests"] > 0 and renderer["rejected"] >= 0, "invalid renderer counters")
    replies = renderer["setup_requests"] + profile_requests
    delivered = sum(map(len, responses.values())) + len(setup_body) * renderer["setup_requests"] + profile_bytes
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


def check(pair, *, first_run_profile=False, lambda_desktop=False):
    linux, bundle = pair / "linux", pair / "anomalous"
    image = bundle / "antimatter-next.re"
    receipt, report, spans = reliquary.admit(reliquary.snapshot(image, reliquary.LIMIT),
                                              reliquary.snapshot(bundle / "libexec/reliquary.pub", 32))
    policy = report.get("linux_probe", {})
    surface = policy.get("schema") == "a2e.linux.probe.v18"
    fresh = surface or policy.get("schema") == "a2e.linux.probe.v17"
    require(fresh or policy.get("schema") == "a2e.linux.probe.v16", "expected a signed live renderer probe")
    require(fresh or not first_run_profile, "package with --first-run-profile first")
    require(surface or not lambda_desktop, "package with --lambda-desktop first")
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
    server = guest["live_server"]
    require(server["event"] == "linux.probe" and "first_launch" not in server, "expected one live guest launch")
    rows = check_launch(server, "live", receipt, report)
    port = rows[0]["port"]
    assets = check_desktop(guest, receipt, report, files, setup, port, profile=profile)
    index = files["index.html"]
    check_snapshot(server, policy["live"], index, setup, assets=assets)
    control, = check_linux(linux, ports=[port], setup=setup, members=list(assets), live=True,
                           first_run_profile=fresh, lambda_desktop=surface)
    require(control["phase"] == "fresh" and server["settings"]["published_sha256"] == control["settings_sha256"]
            and server["settings"]["published_bytes"] == control["settings_bytes"], "settings differ from Linux")
    compare_sockets(rows, control, index=index, assets=assets)
    scope = "live renderer static HTTP responses"
    if fresh:
        compare_bridge(control, setup, profile)
        scope += " and first-run setup:get and user:get replies"
    if surface:
        require(control.get("surface_files_absent") == SURFACE_FILES, "Linux published Lambda desktop state")
        scope += " plus guest surface:get and surface:open-layout HTTP responses"
    return {"matches_linux": True, "scope": scope,
            "guest_bundle_files": list(GUEST_FILES), "reliquary": receipt, "guest": guest, "linux": control}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path, help="directory containing linux/ and anomalous/")
    parser.add_argument("--first-run-profile", action="store_true", help="require signed v17 or later first-run reads")
    parser.add_argument("--lambda-desktop", action="store_true", help="require signed v18 Lambda desktop reads")
    args = parser.parse_args()
    print(json.dumps(check(args.pair.resolve(strict=True), first_run_profile=args.first_run_profile,
                           lambda_desktop=args.lambda_desktop), indent=2))
