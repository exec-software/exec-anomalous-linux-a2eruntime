#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Compare two sequential guest HTTP exchanges with Linux, then repeat after restart."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from repeat_linux import check_linux

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a2e import reliquary
from a2e.probe_state import INITIAL_STORE, MIGRATION_STORE


def require(condition, message):
    if not condition:
        raise ValueError(message)


def network(run):
    rows = [event for event in run["services"] if event["operation"].startswith("net.")]
    require(len(rows) == 37, "expected one listener setup and two 17-operation exchanges")
    return rows


def compare_sockets(rows, reference):
    """Reconstruct the expected trace using Linux bytes and the guest's chosen handles."""
    port = reference["port"]
    require(len(rows) == 37 and len(reference["exchanges"]) == 2, "wrong exchange count")
    request = f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    expected = []

    def step(op, value, handle=None, argument=0, **fields):
        if handle is not None:
            fields.update(handle=handle, argument=argument)
        expected.append(dict(operation="net." + op, value=value, error="", **fields))

    listener = rows[0]["value"]
    handles = (listener, rows[5]["value"], rows[22]["value"])
    require(all(type(h) is int and 0 < h < 1 << 60 for h in handles) and len(set(handles)) == 3,
            "expected distinct listener and peer handles")
    step("listen", listener, port=port)
    step("set_blocking", 0, listener)
    step("watch", 1, listener, 1)
    endpoints = set()
    for peer, linux in zip(handles[1:], reference["exchanges"], strict=True):
        require(linux["client_eof"] is True and linux["status"] == 200
                and linux["request_bytes"] == len(request)
                and linux["request_sha256"] == sha256(request.encode("ascii")).hexdigest(),
                "Linux request or connection close mismatch")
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
        step("receive", len(request), peer, 65536)
        step("received", request)
        step("next_ready", 0)
        step("send_some", linux["response_bytes"], sha256=linux["response_sha256"],
             status=linux["status"], body_bytes=linux["body_bytes"], body_sha256=linux["body_sha256"])
        step("unwatch", 1, peer)
        step("close", 1, peer)
    for index, (actual, wanted) in enumerate(zip(rows, expected, strict=True)):
        require(reliquary.canonical(actual) == reliquary.canonical(wanted),
                f"network operation {index + 1} differs from {wanted['operation']}")


def check_settings(run, scenario, settings):
    store = run["settings"]
    require(run["locked"] is True and store["private"] is True and store["lock_held"] is True
            and store["checksum_verified"] is True and store["published_bytes"] == len(MIGRATION_STORE)
            and store["published_sha256"] == settings["replace_sha256"], "bad settings state")
    path = settings["path"]
    initial = dict(path=path, error="", bytes=len(INITIAL_STORE), sha256=settings["create_sha256"])
    migrated = dict(path=path, error="", bytes=len(MIGRATION_STORE), sha256=settings["replace_sha256"])
    write, read = "file.write_bytes_durable", "file.read_regular_bytes"
    events = [row for row in run["services"] if row["operation"] == write
              or (row["operation"] == read and row["path"] == path)]
    if scenario == "repeat":
        verify = dict(initial, operation=read, limit=settings["read_limit"])
        expected = [dict(initial, operation=write, replace=False, value=1), verify, verify,
                    dict(migrated, operation=write, replace=True, value=1)]
    else:
        expected = [dict(migrated, operation=read, limit=settings["read_limit"])]
    require(reliquary.canonical(events) == reliquary.canonical(expected), "incorrect settings migration or reopen")


def check_launch(run, scenario, receipt, report):
    policy = report["linux_probe"]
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
    for key, value in (("step_limit", run["steps"]), ("call_limit", run["calls"]), ("clock_limit", len(samples))):
        require(run[key] == policy["repeat"][key] and type(value) is int and 0 < value <= run[key],
                f"invalid {key} accounting")
    check_settings(run, scenario, policy["settings"])
    return network(run)


def check(pair):
    linux, bundle = pair / "linux", pair / "anomalous"
    image = bundle / "antimatter-next.re"
    receipt, report, _ = reliquary.admit(image.read_bytes(), (bundle / "libexec/reliquary.pub").read_bytes())
    require(report["linux_probe"]["schema"] == "a2e.linux.probe.v12", "package with --repeat-health first")
    for name, digest in (("bin/nilinterpreter", report["runtime"]["bin/nilinterpreter"]),
                         ("share/antimatter/server.nil", report["roles"]["server"]["sha256"])):
        require(sha256((linux / name).read_bytes()).hexdigest() == digest, f"mismatched Linux {name}")
    with tempfile.TemporaryDirectory(prefix="a2e-repeat-") as folder:
        task = subprocess.run([bundle / "a2e", "probe", image, "server", "repeat-reopen"],
                              cwd=folder, env={"HOME": folder, "PATH": os.defpath}, capture_output=True,
                              text=True, timeout=90)
    # Exit 1 is meaningful only with the complete receipt for the denied fifth wait.
    require(task.returncode == 1 and not task.stderr, task.stderr or "unexpected guest exit")
    restart = json.loads(task.stdout)
    fresh = restart.pop("first_launch")
    runs = [fresh, restart]
    traces = [check_launch(run, scenario, receipt, report)
              for run, scenario in zip(runs, ("repeat", "repeat-reopen"), strict=True)]
    require(fresh["settings"] == restart["settings"], "guest store changed on restart")
    controls = check_linux(linux, ports=[rows[0]["port"] for rows in traces])
    for run, rows, control in zip(runs, traces, controls, strict=True):
        require(run["settings"]["published_sha256"] == control["settings_sha256"]
                and run["settings"]["published_bytes"] == control["settings_bytes"],
                f"{control['phase']} settings differ from Linux")
        compare_sockets(rows, control)
    require(controls[0]["exchanges"][0]["response_sha256"] == controls[1]["exchanges"][0]["response_sha256"],
            "response changed on restart")
    return {"matches_linux": True, "reliquary": receipt, "guest": runs, "linux": controls}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path, help="directory containing linux/ and anomalous/")
    print(json.dumps(check(parser.parse_args().pair.resolve(strict=True)), indent=2))
