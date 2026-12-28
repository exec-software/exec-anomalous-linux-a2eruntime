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

from repeat_linux import SURFACE_BODIES, SURFACE_FILES, check_linux, read_renderer

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a2e import reliquary
from a2e.probe_state import INITIAL_STORE, MIGRATION_STORE


def require(condition, message):
    if not condition:
        raise ValueError(message)


def network(run, clients=2):
    rows = [event for event in run["services"] if event["operation"].startswith("net.")]
    require(len(rows) == 3 + clients * 17, "wrong listener setup or exchange count")
    return rows


def compare_sockets(rows, reference, *, index=None, asset=None, assets=None):
    """Reconstruct the expected trace using Linux bytes and the guest's chosen handles."""
    port = reference["port"]
    requests = [(asset, index)] if index is not None else [(None, None)] * 2
    if assets is not None:
        requests.extend(assets.items())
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
    for peer, linux, (name, body) in zip(handles[1:], reference["exchanges"], requests, strict=True):
        if name in SURFACE_BODIES:
            payload = '{"channel":"' + name + '","args":[]}'
            request = (f"POST /api/bridge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n"
                       f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
                       f"Connection: close\r\n\r\n{payload}")
            require(len(request) <= 256 and linux.get("channel") == name and body == SURFACE_BODIES[name]
                    and reliquary.canonical(linux.get("value")) == reliquary.canonical(json.loads(body)["result"]),
                    "wrong Linux desktop bridge exchange")
            limit = 1024
        else:
            require("channel" not in linux and "value" not in linux, "unexpected Linux bridge response")
            path = "/" + (name or "") if body is not None else "/healthz"
            request = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            limit = (2 << 20) + 1024 if name else 2816
        require(linux["client_eof"] is True and linux["status"] == 200
                and linux["request_bytes"] == len(request)
                and linux["request_sha256"] == sha256(request.encode("ascii")).hexdigest(),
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
    if scenario in ("repeat", "index", "asset", "session", "live"):
        verify = dict(initial, operation=read, limit=settings["read_limit"])
        expected = [dict(initial, operation=write, replace=False, value=1), verify, verify,
                    dict(migrated, operation=write, replace=True, value=1)]
    else:
        expected = [dict(migrated, operation=read, limit=settings["read_limit"])]
    require(reliquary.canonical(events) == reliquary.canonical(expected), "incorrect settings migration or reopen")


def check_launch(run, scenario, receipt, report):
    policy = report["linux_probe"]
    family = scenario.removesuffix("-reopen")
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
        require(run["members"] == signed["members"] and "asset" not in run, "wrong renderer session selection")
        usage.update(service_limit=len(run["services"]), text_limit=run["text_bytes"], cell_limit=run["cells_used"])
    for key, value in usage.items():
        require(type(run[key]) is int and run[key] == signed[key] and type(value) is int and 0 < value <= run[key],
                f"invalid {key} accounting")
    check_settings(run, scenario, policy["settings"])
    return network(run, signed["clients"])


def check_lambda_services(events, order):
    """Check the entire HTTP phase, including wall clocks and locked missing-file decisions."""
    begin = next((i for i, row in enumerate(events) if row["operation"] == "net.wait"), None)
    require(begin is not None, "missing guest HTTP phase")
    locks = [row["value"] for row in events[:begin] if row["operation"] == "file.acquire_file_lock"
             and row.get("path") == "/state/dimension-settings/settings.lock" and row["error"] == ""]
    require(len(locks) == 1 and type(locks[0]) is int and locks[0] > 0, "missing guest settings lock")
    held = dict(operation="file.file_lock_is_held", handle=locks[0], value=1, error="")
    missing = [dict(operation="file.exists", path=path, value=0, error="") for path in SURFACE_FILES]
    probes = [row for row in events if row.get("path") in SURFACE_FILES]
    require(reliquary.canonical(probes) == reliquary.canonical(missing), "unexpected Lambda file access")
    clock = "std_time.now"
    request = ["net.wait", "net.next_ready", "net.accept", "net.set_blocking", "net.set_no_delay", clock,
               "net.peer_address", "net.watch", "net.accept", "net.next_ready", *([clock] * 6),
               "net.wait", "net.next_ready", "net.receive", "net.received", clock, "net.next_ready", clock]
    response = [clock, "net.send_some", clock, "net.unwatch", "net.close", *([clock] * 5)]
    cursor = begin
    for name in order:
        reads = ["file.read_rooted_snapshot"]
        if name == "index.html":
            reads[:0] = ["file.inspect_rooted_directory", "file.probe_verified_rooted_path"]
        elif name in SURFACE_BODIES:
            reads = ["file.file_lock_is_held", "file.exists"]
            offset = cursor + len(request)
            expected = [held, missing[list(SURFACE_BODIES).index(name)]]
            require(reliquary.canonical(events[offset:offset+2]) == reliquary.canonical(expected),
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


def check_snapshot(run, policy, index, setup, *, asset=None, assets=None):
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
        if "guest_bridge" in policy:
            order = ["index.html", *assets]
            require([name for name in order if name in SURFACE_BODIES] == list(SURFACE_BODIES)
                    and len(sends) == len(order), "incomplete Lambda desktop sequence")
            check_lambda_services(events, order)
            static = {name: data for name, data in assets.items() if name not in SURFACE_BODIES}
            sends = [i for i, name in zip(sends, order, strict=True) if name not in SURFACE_BODIES]
        names = sorted(static) if policy.get("order") == "index-then-browser" else list(static)
        require(asset is None and names == policy["members"] and len(assets) + 1 == policy["clients"],
                "wrong session sequence")
        requests.extend(static.items())
    positions = [i for i, row in enumerate(events) if row["operation"] == "file.read_rooted_snapshot"]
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
    require(events[pos-1] == decision and [row for row in events if row.get("path") == decision["path"]] == [decision],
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
    require(policy["schema"] in ("a2e.linux.probe.v12", "a2e.linux.probe.v13",
                                 "a2e.linux.probe.v14", "a2e.linux.probe.v15", "a2e.linux.probe.v16",
                                 "a2e.linux.probe.v17", "a2e.linux.probe.v18"),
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
