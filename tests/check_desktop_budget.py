#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Replay a paired desktop receipt at the A2E service limit without a display."""

import argparse
from contextlib import ExitStack
import io
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a2e import probe, reliquary


def trials(record, pending):
    """Keep startup, then repeat the captured script event with new handles."""
    rows = record["services"]
    first = next(i for i, row in enumerate(rows) if row["operation"] == "webview.v1.evaluate_function")
    assert first == 33 and rows[-1]["operation"] == "webview.v1.close"
    event = rows[first:first + 15]
    assert event[1]["operation"] == "webview.v1.poll"
    assert event[-1]["operation"] == "webview.v1.release_event"
    payloads = [row["value"] for row in rows[first:] if row.get("field") == "payload_json"]
    assert payloads[-1] == '"ready"'
    result = rows[:first]
    for i in range(pending + 1):
        for source in event:
            row = source.copy()
            if row["operation"] == "webview.v1.evaluate_function" or row.get("field") in ("operation", "sequence"):
                row["value"] += 3 * i
            elif row["operation"] == "webview.v1.poll":
                row["value"] += i
            elif row.get("field") == "payload_json":
                row["value"] = json.dumps("Setup request pending" if i < pending else "ready")
            result.append(row)
        if i < pending:
            result.append({"operation": "TIME_SLEEP", "ms": 25, "value": 0, "error": ""})
    return result + [rows[-1]]


def replay(command, policy, address, rows, pending):
    # Only the provider replies are simulated. The signed desktop, interpreter,
    # clock gate, service page and sequence checks all run as in the bundle.
    events = []
    with ExitStack() as stack:
        replies = stack.enter_context(tempfile.TemporaryFile())
        for row in rows:
            if row["operation"] == "TIME_SLEEP":
                continue
            value = row["value"]
            encoded = "text:" + value.encode().hex() if isinstance(value, str) else str(value)
            replies.write(f"ok {encoded}\n".encode())
        replies.seek(0)
        adapter = SimpleNamespace(stdin=io.BytesIO(), stdout=replies)
        desktop = probe.Desktop(adapter, address, policy["smoke"])
        allowed = [*policy["operations"]["desktop"], "TIME_SLEEP"]
        fd = stack.enter_context(probe.memory_file("desktop-budget"))
        channel = stack.enter_context(mmap.mmap(fd, 4096))
        cmd = [command[0], "--loopback-probe-fd", str(fd), *command[1:]]
        with subprocess.Popen(cmd, pass_fds=(fd,), env={}, cwd=command[1].parent,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as task:
            try:
                deadline = time.monotonic() + 15
                while task.poll() is None:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("desktop replay stalled")
                    if channel[0] == 1:
                        probe.serve(channel, desktop, allowed, events)
                        assert events[-1] == rows[len(events) - 1], events[-1]
                    else:
                        time.sleep(0.0005)
                stdout, stderr = task.communicate(timeout=2)
            finally:
                if task.poll() is None:
                    task.kill()
        clocks, reserved = struct.unpack_from("<II", channel, 1056)
        assert not reserved and clocks == min(16, pending + 3)
        if pending < 13:
            assert task.returncode == 0 and not stderr and events == rows
            assert json.loads(stdout)["value"] == 0
            outcome = "closed"
        else:
            assert task.returncode == 1 and not stdout and len(events) == 256
            assert events[-1]["operation"] == "webview.v1.release_event"
            outcome = "webview.v1.close" if pending == 13 else "TIME_SLEEP"
            status = b"guest status 15" if pending == 13 else b"guest status 16"
            assert outcome.encode() in stderr and status in stderr, stderr
        return dict(pending=pending, requests=len(events), clocks=clocks,
                    outcome=outcome, diagnostic=stderr.decode().strip())


def check(pair, record):
    bundle = pair / "anomalous"
    receipt, report, spans = reliquary.admit((bundle / "antimatter-next.re").read_bytes(),
                                              (bundle / "libexec/reliquary.pub").read_bytes())
    assert record["reliquary_sha256"] == receipt["sha256"]
    assert record["scenario"] == "paired" and record["role"] == "desktop" and record["value"] == 0
    assert record["sha256"] == report["roles"]["desktop"]["sha256"]
    policy = report["linux_probe"]
    address = record["paired_server"]["address"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        entry, raw, descriptor = root / "entry", root / "edition", root / "descriptor"
        entry.write_bytes(spans[reliquary.ENTRY])
        raw.write_bytes(spans[reliquary.DATA + "desktop.nil.lz4"])
        descriptor.write_bytes(bytes.fromhex(policy["desktop_anpg"]))
        command = [bundle / "bin/a2e-nil", entry, "desktop", raw, descriptor, "main",
                   probe.PROVIDER, address, "--smoke"]
        return [replay(command, policy, address, trials(record, n), n) for n in (2, 12, 13, 14)]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("this check requires assertions")
    pair = args.pair.resolve(strict=True)
    report = json.loads((pair / "comparison.json").read_bytes())
    record = report["linux_probes"]["desktop"]["scenarios"]["paired"]
    print(json.dumps({"scope": "signed desktop with simulated provider replies",
                      "reliquary_sha256": record["reliquary_sha256"],
                      "trials": check(pair, record)}, indent=2))
