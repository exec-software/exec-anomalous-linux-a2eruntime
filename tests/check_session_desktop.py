#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Run the guest desktop on bodies captured from one complete guest server session."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from threading import Lock
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a2e import probe, reliquary


def launch(bundle, identity, report, spans, role, files):
    """Project only the signed editions and descriptors needed by this probe."""
    policy = report["linux_probe"]
    with tempfile.TemporaryDirectory(prefix="a2e-session-desktop-") as temp:
        root = Path(temp)
        data = root / reliquary.DATA
        data.mkdir(parents=True)
        entry = root / reliquary.ENTRY
        entry.write_bytes(spans[reliquary.ENTRY])
        for name in {"server", role}:
            for extension in (".nil.lz4", ".anpg"):
                member = name + extension
                (data / member).write_bytes(spans[reliquary.DATA + member])
        # Leave server.anpg intact for the edition-only default setup call.
        descriptor = data / "listener.anpg"
        server = role == "server"
        descriptor.write_bytes(bytes.fromhex(policy["listener_anpg" if server else "desktop_anpg"]))
        command = [bundle / "bin/a2e-nil", entry, role, data / (role + ".nil.lz4"), descriptor, "main"]
        return probe.probe(bundle, root, identity, report, role, "session" if server else "smoke",
                           command, reliquary.snapshot, files)


def check(bundle):
    identity, report, spans = reliquary.admit(
        reliquary.snapshot(bundle / "antimatter-next.re", reliquary.LIMIT),
        reliquary.snapshot(bundle / "libexec/reliquary.pub", 32))
    policy = report["linux_probe"]
    if "session" not in policy or "smoke" not in policy:
        raise ValueError("expected a signed renderer session and desktop smoke policy")
    names = ["index.html", *policy["session"]["members"]]
    files = {name: spans[reliquary.DATA + "renderer/" + name] for name in names}
    captured = {}

    class Capture(probe.HealthListener):
        def _send_response(self, payload):
            # The normal listener first drains the socket and verifies every
            # received byte against this payload and the signed member.
            count = super()._send_response(payload)
            name = self.asset or "index.html"
            if name in captured:
                raise ValueError("duplicate renderer response")
            captured[name] = payload.partition(b"\r\n\r\n")[2]
            return count

    with patch.object(probe, "HealthListener", Capture):
        server = launch(bundle, identity, report, spans, "server", files)
    if (server["status"] != "blocked" or server["blocked"]["interop"] != "net.wait"
            or list(captured) != names or captured != files):
        raise ValueError("incomplete server session")

    # No fallback to the bundle. The ordinary smoke controller supplies its
    # own headers and setup:get and refuses every other bridge operation.
    class VisibleFiles(dict):
        def __missing__(self, name):
            # Record only known signed resource names. Preserve the refusal.
            if name in report["renderer"]:
                with renderer_lock:
                    missing.add(name)
            raise KeyError(name)

    class Replay(probe.Renderer):
        def __init__(self, bodies, setup):
            super().__init__(bodies, setup)
            self._files = VisibleFiles(self._files)

    missing = set()
    renderer_lock = Lock()
    with patch.object(probe, "Renderer", Replay):
        desktop = launch(bundle, identity, report, spans, "desktop", captured)
    renderer = desktop["renderer"]
    expected = {name: sha256(body).hexdigest() for name, body in captured.items()}
    payloads = [row["value"] for row in desktop["services"] if row.get("field") == "payload_json"]
    if (not payloads or payloads[-1] != '"ready"' or
            sha256((desktop["setup"]["value"] + "\n").encode()).hexdigest() != server["setup"]["sha256"]):
        raise ValueError("unexpected WebView readiness or setup result")
    if (desktop["status"] != "returned" or desktop["value"] != 0 or renderer["files"] != expected
            or not renderer["setup_requests"] or desktop["services"][-1]["operation"] != "webview.v1.close"):
        raise ValueError("the guest desktop did not consume the complete captured renderer")
    return {"scope": "guest server body replay through the setup-only WebView controller",
            "reliquary_sha256": identity["sha256"], "server_sha256": server["sha256"],
            "desktop_sha256": desktop["sha256"], "server_steps": server["steps"],
            "desktop_steps": desktop["steps"], "desktop_exit": desktop["value"],
            "page_ready": True, "requested_uncaptured_members": sorted(missing),
            "captured_body_bytes": sum(map(len, captured.values())), "renderer": renderer}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    print(json.dumps(check(parser.parse_args().bundle.resolve(strict=True)), indent=2))
