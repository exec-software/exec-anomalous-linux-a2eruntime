#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise the actual signed app with only the verifier, guest runtime and public key."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ADDRESS = "antimatter__about_host__trusted_desktop_address"
TITLE = "antimatter__desktop__main_window_title"
REVISION = "antimatter__workspace__valid_revision"
TRUSTED = "http://127.0.0.1:47156/"
UNTRUSTED = "http://127.0.0.2:47156/"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def check(bundle, root):
    # Deliberately do not install a launcher, NIL VM, compiler or WebView.
    for name in ("a2e", "bin/a2e-nil", "libexec/reliquary.pub"):
        (root / name).parent.mkdir(exist_ok=True)
        shutil.copy2(bundle / name, root / name)
    image = bundle / "antimatter-next.re"
    identity = sha256(image.read_bytes()).hexdigest()
    trace = root / "events.jsonl"
    env = {"HOME": str(root), "TMPDIR": str(root), "PATH": os.defpath,
           "A2E_TRACE": str(trace), "ANTIMATTER_INSTANCE": "isolated"}

    def run(*cmd, failure=None, status=0, settings=None):
        trace.unlink(missing_ok=True)
        proc = subprocess.run(cmd, env=env | (settings or {}), cwd=root, capture_output=True, timeout=30, text=True)
        events = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
        if failure:
            require(proc.returncode == 1 and failure in proc.stderr and not proc.stdout,
                    f"Unexpected rejection for {cmd[-1]!r}: {proc}")
            require(all(e["event"] == "reliquary.admitted" for e in events), events)
        else:
            require(proc.returncode == status and not proc.stderr, proc)
        return proc.stdout, events

    cli = root / "a2e"
    for role, symbol, args, expected in (
        ("desktop", ADDRESS, [TRUSTED], True),
        ("desktop", ADDRESS, [UNTRUSTED], False),
        ("desktop", TITLE, [], "Antimatter — isolated"),
        ("server", REVISION, ["a" * 64], True),
        ("server", REVISION, ["a" * 63 + "g"], False),
    ):
        out, (admitted, event) = run(cli, "call", image, role, symbol, *args)
        reply = json.loads(out)
        require(admitted["event"] == "reliquary.admitted" and admitted["sha256"] == identity, admitted)
        require(event["event"] == "nil.executed" and event["execution"] == "anpg-native-nil"
                and event["function"] == symbol and event["role"] == role
                and min(event["steps"], event["calls"], event["reads"]) > 0, event)
        require("value" not in event and "args" not in event, "trace leaked input or output")
        require(reply == dict(event, reliquary_sha256=identity, value=expected)
                and type(reply["value"]) is type(expected), reply)

    # Run the real main functions including all global initializers. These
    # diagnostic exits come from the application, regular runtime failures use 1.
    for role, prefix in (("desktop", "Usage: antimatter-desktop "), ("server", "Configure ANTIMATTER_")):
        out, (admitted, event) = run(cli, "exec", image, role, status=2)
        require(admitted["sha256"] == identity and out.startswith(prefix), (admitted, out))
        require(event["event"] == "nil.executed" and event["role"] == role
                and event["function"] == "main" and event["execution"] == "anpg-native-nil"
                and min(event["globals"], event["patterns"]) > 0 and "stdout" not in event, event)
    run(cli, "exec", image, "desktop", "/test/provider", TRUSTED, "--smoke",
        failure="INTEROP_CALL webview.v1.configure")
    run(cli, "exec", image, "server", failure="INTEROP_CALL file.exists",
        settings={"ANTIMATTER_RENDERER_DIR": "/test/render", "ANTIMATTER_STATE_DIR": "/test/state"})
    for symbol, args, diagnostic in (
        ("missing_function", [], "guest status 12"),
        (TITLE, ["wrong arity"], "guest status 12"),
        ("nil__std__system__get_environment_variable", ["HOME"], "guest status 15"),
        (ADDRESS, ["a" * 192], "argument budget"),
        (ADDRESS, ["☀"], "printable ASCII"),
    ):
        run(cli, "call", image, "desktop", symbol, *args, failure=diagnostic)

    damaged = root / "damaged.re"
    data = bytearray(image.read_bytes())
    data[-1] ^= 1
    damaged.write_bytes(data)
    _, events = run(cli, "call", damaged, "desktop", TITLE, failure="signature verification failed")
    require(not events, "tampered input reached admission")
    _, events = run(cli, "exec", damaged, "server", failure="signature verification failed")
    require(not events, "tampered program reached execution")

    tree = root / "verified"
    run(cli, "unpack", image, tree)
    data_dir = tree / "share/antimatter"
    guard = [root / "bin/a2e-nil", "--require-true", tree / "antimatter-next.an", "desktop",
             data_dir / "desktop.nil.lz4", data_dir / "desktop.anpg"]
    out, (event,) = run(*guard, ADDRESS, TRUSTED)
    require(not out and event["function"] == ADDRESS, event)
    for args in ((ADDRESS, UNTRUSTED), (TITLE,)):
        _, events = run(*guard, *args, failure="desktop rejected its launch address")
        require(not events, "failed launch published a success receipt")
    print("Signed NIL calls passed without Linux NIL or WebView. Rejected invalid calls, "
          "a changed signature and false or non-boolean launch decisions.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="a2e-native-") as tmp:
        check(args.bundle.resolve(strict=True), Path(tmp).resolve())
