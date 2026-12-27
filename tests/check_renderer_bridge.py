#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Show which fresh-profile renderer requests match the packaged Linux server."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a2e import probe, probe_renderer, reliquary


def compare(pair, next_root):
    # Use the same disposable server fixture as the Djinn comparison.
    sys.path.insert(0, str(next_root / "tests"))
    from elf_package import packaged_server, private_env, request

    linux = pair / "linux"
    bundle = pair / "anomalous"
    image = bundle / "antimatter-next.re"
    public = (bundle / "libexec/reliquary.pub").read_bytes()
    receipt, report, spans = reliquary.admit(image.read_bytes(), public)
    smoke = report["linux_probe"]["smoke"]
    prefix = reliquary.DATA + "renderer/"
    files = {name[len(prefix):]: data for name, data in spans.items() if name.startswith(prefix)}
    assert all((linux / prefix / name).read_bytes() == data for name, data in files.items())
    for role in reliquary.ROLES:
        raw = (linux / reliquary.DATA / (role + ".nil")).read_bytes()
        assert sha256(raw).hexdigest() == report["roles"][role]["sha256"]
    controller = (bundle / "libexec/probe_renderer.py").read_bytes()
    assert controller == Path(probe_renderer.__file__).read_bytes()
    result = {"reliquary_sha256": receipt["sha256"], "controller_sha256": sha256(controller).hexdigest(),
              "scope": "Independent fresh-profile HTTP requests to the Linux server and smoke controller",
              "channels": {}}

    def read(port, channel):
        status, body = request(port, "POST", "/api/bridge", timeout=10,
                               headers={"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"},
                               body=json.dumps({"channel": channel, "args": []}))
        return {"status": status, "body": json.loads(body)}

    probe.private_loopback()
    with tempfile.TemporaryDirectory(prefix="a2e-bridge-") as temp:
        root = Path(temp)
        env = private_env(root)
        setup = json.loads(subprocess.check_output(
            [bundle / "a2e", "call", image, "server", smoke["setup_function"]], env=env, cwd=root, timeout=30))
        assert setup["reliquary_sha256"] == receipt["sha256"] and setup["execution"] == "anpg-native-nil"
        assert setup["role"] == "server" and setup["sha256"] == report["roles"]["server"]["sha256"]
        with packaged_server(linux, root, env, startup_timeout=90) as port, \
                probe_renderer.Renderer(files, json.loads(setup["value"])) as renderer:
            for channel in ("setup:get", "surface:get", "surface:open-layout", "user:get"):
                reference = read(port, channel)
                fixture = read(urlsplit(renderer.address).port, channel)
                assert reference["status"] == 200 and reference["body"]["ok"] is True
                result["channels"][channel] = {"linux": reference, "probe": fixture, "match": reference == fixture}
        assert result["channels"]["setup:get"]["match"]
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path)
    parser.add_argument("--next", type=Path, help="Antimatter Next checkout containing tests/elf_package.py")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions are required")
    pair = args.pair.resolve(strict=True)
    print(json.dumps(compare(pair, (args.next or pair.parent.parent).resolve(strict=True)), indent=2))
