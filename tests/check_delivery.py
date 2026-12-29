#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise a trusted A2E bundle's native loader without starting the hosted VM."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(path):
    result = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            result.update(block)
    return result.hexdigest()


def check(bundle, scratch):
    loader = bundle / "bin/a2e"
    verified = scratch / "verified"
    subprocess.run([bundle / "a2e", "unpack", bundle / "antimatter-next.re", verified],
                   check=True, timeout=20, stdout=subprocess.DEVNULL)
    image = verified / "antimatter-next.an"
    data = verified / "share/antimatter"
    report = json.loads((verified / "a2e.json").read_text(encoding="utf-8"))
    require(digest(image) == report["image_sha256"], "image differs from the build record")
    output, trace = scratch / "delivered.nil", scratch / "trace.jsonl"

    def invoke(role, *, guest=image, packed=None, descriptor=None, dest=output):
        return subprocess.run(
            [loader, guest, role, packed or data / f"{role}.nil.lz4",
             descriptor or data / f"{role}.anpg", dest],
            cwd=scratch, env=dict(os.environ, A2E_TRACE=str(trace)),
            capture_output=True, text=True, timeout=15, umask=0,
        )

    # A permissive umask ensures restrictive file permissions come from A2E.
    expected = []
    for role in ("server", "desktop"):
        info = report["roles"][role]
        packed = data / f"{role}.nil.lz4"
        require(digest(packed) == info["packed_sha256"], f"{role}: packed digest")
        result = invoke(role)
        require(result.returncode == 0, f"{role}: delivery failed: {result.stderr}")
        for path in (output, trace):
            mode = path.lstat().st_mode
            require(stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o600,
                    f"{role}: expected a private regular file at {path}")
        require(output.stat().st_size == info["size_bytes"] and digest(output) == info["sha256"],
                f"{role}: delivered edition differs from the build record")
        expected.append({
            "event": "anpg.delivered", "role": role,
            "reads": (packed.stat().st_size + 4095) // 4096,
            "packed_bytes": info["packed_bytes"], "bytes": info["size_bytes"],
            "sha256": info["sha256"], "execution": "linux-hosted-nil",
        })
        actual = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
        require(actual == expected, f"{role}: unexpected delivery trace {actual!r}")
        output.unlink()
        print(f"{role}: verified {info['size_bytes']} bytes, {actual[-1]['reads']} ANPG reads and private output")

    baseline = trace.read_bytes()
    rejected = []

    def refuse(case, reason, *, role="desktop", **options):
        result = invoke(role, **options)
        require(result.returncode == 1 and reason in result.stderr,
                f"{case}: expected refusal for {reason!r}, got {result.returncode}, {result.stderr!r}")
        require(trace.read_bytes() == baseline, f"{case}: published a delivery trace")
        require(not os.path.lexists(output), f"{case}: published an output")
        rejected.append(case)

    def changed(path, offset, bit=1):
        copy = scratch / "changed"
        content = bytearray(path.read_bytes())
        content[offset] ^= bit
        copy.write_bytes(content)
        return copy

    refuse("image", "image identity mismatch", guest=changed(image, 4096))
    desc = data / "desktop.anpg"
    refuse("reserved descriptor byte", "invalid ANPG descriptor", descriptor=changed(desc, 56))
    # Add clock_read to file_read. This grant is encodable, but outside the launch policy.
    refuse("widened authority", "invalid ANPG descriptor", descriptor=changed(desc, 48, 4))
    packed = data / "desktop.nil.lz4"
    refuse("payload mutation", "packed edition identity mismatch", packed=changed(packed, -1))
    truncated = scratch / "short.lz4"
    truncated.write_bytes(packed.read_bytes()[:-1])
    refuse("truncated payload", "unexpected size", packed=truncated)
    refuse("crossed descriptor", "invalid ANPG descriptor", descriptor=data / "server.anpg")
    refuse("crossed payload", "unexpected size", packed=data / "server.nil.lz4")
    refuse("unknown role", "usage: a2e", role="unknown", packed=packed, descriptor=desc)

    sentinel = scratch / "existing"
    sentinel.write_bytes(b"keep this content")
    link = scratch / "out-link"
    link.symlink_to(sentinel)
    for case, dest in (("existing output", sentinel), ("symlink output", link)):
        refuse(case, "unsafe output or open failed", dest=dest)
        require(sentinel.read_bytes() == b"keep this content", f"{case}: overwrote destination")
        require(link.is_symlink() and link.readlink() == sentinel, f"{case}: replaced the link")
    print(f"Rejected {len(rejected)} cases without publishing output or a success trace")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, metavar="BUNDLE_DIR")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="a2e-delivery-") as tmp:
        check(args.bundle.resolve(strict=True), Path(tmp).resolve())
