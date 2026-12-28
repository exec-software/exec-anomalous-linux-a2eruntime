#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Compare fresh Ny and Matrix binary editions in the SDK and the ANPG guest."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a2e.package import build_loader, compress, descriptor


CASES = (
    ("server", "ny", 42, """\
fn twice(n: i32) -> i32
    return n + n
end fn

fn main() -> i32
    return twice(21)
end fn
"""),
    ("desktop", "matrix", 64, """\
book desktop

twice receives amount as number returns number begin paragraph
    give amount plus amount
end paragraph

main returns number begin paragraph
    give twice with amount being 32
end paragraph
"""),
)


def check(sdk, root):
    (root / "bin").mkdir()
    records = bytearray()
    expected = {}
    for role, language, value, source in CASES:
        path = root / f"{role}.{language}"
        path.write_text(source)
        edition = root / f"{role}.nil"
        subprocess.run([sdk / "bin/nilcompiler", "--quiet", "--no-stdlib", "--no-bundle",
                        "--emit-binary-nil", "--output", edition, path],
                       cwd=root, check=True, timeout=60)
        reference = subprocess.run([sdk / "bin/nilinterpreter", edition], cwd=root,
                                   capture_output=True, timeout=15)
        if reference.returncode != value or reference.stdout or reference.stderr:
            raise RuntimeError(f"{role}: unexpected Linux reference result {reference!r}")
        raw = edition.read_bytes()
        packed = compress(raw)
        digest = sha256(raw).digest()
        expected[role] = (digest.hex(), reference.returncode)
        records.extend(struct.pack("<QQ32s32s", len(packed), len(raw), sha256(packed).digest(), digest))
        (root / role).write_bytes(packed)
        (root / f"{role}.anpg").write_bytes(descriptor(role, len(packed)))

    build_loader(root, root, records)
    build_loader(root, root, records, vm=True)
    for role, (digest, value) in expected.items():
        result = subprocess.run([root / "bin/a2e-nil", root / "antimatter-next.an", role,
                                 root / role, root / f"{role}.anpg", "main"],
                                cwd=root, env={}, capture_output=True, text=True, timeout=15)
        if result.returncode or result.stderr:
            raise RuntimeError(f"{role}: guest failed ({result.returncode}) {result.stderr}")
        event = json.loads(result.stdout)
        required = {"event": "nil.executed", "execution": "anpg-native-nil", "role": role,
                    "function": "main", "sha256": digest, "value": value, "stdout": ""}
        if any(event.get(key) != item for key, item in required.items()):
            raise RuntimeError(f"{role}: unexpected guest result {event!r}")
        print(f"{role}: Linux and ANPG returned {value} for {digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True, help="NIL build containing bin/nilcompiler and bin/nilinterpreter")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="a2e-nilf-") as tmp:
        check(args.sdk.resolve(strict=True), Path(tmp).resolve())
