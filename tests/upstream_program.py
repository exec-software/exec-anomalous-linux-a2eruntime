#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Run the pinned Anomalous native program client on Linux, in two fresh processes."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CLIENT = "55fb26521582d2f93cdaac65ac0efa6a712c07c8673896337f6ae6ff2c8b1d1e"
EDITION = "6ffdd32956877fb1a334f0793e71290a5e9765d505c6cd812bbd02101441eac2"
STDOUT = "Native console: ready — ✓\nNative console: reply checked\nHello from NIL\n".encode()


def pinned(path, size, wanted):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing regular file {path} (run make native-program-image in Anomalous)")
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size or sha256(data).hexdigest() != wanted:
        raise ValueError(f"refusing unrecognized upstream fixture: {path}")
    return data


def build(upstream, tmp):
    # Freeze exactly the bytes we verified. The child has no file or arbitrary
    # code input, and accepts only a choice of the two reference launches.
    code = pinned(upstream / "build/native-program/client_rx.bin", 7991, CLIENT)
    edition = pinned(upstream / "build/native-program-edition.bin", 8195, EDITION)
    descriptor = struct.Struct("<4sHH6Q8xB191s")
    blobs = {
        "client_rx": code, "edition_bytes": edition,
        "granted_desc": descriptor.pack(b"ANPG", 1, 256, 0x804000, 65536, 0x41, len(edition),
                                        0x62, 7, 12, b"hello\0--once"),
        "denied_desc": descriptor.pack(b"ANPG", 1, 256, 0x818000, 65536, 0x9f, 64, 0, 0, 0, b""),
    }
    with (tmp / "program_fixture.h").open("w", encoding="ascii") as header:
        for name, data in blobs.items():
            header.write(f"static const unsigned char {name}[] = {{\n")
            for offset in range(0, len(data), 32):
                header.write(",".join(map(str, data[offset:offset + 32])) + ",\n")
            header.write("};\n")
    exe = tmp / "upstream-program"
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
        "-fPIE", "-pie", "-Wl,-z,relro,-z,now,-z,noexecstack", "-I", tmp,
        ROOT / "native/program.c", ROOT / "native/enter.S", "-o", exe,
    ], check=True, cwd=tmp, timeout=30)
    return exe


def check(exe, granted):
    scenario = "granted" if granted else "denied"
    result = subprocess.run([exe, scenario], capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError(f"{scenario}: host exited {result.returncode}: {result.stderr!r}")
    if result.stdout != (STDOUT if granted else b""):
        raise RuntimeError(f"{scenario}: unexpected console bytes: {result.stdout!r}")
    # Independent counts from tools/xtask/src/native_program_smoke.rs.
    expected = {
        "scenario": scenario, "calls": 49 if granted else 10, "denials": 6 if granted else 8,
        "console_writes": 3 if granted else 0, "console_bytes": 75 if granted else 0,
        "console_rejected": 14 if granted else 2, "edition_reads": 7 if granted else 0,
        "edition_read_bytes": 8203 if granted else 0, "edition_rejected": 14 if granted else 3,
        "clock_reads": 2 if granted else 0, "clock_rejected": 7 if granted else 3,
        "forged_clock_denials": 0 if granted else 1,
    }
    if json.loads(result.stderr) != expected:
        raise RuntimeError(f"{scenario}: unexpected gate results: {result.stderr!r}")
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("anomalous_root", type=Path, metavar="ANOMALOUS_ROOT")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="a2e-program-") as directory:
            program = build(args.anomalous_root.resolve(strict=True), Path(directory).resolve())
            check(program, True)
            check(program, False)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"upstream program check failed: {exc}")
