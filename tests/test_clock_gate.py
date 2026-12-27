# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Run ANPG clock requests through the actual VM, host gate and receipt page."""

from hashlib import sha256
import json
import mmap
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from a2e.package import build_loader, compress, descriptor
from a2e.probe import memory_file
from test_inspect_nil import image, instruction as op, text, word


def edition():
    clock = op("INTEROP_CALL", "std_time", "monotonic_milliseconds", "0", "i64")
    argc = op("INTEROP_CALL", "std_sys", "arg_count", "0", "i64")
    # No arguments returns the second reading. One requests a different,
    # unavailable clock. Two exceed the independent monotonic-read budget.
    body = [clock, op("POP"), clock, argc, op("JMP_IF_NOT", "done"),
            argc, op("PUSH_CONST", "1"), op("CMP_EQ"), op("JMP_IF", "wall"),
            *([clock, op("POP")] * 15), op("LABEL", "wall"),
            op("INTEROP_CALL", "std_time", "now", "0", "i64"),
            op("LABEL", "done"), op("RET")]
    main = (text("main") + word(0) + word(0) + text("i64") + word(0) + word(1)
            + word(0) + word(len(body)) + b"".join(body))
    return image(3, 0, {2: word(1) + main})


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64",
                     "the native host requires x86-64 Linux")
class ClockGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = root = Path(tmp.name)
        (root / "bin").mkdir()
        raw = edition()
        packed = compress(raw)
        (root / "input").write_bytes(packed)
        record = struct.pack("<QQ32s32s", len(packed), len(raw), sha256(packed).digest(), sha256(raw).digest())
        build_loader(root, root, record * 2)
        build_loader(root, root, record * 2, vm=True)
        for role in ("server", "desktop"):
            for mask in (2, 6):
                page = bytearray(descriptor(role, len(packed)))
                struct.pack_into("<Q", page, 48, mask)
                (root / f"{role}.{mask}").write_bytes(page)

    def invoke(self, *args, role="desktop", switch="--timed-probe-fd", mask=6):
        root = self.root
        with memory_file("clock-test") as fd, mmap.mmap(fd, 4096) as page:
            cmd = [root / "bin/a2e-nil"]
            if switch:
                cmd += [switch, str(fd)]
            cmd += [root / "antimatter-next.an", role, root / "input", root / f"{role}.{mask}", "main", *args]
            before = time.monotonic_ns() // 1_000_000
            result = subprocess.run(cmd, env={}, pass_fds=(fd,), capture_output=True, text=True, timeout=10)
            after = time.monotonic_ns() // 1_000_000
            count, reserved, *samples = struct.unpack_from("<II16q", page, 1056)
            self.assertEqual(reserved, 0)
            self.assertLessEqual(count, 16)
            self.assertEqual(samples[count:], [0] * (16 - count))
            self.assertEqual(samples[:count], sorted(samples[:count]))
            self.assertTrue(all(before <= ms <= after for ms in samples[:count]))
            return result, samples[:count]

    def test_monotonic_receipt_and_unavailable_service(self):
        result, samples = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(samples), 2)
        self.assertEqual(json.loads(result.stdout)["value"], samples[1])
        for args, count, target in ((("wall",), 2, "now"), (("more", "reads"), 16, "monotonic_milliseconds")):
            with self.subTest(args=args):
                result, samples = self.invoke(*args)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("guest status 15", result.stderr)
                self.assertIn("INTEROP_CALL " + target, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(samples), count)

    def test_grant_is_bound_to_desktop_and_timed_activation(self):
        for role in ("server", "desktop"):
            result, samples = self.invoke(role=role, switch="--loopback-probe-fd")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(samples), 2)
        for switch in ("--startup-probe-fd", "--catalog-probe-fd", "--settings-probe-fd",
                       "--relay-probe-fd", "--relay-pattern-probe-fd", "--engine-probe-fd"):
            result, samples = self.invoke(role="server", switch=switch)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(samples), 2)
            result, samples = self.invoke("more", "reads", role="server", switch=switch)
            self.assertEqual((result.returncode, result.stdout, len(samples)), (1, "", 16), result.stderr)
            self.assertIn("INTEROP_CALL monotonic_milliseconds", result.stderr)
        for role, switch, mask, denial in (
            ("server", "--catalog-probe-fd", 2, "policy mismatch"),
            ("server", "--settings-probe-fd", 2, "policy mismatch"),
            ("server", "--relay-probe-fd", 2, "policy mismatch"),
            ("server", "--relay-pattern-probe-fd", 2, "policy mismatch"),
            ("server", "--engine-probe-fd", 2, "policy mismatch"),
            ("desktop", "--engine-probe-fd", 6, "startup requires server role"),
            ("desktop", "--relay-pattern-probe-fd", 6, "startup requires server role"),
            ("desktop", "--relay-probe-fd", 6, "startup requires server role"),
            ("desktop", "--settings-probe-fd", 6, "startup requires server role"),
            ("desktop", "--catalog-probe-fd", 6, "startup requires server role"),
            ("server", "--startup-probe-fd", 2, "policy mismatch"),
            ("desktop", "--startup-probe-fd", 6, "startup requires server role"),
            ("server", "--loopback-probe-fd", 2, "policy mismatch"),
            ("desktop", "--loopback-probe-fd", 2, "policy mismatch"),
            ("desktop", "", 2, "guest status 15"),
            ("desktop", "--probe-fd", 2, "guest status 15"),
            ("server", "--timed-probe-fd", 2, "guest status 15"),
            ("server", "--timed-probe-fd", 6, "policy mismatch"),
            ("desktop", "--timed-probe-fd", 2, "policy mismatch"),
            ("desktop", "--probe-fd", 6, "policy mismatch"),
            ("desktop", "", 6, "policy mismatch"),
        ):
            with self.subTest(role=role, switch=switch, mask=mask):
                result, samples = self.invoke(role=role, switch=switch, mask=mask)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(denial, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(samples, [])
