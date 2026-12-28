# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Run the actual ANPG guest without the private Antimatter checkout."""

import hashlib
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import unittest

from a2e.package import build_loader, compress, descriptor
from test_inspect_nil import image, replace_word, text, word


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64",
                     "the native host requires x86-64 Linux")
class GuestTests(unittest.TestCase):
    def run_pair(self, cases):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bin").mkdir()
            cases = list(zip(("server", "desktop"), cases, strict=True))
            records = b"".join(struct.pack("<QQ32s32s", len(packed), len(raw),
                                           hashlib.sha256(packed).digest(),
                                           hashlib.sha256(raw).digest())
                               for _, (packed, raw, _) in cases)
            build_loader(root, root, records)
            for role, (packed, raw, status) in cases:
                with self.subTest(role=role, status=status):
                    (root / "input").write_bytes(packed)
                    (root / "desc").write_bytes(descriptor(role, len(packed)))
                    output = root / (role + ".nil")
                    result = subprocess.run(
                        [root / "bin/a2e", root / "antimatter-next.an", role, root / "input",
                         root / "desc", output], env=dict(os.environ, A2E_TRACE=""),
                        timeout=15, capture_output=True, text=True)
                    if status:
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn(f"guest status {status}", result.stderr)
                        self.assertFalse(output.exists())
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(output.read_bytes(), raw)

    def test_two_versions_and_multiple_reads(self):
        content = hashlib.shake_256(b'ANPG transport test').digest(8200)
        server = image(parts={3: word(1) + text("data") + text(content)})
        desktop = image(3, 0)
        self.assertGreater(len(compress(server)), 8192)
        self.run_pair([(compress(raw), raw, 0) for raw in (server, desktop)])

    def test_annotated_v3_is_delivered_unchanged_for_either_role(self):
        server = image(3, 2)
        desktop = image(3, 2, {3: word(1) + text("title") + text("desktop")})
        self.run_pair([(compress(raw), raw, 0) for raw in (server, desktop)])

    def test_annotation_support_does_not_admit_other_flags_or_section_layouts(self):
        annotated = image(3, 2)
        for first, second in (
                (image(3, 1), image(3, 3)),
                (image(3, 4), image(4, 0)),
                (image(3, 2, {1: b""}), image(4, 2, {5: b""})),
                (image(4, 1), image(4, 3)),
                # A v3 edition cannot add a class section or substitute it for types.
                (image(3, 2, {7: word(0)}), replace_word(annotated, 16, 7)),
                # Duplicate section tag and an offset inside the section table.
                (replace_word(annotated, 36, 1), replace_word(annotated, 20, 115))):
            self.run_pair([(compress(raw), raw, 8) for raw in (first, second)])

    def test_malformed_compression_with_matching_input_digests(self):
        # A truncated extended literal run and a zero back-reference.
        self.run_pair([(b"\xf0\xff", b"x", 7), (b"\x10x\0\0\0", b"x" * 5, 7)])

    def test_output_overrun_and_invalid_nil_after_successful_expansion(self):
        bad = image() + b"unclaimed tail"
        self.run_pair([(compress(b"xy"), b"x", 7), (compress(bad), bad, 8)])
