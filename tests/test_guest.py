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
from unittest.mock import patch

from a2e.package import NATIVE, build_loader, compress, descriptor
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

    def test_failed_dimension_build_does_not_fall_back_to_cc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bin").mkdir()
            driver = root / "test dimension"
            driver.write_text('#!/bin/sh\n[ "$1" = cc ] || exit 1\nexit 73\n')
            driver.chmod(0o700)
            with patch.dict(os.environ, A2E_DIMENSION=str(driver)):
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    build_loader(root, root, bytes(160))
            self.assertEqual(error.exception.returncode, 73)
            self.assertFalse((root / "antimatter-next.an").exists())

    def test_large_model_sections_in_delivery_image(self):
        # Exercise the linker layout even when Dimension isn't installed.
        source = """
.section .text.entry,"ax"
.globl _start
_start: .byte 1
.section .ltext.delivery,"axl"
.globl load_program
load_program: .byte 2
.section .lrodata.version,"al"
.byte 3
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for extra in ("", '.section .ldata.value,"awl",@progbits',
                          '.section .lbss.value,"awl",@nobits'):
                with self.subTest(extra=extra):
                    body = source + (extra + "\n.zero 1\n" if extra else "")
                    subprocess.run(["as", "--64", "-o", "guest.o", "-"],
                                   input=body, text=True, cwd=root, check=True)
                    link = subprocess.run(["ld", "-T", NATIVE / "guest.ld", "guest.o", "-o", "guest.elf"],
                                          cwd=root, capture_output=True, text=True)
                    if extra:
                        self.assertNotEqual(link.returncode, 0)
                        self.assertIn("Guest needs unsupported state", link.stderr)
                    else:
                        self.assertEqual(link.returncode, 0, link.stderr)
                        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", "guest.elf", "guest.rx"],
                                       cwd=root, check=True)
                        self.assertEqual((root / "guest.rx").read_bytes(), bytes([1, 2, 3]))
