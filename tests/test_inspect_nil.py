# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Wire fixtures for the offline inspector. No SDK or host execution is needed."""

import hashlib
import struct
import unittest

from a2e.inspect_nil import InspectionError, inspect_edition


def word(value):
    return struct.pack("<I", value)


def text(value):
    raw = value.encode() if isinstance(value, str) else value
    return word(len(raw)) + raw


def instruction(opcode, *args):
    return text(opcode) + word(len(args)) + b"".join(map(text, args)) + word(3)


def function(name, *body):
    return (
        text(name) + word(0) + word(0) + text("void")
        + word(0) + word(1) + word(0)
        + word(len(body)) + b"".join(body)
    )


def image(version=4, flags=2, parts=None):
    annotations = word(1) + text("@example") if flags & 2 else b""
    fake = instruction("INTEROP_CALL", "intrinsic", "file.decoy", "0")
    sections = {
        1: (word(1) + text("Box") + word(1) + text("n") + text("i64") + annotations
            + word(1) + text("Option") + word(1) + text("None") + text("") + annotations),
        2: (word(2) + function("main", instruction("CALL", "println", "1"),
                               instruction("CALL", "helper", "0"), instruction("RET"))
            + function("helper", instruction("INTEROP_CALL", "intrinsic", "file.read", "2", "text"),
                       instruction("INTEROP_CALL", "std_time", "now", "0"),
                       instruction("TIME_SLEEP"), instruction("RET"))),
        3: word(1) + text("a") + text(fake),
        4: word(0),
        5: text("root") + word(0),
    }
    if version == 4:
        sections[7] = (word(1) + text("Box") + word(0) + annotations + word(0) + word(1)
                       + text("run") + text("helper") + text("Box") + text("void")
                       + word(0) + word(0))
    sections.update(parts or {})
    header = struct.pack("<4sIII", b"NIL\0", version, flags, len(sections))
    offset = len(header) + len(sections) * 20
    table = bytearray()
    for number, payload in sections.items():
        table += struct.pack("<IQQ", number, offset, len(payload))
        offset += len(payload)
    return header + table + b"".join(sections.values())


def replace_word(data, offset, value):
    return data[:offset] + word(value) + data[offset + 4:]


class InspectionTests(unittest.TestCase):
    def test_v3_and_v4_with_and_without_annotations(self):
        for version in (3, 4):
            for flags in (0, 2):
                with self.subTest(version=version, flags=flags):
                    raw = image(version, flags)
                    result = inspect_edition(raw)
                    self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())
                    self.assertEqual(result["size_bytes"], len(raw))
                    self.assertEqual(result["version"], version)
                    self.assertEqual(result["flags"], flags)
                    self.assertEqual(result["classes"], int(version == 4))
                    self.assertEqual(result["functions"], 2)
                    self.assertEqual(result["encoded_instructions"], 7)
                    self.assertEqual(result["opcodes"]["TIME_SLEEP"], 1)
                    self.assertEqual(result["external_calls"], {"println": 1})
                    self.assertEqual(result["service_families"], {"intrinsic.file": 1, "std_time": 1})
                    self.assertEqual(result["interop_targets"], [
                        {"namespace": "intrinsic", "target": "file.read", "sites": 1},
                        {"namespace": "std_time", "target": "now", "sites": 1},
                    ])

    def test_inventory_counts_unreachable_sites_but_never_scans_strings(self):
        call = instruction("INTEROP_CALL", "future", "new.service", "0", "i32", "")
        functions = word(2) + function("main", instruction("RET")) + function("unused", call, call)
        report = inspect_edition(image(parts={2: functions}))
        self.assertEqual(report["direct_interop_sites"], 2)
        self.assertEqual(report["unique_direct_interop_targets"], 1)
        self.assertEqual(report["service_families"], {"future": 2})
        self.assertEqual(report["interop_targets"][0]["target"], "new.service")

    def test_every_truncation_and_unclaimed_tail_are_rejected(self):
        raw = image()
        for size in range(len(raw)):
            with self.assertRaises(InspectionError, msg=f"cut at {size}"):
                inspect_edition(raw[:size])
        with self.assertRaises(InspectionError):
            inspect_edition(raw + b"\0")

    def test_header_flags_counts_and_section_layout(self):
        raw = image()
        for offset, value in (
            (0, 0), (4, 5), (8, 1), (8, 3), (8, 4), (12, 0xFFFFFFFF),
            (16, 7), (16, 8), (20, 135), (20, 137), (24, 1), (28, 0),
            (32, 1), (36, 1), (40, 136),
        ):
            with self.subTest(offset=offset, value=value), self.assertRaises(InspectionError):
                inspect_edition(replace_word(raw, offset, value))

    def test_section_boundaries_and_structural_limits(self):
        for section, malformed in [
            (1, word(100_001)), (1, word(1) + text(b"\xff")), (2, word(0xFFFFFFFF)),
            (2, word(2) + function("main") * 2), (3, word(1) + text("a") + word(0xFFFFFFFF)),
            (4, word(1)), (4, word(0) + b"extra"), (5, text("root") + word(1)),
            (7, word(0)), (7, word(1) + text("A") + word(2)),
            (7, word(1) + text("A") + word(0) + word(1) + text("bad") + word(0) * 2),
        ]:
            with self.subTest(section=section, body=malformed), self.assertRaises(InspectionError):
                inspect_edition(image(parts={section: malformed}))

    def test_invalid_opcode_shape_and_interop_metadata(self):
        for bad in [
            instruction("FUTURE"), instruction("INTEROP_CALL", "intrinsic", "file.read"),
            instruction("INTEROP_CALL", "intrinsic", "file.read", "-1"),
            instruction("INTEROP_CALL", "intrinsic", "file.read", "9" * 100),
            instruction("INTEROP_CALL", "intrinsic", "file.read", "65537"),
            instruction("INTEROP_CALL", "", "file.read", "0"),
            instruction("INTEROP_CALL", "intrinsic", "bad\x00target", "2"),
            instruction("INTEROP_CALL", "intrinsic", "bad\ntarget", "1"),
            instruction("NEW_VARIANT", "Result", "1", "T"),
            instruction("CALL", "other", "bad"),
            text("INTEROP_CALL") + word(0xFFFFFFFF),
            text("NOP") + word(0) + word(0x80000000),
        ]:
            with self.subTest(instruction=bad), self.assertRaises(InspectionError):
                inspect_edition(image(parts={2: word(1) + function("main", bad)}))

    def test_function_parameters_have_distinct_names_and_complete_types(self):
        def fixture(*parameters):
            body = word(1) + text("main") + word(len(parameters)) + b"".join(map(text, parameters))
            return image(parts={2: body + word(0) + text("void") + word(0) * 4})

        self.assertEqual(inspect_edition(fixture("f: fn(i32) -> array<u8>"))["functions"], 1)
        for parameters in [("bad",), ("v: void",), ("x: array<i32",), ("x: u8", "x: i32")]:
            with self.subTest(parameters=parameters), self.assertRaises(InspectionError):
                inspect_edition(fixture(*parameters))


if __name__ == "__main__":
    unittest.main()
