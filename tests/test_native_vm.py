# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Run the freestanding interpreter on tiny binary editions through the real ANPG gates."""

from hashlib import sha256
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import unittest

from a2e.package import build_loader, compress, deployment, descriptor
from test_inspect_nil import image, instruction as op, text, word


def fn(name, result, *body, params=(), annotations=()):
    return (text(name) + word(len(params)) + b"".join(map(text, params)) + word(0)
            + text(result) + word(0) + word(1) + word(len(annotations)) + b"".join(map(text, annotations))
            + word(len(body)) + b"".join(body))


def number(n):
    return op("PUSH_CONST", str(n))


def literal(key):
    return op("PUSH_CONST_STR", key)


def edition(version):
    ret = op("RET")
    one = op("PUSH_CONST", "1")
    option = "nil::std::core::Option<text>"
    boxed = "nil::std::core::Result<Box,text>"
    parsed = "nil::std::core::Result<i64,text>"
    maybe = "nil::std::core::Option<Box>"
    wrapped = "nil::std::core::Result<nil::std::core::Option<Box>,text>"
    array = (one, op("PUSH_CONST", "40"), op("NEW_ARRAY_LITERAL", "2", "i64"))
    funcs = [
        fn("main", "i64", op("PUSH_CONST", "40"), op("CALL", "helper", "0"), op("ADD"), ret),
        fn("helper", "i64", op("PUSH_CONST", "2"), ret),
        fn("globals", "i64", op("PUSH_CONST", "3.14159265358979323846"), op("CAST", "f64"),
           op("STORE_GLOBAL", "pi", "f64"), op("LOAD_GLOBAL", "pi"), op("STORE_GLOBAL", "copy", "f64"),
           one, op("STORE_GLOBAL", "count", "i64"), op("CALL", "increment", "0"),
           op("LOAD_GLOBAL", "count", "i64"), ret),
        fn("increment", "void", op("LOAD_GLOBAL", "count", "i64"), one, op("ADD", "i64"),
           op("STORE_GLOBAL", "count", "i64"), ret),
        fn("bad_void", "void", one, ret),
        fn("top_void", "void", ret),
        fn("bad_call", "i64", one, op("CALL", "helper", "1"), ret),
        fn("boxed", "i64", op("NEW_STRUCT", "Box"), op("PUSH_CONST", "42"), op("SET_FIELD", "n"),
           op("NEW_VARIANT", "Result::Ok", "1", boxed, "Box"), op("STORE_GLOBAL", "box"),
           op("LOAD_GLOBAL", "box"), op("UNWRAP_VARIANT", "1", boxed, "Box"), op("GET_FIELD", "n"), ret),
        fn("is_error", "bool", op("INTEROP_CALL", "intrinsic", "convert.try_to_i64", "1", parsed),
           op("IS_VARIANT", "Result::Error", parsed, "text"), ret, params=("s: text",)),
        fn("array", "i64", *array, op("STORE_LOCAL", "a"), op("LOAD_LOCAL", "a"), op("LEN"),
           op("LOAD_LOCAL", "a"), one, op("GET_INDEX"), op("ADD"), ret),
        fn("replace", "i64", op("NEW_STRUCT", "Box"), one, op("SET_FIELD", "n"),
           op("STORE_LOCAL", "old"), op("LOAD_LOCAL", "old"), op("PUSH_CONST", "41"),
           op("SET_FIELD", "n"), op("GET_FIELD", "n"), op("LOAD_LOCAL", "old"),
           op("GET_FIELD", "n"), op("ADD"), ret),
        fn("bad_replace", "i64", op("NEW_STRUCT", "Box"), one, op("SET_FIELD", "n"),
           op("PUSH_CONST_STR", "key"), op("SET_FIELD", "n"), op("GET_FIELD", "n"), ret),
        fn("min_text", "text", op("PUSH_CONST", "-9223372036854775808"),
           op("INTEROP_CALL", "intrinsic", "convert.i64_to_text", "1", "i64"), ret),
        fn("grow", "i64", *array, op("STORE_LOCAL", "a"), op("LOAD_LOCAL", "a"),
           op("STORE_LOCAL", "alias"),
           *([op("LOAD_LOCAL", "a"), one, op("CALL", "array__push", "2")] * 5),
           op("LOAD_LOCAL", "alias"), one, op("GET_INDEX"), op("LOAD_LOCAL", "alias"),
           op("PUSH_CONST", "6"), op("GET_INDEX"), op("ADD"), ret),
        fn("bad_push", "void", *array, op("PUSH_CONST_STR", "key"), op("CALL", "array__push", "2"), ret),
        fn("nested", "bool", op("NEW_VARIANT", "Option::None", "0", maybe, "void"),
           op("NEW_VARIANT", "Result::Ok", "1", wrapped, maybe),
           op("UNWRAP_VARIANT", "1", wrapped, maybe), op("IS_VARIANT", "Option::None", maybe, "void"), ret),
        fn("empty_unwrap", "i64", op("NEW_VARIANT", "Option::None", "0", maybe, "void"),
           op("UNWRAP_VARIANT", "1", maybe, "Box"), ret),
        fn("negative_index", "i64", *array, op("PUSH_CONST", "-1"), op("GET_INDEX"), ret),
        fn("past_end", "i64", *array, op("PUSH_CONST", "2"), op("GET_INDEX"), ret),
        fn("bad_count", "i64", one, op("NEW_ARRAY_LITERAL", "2", "i64"), op("LEN"), ret),
        fn("absolute", "text", op("INTEROP_CALL", "intrinsic", "path.absolute", "1", "i64"),
           ret, params=("path: text",)),
        fn("normalize", "text", op("INTEROP_CALL", "intrinsic", "path.normalize", "1", "i64"),
           ret, params=("path: text",)),
        fn("data", "text", op("PUSH_CONST", "0"),
           op("INTEROP_CALL", "intrinsic", "nildata.request", "4", "array<text>"),
           one, op("GET_INDEX"), ret, params=("action: text", "source: text", "argument: text")),
        fn("first", "text", one, op("INTEROP_CALL", "intrinsic", "nildata.request", "4", "array<text>"),
           op("PUSH_CONST", "2"), op("GET_INDEX"), ret,
           params=("action: text", "source: text", "argument: text")),
        fn("validate", "text", op("INTEROP_CALL", "intrinsic", "regex.validate", "1", "text"),
           ret, params=("source: text",)),
        fn("bad_arity", "text", op("PUSH_CONST_STR", "prefix"),
           op("INTEROP_CALL", "intrinsic", "regex.validate", "2", "text"), ret),
        # Allocate a large caller and repeatedly reuse instruction space for the callee.
        fn("wide", "i64", *([op("CALL", "helper", "0"), op("STORE_LOCAL", "n")] * 300),
           op("LOAD_LOCAL", "n"), ret),
        fn("unknown_global", "i64", op("LOAD_GLOBAL", "absent"), ret),
        fn("mistyped_global", "i64", one, op("STORE_GLOBAL", "s", "text"), ret),
        fn("bad_fraction", "f64", op("PUSH_CONST", "1.2.3"), ret),
        fn("bad_cast", "i64", op("PUSH_CONST", "3.14"), op("CAST", "i64"), ret),
        fn("echo", "text", op("STORE_LOCAL", "s"), op("PUSH_CONST_STR", "prefix"),
           op("LOAD_LOCAL", "s"), op("STR_CONCAT"), ret, params=("s: text",)),
        fn("byte", "i64", one, op("INTEROP_CALL", "intrinsic", "text.byte_at", "2", "i64"),
           ret, params=("s: text",)),
        fn("enabled", "bool", op("PUSH_CONST_STR", "key"),
           op("INTEROP_CALL", "intrinsic", "environment.get", "1", option),
           op("IS_VARIANT", "Option::Some", option, "text"), ret),
        fn("forbidden", "text", op("PUSH_CONST_STR", "other"),
           op("INTEROP_CALL", "intrinsic", "environment.get", "1", option), ret),
        fn("file", "text", op("PUSH_CONST_STR", "other"),
           op("INTEROP_CALL", "intrinsic", "file.read", "1", "text"), ret),
        fn("unsupported", "i64", one, one, op("MUL"), ret),
        fn("loop", "i64", op("LABEL", "again"), op("JMP", "again")),
        fn("recurse", "i64", op("CALL", "recurse", "0"), ret),
        fn("overflow", "i64", *([one] * 129), ret),
        fn("underflow", "i64", ret),
        fn("bad_number", "i64", op("PUSH_CONST", "9223372036854775808"), ret),
        fn("bad_jump", "i64", op("JMP", "absent"), ret),
        fn("too_long", "i64", *([one] * 8192), ret),
    ]
    constants = (word(3) + text("prefix") + text('x"\n') + text("key")
                 + text("ANTIMATTER_INSTANCE") + text("other") + text("PATH"))
    return image(version, 2 if version == 4 else 0, {
        2: word(len(funcs)) + b"".join(funcs), 3: constants,
    })


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64",
                     "the native host requires x86-64 Linux")
class NativeVMTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = root = Path(tmp.name)
        (root / "bin").mkdir()
        cls.digests = {}
        records = bytearray()
        for role, version in (("server", 4), ("desktop", 3)):
            raw = edition(version)
            packed = compress(raw)
            cls.digests[role] = sha256(raw).hexdigest()
            records.extend(struct.pack("<QQ32s32s", len(packed), len(raw),
                                       sha256(packed).digest(), sha256(raw).digest()))
            (root / role).write_bytes(packed)
            (root / (role + ".anpg")).write_bytes(descriptor(role, len(packed)))
        build_loader(root, root, records)
        cls.loader = (root / "guest.rx").read_bytes()
        build_loader(root, root, records, vm=True)

    def invoke(self, name, *args, role="server", instance="test", require_true=False):
        root = self.root
        cmd = [root / "bin/a2e-nil"]
        if require_true:
            cmd.append("--require-true")
        cmd += [root / "antimatter-next.an", role, root / role, root / (role + ".anpg"), name, *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                              env={"ANTIMATTER_INSTANCE": instance, "PATH": "private"})

    def test_nested_call_in_both_editions(self):
        for role, digest in self.digests.items():
            with self.subTest(role=role):
                result = self.invoke("main", role=role)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "event": "nil.executed", "execution": "anpg-native-nil", "role": role,
                    "function": "main", "sha256": digest, "steps": 6, "calls": 2,
                    "reads": 1, "value": 42, "stdout": "", "globals": 0, "patterns": 0,
                })

    def run_edition(self, raw):
        """Run one binary edition with fresh records and the same compiled VM."""
        packed = compress(raw)
        record = struct.pack("<QQ32s32s", len(packed), len(raw), sha256(packed).digest(), sha256(raw).digest())
        root = self.root
        (root / "case.an").write_bytes(deployment(self.loader, record * 2))
        (root / "case.nil.lz4").write_bytes(packed)
        (root / "case.anpg").write_bytes(descriptor("server", len(packed)))
        return subprocess.run([root / "bin/a2e-nil", root / "case.an", "server", root / "case.nil.lz4",
                               root / "case.anpg", "main"], env={}, capture_output=True, text=True, timeout=10)

    def test_v3_annotations_are_indexed_before_interpreting_main(self):
        # Identical instructions exercise both type layouts. Function annotations
        # have their own count even in a v3 edition without type annotations.
        functions = word(1) + fn("main", "i64", op("NEW_STRUCT", "Box"), number(42), op("SET_FIELD", "n"),
                                 op("GET_FIELD", "n"), op("RET"), annotations=("@entry",))
        for flags in (0, 2):
            with self.subTest(flags=flags):
                raw = image(3, flags, {2: functions})
                result = self.run_edition(raw)
                self.assertEqual((result.returncode, result.stderr), (0, ""), result.stderr)
                event = json.loads(result.stdout)
                self.assertEqual(event["sha256"], sha256(raw).hexdigest())
                self.assertEqual((event["value"], event["steps"], event["calls"]), (42, 5, 1))

    def test_v3_malformed_annotations_fail_in_the_native_index(self):
        # Preserve framing, compression and both digests. The interpreter must
        # reject the metadata before it can run an otherwise valid main.
        record = word(1) + text("Box") + word(1) + text("n") + text("i64")
        enum = word(1) + text("Option") + word(1) + text("None") + text("")
        valid = word(1) + text("@example")
        main = word(1) + fn("main", "i64", number(42), op("RET"))
        for flags, types, functions in (
                (2, record + word(1) + text("missing-at") + enum + valid, main),
                (2, record + valid + enum + word(1) + text(b"@\xff"), main),
                (2, record + valid + enum + word(2) + text("@only-one"), main),
                (2, record + enum, main),
                (0, record + valid + enum + valid, main),
                (2, record + valid + enum + valid,
                 word(1) + fn("main", "i64", number(42), op("RET"), annotations=("@bad\0name",)))):
            with self.subTest(flags=flags, types=types, functions=functions):
                result = self.run_edition(image(3, flags, {1: types, 2: functions}))
                self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                self.assertIn("invalid NIL index (guest status 10)", result.stderr)

    def check_program(self, *body, value=None, failure=None, types=None, sample=None):
        constants = {"empty": "", "A": "A", "Z": "Z", "nul": "A\0B", "high": b"\xff\0", "utf8": "café"}
        if sample is not None:
            constants["sample"] = sample
        kind = "i64" if failure else {bool: "bool", str: "text", int: "i64"}[type(value)]
        raw = image(4, 2, {
            **({1: types} if types is not None else {}),
            2: word(1) + fn("main", kind, *body, op("RET")),
            3: word(len(constants)) + b"".join(text(k) + text(v) for k, v in constants.items()),
        })
        result = self.run_edition(raw)
        if failure:
            self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
            self.assertIn(f"guest status {failure}", result.stderr)
            # Reject the offending instruction itself. Returning a non-scalar
            # at the following RET would otherwise give the same status 14.
            self.assertIn(f", {len(body)} steps,", result.stderr)
            return
        self.assertEqual((result.returncode, result.stderr), (0, ""), result.stderr)
        event = json.loads(result.stdout)
        self.assertEqual(event["sha256"], sha256(raw).hexdigest())
        # Integer 1 and boolean true compare equal in Python. The guest type matters.
        self.assertIs(type(event["value"]), type(value))
        self.assertEqual(event["value"], value)

    def test_f64_requires_one_matching_result_enum(self):
        result = "nil::std::core::Result<f64,text>"
        convert = (literal("sample"), op("INTEROP_CALL", "intrinsic", "convert.try_to_f64", "1", result))
        unwrap = op("UNWRAP_VARIANT", "1", result, "f64")
        tags = (("Ok", "f64"), ("Error", "text"))

        def schema(name=result, members=tags):
            return (text(name) + word(len(members))
                    + b"".join(text(tag) + text(type_) for tag, type_ in members) + word(0))

        def types(*enums):
            return word(0) + word(len(enums)) + b"".join(enums)

        good = schema()
        other = schema("example::Result<f64,text>")
        wrong = schema(members=(("Ok", "i64"), tags[1]))
        legacy = schema("ny::lang::core::Result<f64,text>")
        spaced = schema("nil::std::core::Result< f64, text >")
        alias = schema("nil::std::core::Result<f64,String>")
        for enums in ((good,), (other, good), (schema(members=tags[::-1]),), (legacy,), (spaced,),
                      (schema(members=(("Ok", " f64 "), ("Error", "String"))),)):
            with self.subTest(accepted=enums):
                self.check_program(*convert, unwrap, op("MATH_FLOOR"), op("CAST", "i64"),
                                   types=types(*enums), sample="30", value=30)
        for enums in ((), (other,), (wrong,), (good, good), (good, wrong), (wrong, good),
                      (good, legacy), (spaced, good), (alias, good), (schema(members=()),),
                      (schema(members=(tags[0], tags[0])),), (schema(members=tags + (("Extra", ""),)),),
                      (schema(members=(tags[0], ("Error", "i64"))),)):
            with self.subTest(refused=enums):
                self.check_program(*convert, types=types(*enums), sample="30", failure=15)
        # Unrelated editions keep their existing structural indexing behavior.
        self.check_program(number(7), types=types(wrong), value=7)
        self.check_program(number(7), types=types(good, good), value=7)
        for sample in ("xyz", "NaN", "1.5", "3e1", "9007199254740993", "-9007199254740993"):
            self.check_program(*convert, types=types(good), sample=sample, failure=15)
        for sample, expected in (("-0.0", 0), ("150.000", 150), ("-9007199254740992", -(2**53)),
                                 ("9007199254740992", 2**53)):
            self.check_program(*convert, unwrap, op("CAST", "i64"), types=types(good),
                               sample=sample, value=expected)

    def test_exact_f64_comparisons_and_casts(self):
        for left, op_name, right, expected in (
                ("30.0", "CMP_EQ", "30.0", True), ("1.0", "CMP_NE", "-5.0", True),
                ("-0.0", "CMP_GE", "0.0", True), ("0.0", "CMP_LT", "-5.0", False),
                ("-2.0", "CMP_GT", "-5.0", True), ("-2.0", "CMP_LE", "-5.0", False)):
            self.check_program(number(left), number(right), op(op_name), value=expected)
        self.check_program(number("30.0"), number("30.0"), op("SUB", "f64"),
                           number("0.0"), op("CMP_EQ"), value=True)
        self.check_program(number("30.0"), number("31.0"), op("SUB", "f64"), failure=16)
        self.check_program(number("9007199254740992.0"), number(2**53 + 1), op("CMP_EQ"), failure=16)
        self.check_program(number(2**53 + 1), number("9007199254740992.0"), op("CMP_EQ"), failure=16)
        self.check_program(number(2**53 + 1), number(2**53), op("CMP_EQ"), value=False)
        self.check_program(number("1.5"), op("MATH_FLOOR"), failure=14)
        for n in (0, 1):
            self.check_program(number(n), op("CAST", "bool"), value=bool(n))
        for n in (-1, 2, 30):
            self.check_program(number(n), op("CAST", "bool"), failure=14)
            self.check_program(number(f"{n}.0"), op("CAST", "i64"), op("CAST", "bool"), failure=14)

    def test_dimension_boolean_array_writes(self):
        # bind_commands emits integer 0 and 1 without a CAST, including on SET_INDEX.
        empty = op("NEW_ARRAY_LITERAL", "0", "bool")
        append = op("CALL", "array__push", "2")
        load = op("LOAD_LOCAL", "changed")
        start = (empty, op("STORE_LOCAL", "changed"), load, number(0), append)
        read = (load, number(0), op("GET_INDEX"))
        self.check_program(*start, *read, value=False)
        self.check_program(*start, load, number(0), number(1), op("SET_INDEX"), *read, value=True)
        self.check_program(number(1), op("NEW_ARRAY_LITERAL", "1", "bool"), number(0), op("GET_INDEX"), value=True)
        for invalid in (-1, 2):
            with self.subTest(invalid=invalid):
                self.check_program(number(invalid), op("NEW_ARRAY_LITERAL", "1", "bool"), failure=14)
                self.check_program(empty, number(invalid), append, failure=14)
                self.check_program(*start, load, number(0), number(invalid), op("SET_INDEX"), failure=14)
        for index in (-1, 1):
            self.check_program(*start, load, number(index), number(1), op("SET_INDEX"), failure=14)

    def test_dimension_text_order_and_character_intrinsics(self):
        for left, relation, right, expected in (
                ("A", "CMP_GE", "A", True), ("A", "CMP_LE", "Z", True),
                ("Z", "CMP_LT", "A", False), ("high", "CMP_GT", "Z", True),
                ("A", "CMP_LT", "nul", True), ("nul", "CMP_LE", "A", False),
                ("empty", "CMP_GE", "A", False)):
            with self.subTest(left=left, relation=relation, right=right):
                self.check_program(literal(left), literal(right), op(relation), value=expected)
        self.check_program(number(0), literal("A"), op("CMP_GE"), failure=16)
        self.check_program(literal("A"), literal("Z"), op("ADD"), failure=16)
        code = op("INTEROP_CALL", "runtime", "_char_code", "1", "i64")
        char = op("INTEROP_CALL", "runtime", "_char_from_code", "1", "text")
        self.check_program(literal("A"), code, number(32), op("ADD", "i32"), char, value="a")
        self.check_program(literal("empty"), code, value=0)
        self.check_program(literal("high"), code, value=255)
        self.check_program(number(256), char, value="\0")
        self.check_program(number(-1), char, code, value=255)
        self.check_program(number(2**31), char, failure=15)
        self.check_program(number(7), code, failure=15)
        self.check_program(literal("A"), op("INTEROP_CALL", "runtime", "_char_code", "1", "text"), failure=15)
        self.check_program(number(65), op("INTEROP_CALL", "runtime", "_char_from_code", "2", "text"), failure=15)

    def test_array_payloads_and_inferred_core_variants(self):
        array = (number(7), op("NEW_ARRAY_LITERAL", "1", "i64"))
        result = "nil::std::core::Result<array<i64>,text>"
        typed = (*array, op("NEW_VARIANT", "Result::Ok", "1", result, "array<i64>"))
        self.check_program(*typed, op("UNWRAP_VARIANT", "1", result, "array<i64>"), op("LEN"), value=1)
        self.check_program(*typed, op("UNWRAP_VARIANT", "1", result, "array<u8>"), failure=14)
        self.check_program(*array, op("NEW_VARIANT", "Result::Ok", "1", result, "array<i64"), failure=14)
        for tag in ("Result::Ok", "Result::Error", "Option::Some"):
            with self.subTest(tag=tag):
                self.check_program(number(7), op("NEW_VARIANT", tag, "1"), op("UNWRAP_VARIANT", "1"), value=7)
                self.check_program(op("NEW_VARIANT", tag, "0"), failure=14)
        none = op("NEW_VARIANT", "Option::None", "0")
        self.check_program(none, op("IS_VARIANT", "Option::None"), value=True)
        self.check_program(none, op("UNWRAP_VARIANT", "1"), failure=14)
        self.check_program(number(1), op("NEW_VARIANT", "Option::None", "1"), failure=14)
        self.check_program(number(1), op("NEW_VARIANT", "Custom::Thing", "1"), failure=14)

    def test_inferred_none_can_only_be_tested_as_an_option(self):
        none = op("NEW_VARIANT", "Option::None", "0")
        option = "nil::std::core::Option<i64>"
        self.check_program(none, op("IS_VARIANT", "Option::None", option, "void"), value=True)
        self.check_program(none, op("IS_VARIANT", "Option::Some", option, "i64"), value=False)
        self.check_program(none, op("IS_VARIANT", "Option::Some", option, "text"), failure=14)
        self.check_program(none, op("IS_VARIANT", "Option::None", "nil::std::core::Result<i64,text>", "void"),
                           failure=14)
        self.check_program(none, op("UNWRAP_VARIANT", "1", option, "i64"), failure=14)

    def test_inferred_some_binds_the_record_type_for_option_methods(self):
        # Matrix emits the two-operand constructor when choosing between
        # Option.Some holding a prior thread and Option.None.
        record = "nil::std::nildata::Value"
        option = f"nil::std::core::Option<{record}>"
        node = (op("NEW_STRUCT", record), literal("A"), op("SET_FIELD", "encoded"))
        some = (*node, op("NEW_VARIANT", "Option::Some", "1"))
        self.check_program(*some, op("IS_VARIANT", "Option::Some", option, record), value=True)
        self.check_program(*some, op("IS_VARIANT", "Option::None", option, "void"), value=False)
        self.check_program(*some, op("UNWRAP_VARIANT", "1", option, record), op("GET_FIELD", "encoded"), value="A")
        scalar = "nil::std::core::Option<i64>"
        for bad in (op("IS_VARIANT", "Option::None", scalar, "void"),
                    op("IS_VARIANT", "Option::Some", scalar, "i64"),
                    op("IS_VARIANT", "Option::Some", option, "i64"),
                    op("IS_VARIANT", "Option::None", option, record),
                    op("IS_VARIANT", "Result::Ok", option, record),
                    op("UNWRAP_VARIANT", "1", option, "i64"),
                    op("UNWRAP_VARIANT", "1", scalar, record),
                    op("UNWRAP_VARIANT", "1", scalar, "i64"),
                    op("UNWRAP_VARIANT", "1", "", record),
                    op("UNWRAP_VARIANT", "1", f"nil::std::core::Result<{record},text>", record)):
            with self.subTest(operand=bad):
                self.check_program(*some, bad, failure=14)
        for tag in ("Result::Ok", "Result::Error"):
            result = (*node, op("NEW_VARIANT", tag, "1"))
            self.check_program(*result, op("IS_VARIANT", "Option::Some", option, record), failure=14)
            self.check_program(*result, op("IS_VARIANT", "Option::None", option, "void"), failure=14)
            self.check_program(*result, op("UNWRAP_VARIANT", "1", option, record), failure=14)

    def test_index_read_and_write_both_validate_type_and_bounds(self):
        array = (number(7), op("NEW_ARRAY_LITERAL", "1", "i64"))
        self.check_program(*array, number(0), op("GET_INDEX"), value=7)
        for invalid in (number(-1), number(1), number(2**63 - 1), literal("A")):
            with self.subTest(index=invalid):
                self.check_program(*array, invalid, op("GET_INDEX"), failure=14)
                self.check_program(*array, invalid, number(9), op("SET_INDEX"), failure=14)
        self.check_program(*array, number(0), literal("A"), op("SET_INDEX"), failure=14)
        self.check_program(*array, op("GET_INDEX"), failure=16)
        self.check_program(*array, number(0), op("SET_INDEX"), failure=16)

    def test_hex_integers_and_unsigned_widths_in_global_initializers(self):
        for spelling, value in (("0xFEeD", 65261), ("+0XAB", 171), ("-0x8000000000000000", -2**63),
                                ("0x7fffffffffffffff", 2**63-1)):
            self.check_program(number(spelling), value=value)
        for spelling in ("0x", "-0x", "0xa!", "0x1.0", "0x8000000000000000", "-0x8000000000000001"):
            self.check_program(number(spelling), failure=14)
        for kind, expected in (("u32", 2**32 - 1), ("u64", -1)):
            self.check_program(number(-1), op("CAST", kind), op("CAST", kind), value=expected)
            self.check_program(literal("A"), op("CAST", kind), failure=14)

    def test_typed_array_and_record_globals_match_both_storage_operands(self):
        for kind, item, expected in (("i64", number(7), 7), ("text", literal("A"), "A")):
            array = f"array<{kind}>"
            build = (item, op("NEW_ARRAY_LITERAL", "1", kind))
            save = op("STORE_GLOBAL", "xs", array)
            self.check_program(*build, save, op("LOAD_GLOBAL", "xs", array), number(0), op("GET_INDEX"),
                               value=expected)
            self.check_program(*build, op("STORE_GLOBAL", "xs", "array<bool>"), failure=14)
            self.check_program(*build, save, op("LOAD_GLOBAL", "xs", "array<bool>"), failure=14)
        box = (op("NEW_STRUCT", "Box"), number(5), op("SET_FIELD", "n"))
        self.check_program(*box, op("STORE_GLOBAL", "box", "Box"), op("LOAD_GLOBAL", "box", "Box"),
                           op("GET_FIELD", "n"), value=5)
        self.check_program(*box, op("STORE_GLOBAL", "box", "Other"), failure=14)
        self.check_program(number(2**31), op("STORE_GLOBAL", "n", "i32"), failure=14)

    def test_split_sdk_typed_text_to_bytes(self):
        convert = op("INTEROP_CALL", "intrinsic", "text.to_bytes", "1", "array<u8>")
        self.check_program(literal("high"), convert, number(0), op("GET_INDEX"), value=255)
        self.check_program(number(1), convert, failure=15)
        self.check_program(literal("nul"), op("INTEROP_CALL", "intrinsic", "text.to_bytes", "1", "text"),
                           failure=15)

    def test_byte_arrays_preserve_raw_text_and_aliases(self):
        to_bytes = op("INTEROP_CALL", "intrinsic", "text.to_bytes", "1", "i64")
        from_bytes = op("INTEROP_CALL", "intrinsic", "text.from_bytes", "1", "i64")
        new = op("INTEROP_CALL", "intrinsic", "array.new_u8", "2", "array<u8>", "u8")
        for key in ("empty", "nul", "utf8", "high"):
            with self.subTest(key=key):
                self.check_program(literal(key), to_bytes, from_bytes, literal(key), op("CMP_EQ"), value=True)
        self.check_program(literal("utf8"), to_bytes, op("LEN"), value=5)
        self.check_program(literal("high"), to_bytes, number(0), op("GET_INDEX"), value=255)
        fill = (number(3), number(65), new, op("STORE_LOCAL", "a"), op("LOAD_LOCAL", "a"))
        self.check_program(*fill, number(1), number(0), op("SET_INDEX"), op("LOAD_LOCAL", "a"),
                           from_bytes, value="A\0A")
        for invalid in (-1, 256):
            with self.subTest(invalid=invalid):
                self.check_program(*fill, number(0), number(invalid), op("SET_INDEX"), failure=14)
                self.check_program(number(1), number(invalid), new, failure=15)
                self.check_program(number(invalid), op("CAST", "u8"), failure=14)
        for size in (-1, 8193):
            self.check_program(number(size), number(0), new, failure=15)
        self.check_program(number(1), op("NEW_ARRAY_LITERAL", "1", "i64"), from_bytes, failure=15)
        self.check_program(number(1), to_bytes, failure=15)
        self.check_program(number(3), number(42), op("INTEROP_CALL", "intrinsic", "array.new_u8",
                                                    "2", "array<u8>", "i64"), failure=15)

    def test_signed_multiplication_for_renderer_http_dates(self):
        for left, right, expected in ((-1, 0, 0), (2**40, -129, -129 * 2**40), (-2**62, 2, -2**63)):
            self.check_program(number(left), number(right), op("MUL", "i64"), value=expected)
        for left, right in ((-2**63, -1), (2**62, 2), (-2**62, 3)):
            self.check_program(number(left), number(right), op("MUL", "i64"), failure=16)
        self.check_program(number(1), op("CAST", "bool"), number(2), op("MUL", "i64"), failure=16)
        self.check_program(number(3), number(5), op("MUL", "u64"), failure=16)

    def test_checked_integer_operations(self):
        self.check_program(number(2**48 + 3), number(2**48 + 1), op("BIT_AND", "i64"), value=2**48 + 1)
        self.check_program(number(-1), number(-2**63), op("BIT_AND", "i64"), value=-2**63)
        self.check_program(number(1), op("CAST", "bool"), number(1), op("BIT_AND", "i64"), failure=16)
        self.check_program(number(1), number(1), op("CAST", "bool"), op("BIT_AND", "i64"), failure=16)
        self.check_program(number(1), number(1), op("BIT_AND", "u64"), failure=16)
        self.check_program(number(1), number(1), op("BIT_AND"), failure=16)
        self.check_program(number(2**40), number(4), op("DIV", "i64"), value=2**38)
        self.check_program(number(-2**40), number(3), op("MOD", "i64"), value=-1)
        for operator in ("DIV", "MOD"):
            self.check_program(number(-2**63), number(-1), op(operator, "i64"), failure=16)
            self.check_program(number(1), number(0), op(operator, "i64"), failure=16)
        for left, operator, right, expected in (
                (-7, "DIV", 2, -3), (-7, "MOD", 2, -1), (46340, "MUL", 46340, 2147395600),
                (0xA5, "BIT_AND", 0x0F, 5), (0x50, "BIT_OR", 3, 0x53),
                (1, "SHL", 30, 1 << 30), (0x7FFFFFFF, "SHR", 30, 1), (0, "SHL", 31, 0)):
            with self.subTest(left=left, operator=operator, right=right):
                self.check_program(number(left), number(right), op(operator, "i32"), value=expected)
        for left, operator, right in (
                (2**31-1, "ADD", 1), (-2**31, "SUB", 1), (46341, "MUL", 46341),
                (2**31, "BIT_AND", 1), (1, "BIT_OR", 2**31), (-2**31, "DIV", -1),
                (-2**31, "MOD", -1), (7, "DIV", 0), (7, "MOD", 0), (1, "SHL", 31),
                (1, "SHL", -1), (0, "SHR", 32), (-1, "SHR", 1), (-1, "SHL", 0)):
            with self.subTest(left=left, operator=operator, right=right):
                self.check_program(number(left), number(right), op(operator, "i32"), failure=16)

    def test_global_storage_and_shared_instruction_space(self):
        for name, calls in (("globals", 2), ("wide", 301)):
            with self.subTest(name=name):
                result = self.invoke(name)
                self.assertEqual(result.returncode, 0, result.stderr)
                event = json.loads(result.stdout)
                self.assertEqual((event["value"], event["calls"]), (2, calls))

    def test_argument_framing_and_allowed_intrinsics(self):
        for name, args, expected in (("echo", ("",), 'x"\n'), ("echo", ("a b",), 'x"\na b'),
                                     ("byte", ("abc",), 98), ("enabled", (), True)):
            with self.subTest(name=name, args=args):
                result = self.invoke(name, *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["value"], expected)

    def test_aggregate_and_result_values(self):
        for name, args, expected in (("boxed", (), 42), ("array", (), 42),
                                     ("grow", (), 41), ("nested", (), True),
                                     ("replace", (), 82), ("min_text", (), "-9223372036854775808"),
                                     ("is_error", ("-9223372036854775808",), False),
                                     ("is_error", ("9223372036854775808",), True)):
            with self.subTest(name=name, args=args):
                result = self.invoke(name, *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["value"], expected)

    def test_lexical_paths_and_data_replies(self):
        for name, args, expected in (
            ("absolute", (r"/root//dir\file",), "/root/dir/file"),
            ("absolute", (r"/root//dir\..\.",), "/root/dir/../."),
            ("normalize", ("/home/Desktop/exec-nil-framework/sdk/nilcompiler",),
             "/home/Desktop/exec-nil-framework/sdk/nilcompiler"),
            ("normalize", (r"\home/./Desktop//../sdk\bin",), "/home/sdk/bin"),
            ("normalize", ("/a/b/..",), "/a/"),
            ("normalize", ("/a/.",), "/a/"),
            ("normalize", ("/.config/..x/.../x//",), "/.config/..x/.../x/"),
            ("normalize", ("/../../x",), "/x"),
            ("normalize", ("//../../",), "/"),
            ("normalize", ("/",), "/"),
            ("data", ("from_json", ' { "b": true, "a": [1, null] } ', ""), '{"a":[1,null],"b":true}'),
            ("data", ("string", "", 'a"b'), json.dumps('a"b')),
            ("first", ("array_items", '[ {"b":2, "a":1}, "unused" ]', ""), '{"a":1,"b":2}'),
        ):
            with self.subTest(args=args):
                result = self.invoke(name, *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["value"], expected)
        for name, args in (
            ("absolute", ("relative",)),
            ("normalize", ("relative/dir",)),
            ("normalize", ("",)),
            ("data", ("from_json", '{"a":1,"a":2}', "")),
            ("data", ("from_json", "[[[[[[[0]]]]]]]", "")),
            ("first", ("array_items", "[1,2,]", "")),
            ("data", ("unsupported", "", "")),
        ):
            with self.subTest(args=args):
                result = self.invoke(name, *args)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("guest status 15", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_pattern_errors_are_returned_as_text(self):
        for source, expected in ((r"^(?<id>\d{1,3})$", ""),
                                 ("[z-a]", "pattern byte 4: descending character-class range"),
                                 ("a{1001}", "pattern limit exceeded: repetition count")):
            with self.subTest(source=source):
                result = self.invoke("validate", source)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["value"], expected)

    def test_require_true_does_not_publish_a_value(self):
        for instance, status in (("test", 0), ("", 1)):
            with self.subTest(instance=instance):
                result = self.invoke("enabled", role="desktop", instance=instance, require_true=True)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(result.stdout, "")

    def test_guest_failures_publish_no_result(self):
        cases = {
            12: ("recurse", "too_long", "missing", "echo", "bad_call"),
            13: ("underflow", "bad_jump", "bad_void", "bad_count"),
            14: ("overflow", "bad_number", "bad_fraction", "unknown_global", "mistyped_global",
                 "bad_cast", "top_void", "negative_index", "past_end", "bad_push", "empty_unwrap",
                 "bad_replace"),
            15: ("file", "forbidden", "bad_arity"),
            16: ("unsupported",),
            17: ("loop",),
        }
        for status, names in cases.items():
            for name in names:
                with self.subTest(name=name):
                    result = self.invoke(name)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(f"guest status {status}", result.stderr)
                    if name == "file":
                        self.assertIn("at file line 3, INTEROP_CALL file.read, 2 steps, 1 calls", result.stderr)
                        self.assertNotIn("PATH", result.stderr)
                    self.assertEqual(result.stdout, "")
