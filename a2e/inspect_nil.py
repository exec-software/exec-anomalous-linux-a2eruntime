# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Bounded, non-executing inventory of binary NIL v3/v4 executables.

Wire reference: exec-antimatter-next deps/nil at bbf824db5be9ffd44019b76d8ca764a6747ae79a,
nilcompiler/src/{nil_contract.hpp,nil_loader.cpp} (parse_structured_binary_nil).
This checks framing, record shapes and encoded calls. It cannot determine reachability,
type safety or authority. No program, compiler, provider or dynamic library is loaded.
"""

from collections import Counter
from hashlib import sha256
from struct import Struct

MAX_EDITION_BYTES = 64 * 1024 * 1024
_MAX_STRING = 16 * 1024 * 1024
_MAX_NAME = 4096
_MAX_FUNCTIONS = 100_000
_MAX_MEMBERS = 65_536
_MAX_INSTRUCTIONS = 1_000_000
_MAX_TARGETS = 16_384
_HEADER = Struct("<4sIII")
_ENTRY = Struct("<IQQ")
_WORD = Struct("<I")


class InspectionError(ValueError):
    """The edition is malformed, unsupported or outside the inspection budget."""


class _Reader:
    def __init__(self, data, number, start, size):
        self.data = data
        self.number = number
        self.pos = start
        self.end = start + size

    def fail(self, message):
        raise InspectionError(f"NIL section {self.number} at byte {self.pos}: {message}")

    def u32(self):
        if self.pos + 4 > self.end:
            self.fail("truncated u32")
        value = _WORD.unpack_from(self.data, self.pos)[0]
        self.pos += 4
        return value

    def count(self, limit=_MAX_MEMBERS):
        value = self.u32()
        if value > limit:
            self.fail(f"count {value} exceeds {limit}")
        return value

    def raw(self, limit=_MAX_STRING):
        length = self.u32()
        start = self.pos
        if length > limit or length > self.end - start:
            self.fail("invalid string length")
        self.pos += length
        return self.data[start:self.pos]

    def text(self, empty=False, limit=_MAX_NAME):
        value = self.raw(limit)
        if (not empty and not value) or b"\0" in value:
            self.fail("invalid metadata string")
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            self.fail("invalid UTF-8 in metadata")

    def annotations(self):
        count = self.count()
        for _ in range(count):
            if not self.text(limit=_MAX_STRING).startswith("@"):
                self.fail("invalid annotation")
        return count

    def finish(self):
        if self.pos != self.end:
            self.fail("trailing section bytes")


def _sections(data):
    if not isinstance(data, bytes) or not _HEADER.size <= len(data) <= MAX_EDITION_BYTES:
        raise InspectionError("expected an immutable binary NIL edition of 16 bytes to 64 MiB")
    magic, version, flags, count = _HEADER.unpack_from(data)
    if magic != b"NIL\0" or version not in (3, 4) or flags not in (0, 2):
        raise InspectionError("expected executable NIL v3/v4 with flags 0 or 2")
    required = {1, 2, 3, 4, 5} if version == 3 else {1, 2, 3, 4, 5, 7}
    end = _HEADER.size + count * _ENTRY.size
    if count != len(required) or end > len(data):
        raise InspectionError("incorrect or incomplete section table")
    sections = {}
    for number, start, size in _ENTRY.iter_unpack(data[_HEADER.size:end]):
        if number not in required or number in sections:
            raise InspectionError(f"unexpected or repeated NIL section {number}")
        if not size or start + size > len(data):
            raise InspectionError(f"invalid extent for NIL section {number}")
        sections[number] = _Reader(data, number, start, size)
    for section in sorted(sections.values(), key=lambda item: item.pos):
        if section.pos != end:
            section.fail("gap or overlap in section coverage")
        end = section.end
    if end != len(data):
        raise InspectionError("unclaimed bytes after NIL sections")
    return version, flags, sections


def _types(section, annotated):
    total = 0
    counts = {}
    for kind in ("structs", "enums"):
        counts[kind] = section.count(_MAX_FUNCTIONS)
        for _ in range(counts[kind]):
            section.text()
            members = section.count()
            total += members
            for _ in range(members):
                section.text()
                section.text(empty=kind == "enums")
            if annotated:
                total += section.annotations()
            if total > _MAX_INSTRUCTIONS:
                section.fail("type member limit exceeded")
    section.finish()
    return counts


def _classes(section, annotated):
    count = section.count(_MAX_FUNCTIONS)
    if not count:
        section.fail("v4 requires at least one class")
    total = 0
    for _ in range(count):
        section.text()
        if section.u32() > 1:
            section.fail("unknown class flags")
        if annotated:
            section.annotations()
        for _ in range(section.count()):
            section.text()
        methods = section.count()
        total += methods
        if total > _MAX_INSTRUCTIONS:
            section.fail("class method limit exceeded")
        for _ in range(methods):
            section.text()  # name
            section.text(empty=True)  # implementation
            section.text()  # receiver
            section.text()  # result type
            if section.u32() > 3:
                section.fail("unknown method flags")
            for _ in range(section.count()):
                section.text()
    section.finish()
    return count


# The SDK's opcode_argument_range, with the non-contiguous variant shapes
# required by validate_instruction. An unknown opcode cannot be treated as pure.
_ARITIES = {
    opcode: arities
    for arities, names in (
        ((0,), """POP NOP OWN_ENTER OWN_LEAVE CMP_EQ CMP_NE CMP_LT CMP_LE CMP_GT CMP_GE NOT
            FREE READ_PTR WRITE_PTR GET_INDEX SET_INDEX LEN STR_CONCAT STRLEN MATH_SIN MATH_COS
            MATH_TAN MATH_ASIN MATH_ACOS MATH_ATAN MATH_ATAN2 MATH_SQRT MATH_POW MATH_EXP
            MATH_LOG MATH_LOG10 MATH_ABS MATH_FLOOR MATH_CEIL MATH_ROUND MATH_TRUNC MATH_CBRT
            MATH_MIN MATH_MAX CONSOLE_WRITE CONSOLE_WRITELN TIME_NOW TIME_SLEEP PTR_ADD PTR_SUB"""),
        ((1,), """PUSH_CONST_STR PUSH_CONST PUSH_FN_PTR LOAD_LOCAL STORE_LOCAL REF_LOCAL OWN_BIND
            OWN_MOVE OWN_ALLOC JMP_IF_NOT JMP JMP_IF LABEL NEW_STRUCT GET_FIELD SET_FIELD SET_FIELD_PTR
            FAULT_LEAVE FAULT_RAISE FAULT_SAVE FAULT_DROP FAULT_RESUME FAULT_RETHROW CLASS_UPCAST
            BOX_ANY UNBOX_ANY IS_ANY_TYPE CAST"""),
        ((2,), "CALL FAULT_ENTER FAULT_MATCH FAULT_BIND"),
        ((3,), "CALL_METHOD PARALLEL_MAP"),
        ((4,), "INLINE_ASM"),
        ((0, 1), "ALLOC NEW_ARRAY TO_STRING ADD SUB MUL DIV MOD NEG BIT_AND BIT_OR BIT_XOR SHL SHR RET"),
        ((1, 2), "LOAD_GLOBAL STORE_GLOBAL NEW_ARRAY_LITERAL"),
        ((1, 3), "IS_VARIANT"),
        ((2, 4), "NEW_VARIANT"),
        ((0, 1, 3), "UNWRAP_VARIANT"),
        ((3, 4, 5), "INTEROP_CALL"),
    )
    for opcode in names.split()
}
_COUNT_POSITION = {
    "CALL": 1, "NEW_VARIANT": 1, "CALL_METHOD": 2, "INTEROP_CALL": 2,
    "NEW_ARRAY_LITERAL": 0, "NEW_ARRAY": 0, "UNWRAP_VARIANT": 0,
}


def _check_count(section, value, limit):
    # Reject huge numerals before invoking Python's decimal conversion.
    if not (1 <= len(value) <= 7 and value.isascii() and value.isdigit() and int(value) <= limit):
        section.fail("invalid instruction count operand")


def _check_type(section, spelling):
    # Function-type arrows are not generic delimiters.
    pairs = {")": "(", "]": "[", ">": "<"}
    stack = []
    for position, char in enumerate(spelling):
        if char in "(<[":
            stack.append(char)
        elif char == ">" and position and spelling[position - 1] == "-":
            continue
        elif char in pairs and (not stack or stack.pop() != pairs[char]):
            section.fail("unbalanced type delimiters")
    if stack:
        section.fail("unbalanced type delimiters")


def _signature(section):
    parameters = set()
    for _ in range(section.count()):
        name, _, spelling = section.text().partition(":")
        name = name.strip()
        if not name.isascii() or not name.isidentifier() or name in parameters:
            section.fail("invalid or duplicate parameter name")
        parameters.add(name)
        if "".join(spelling.split()).lower() in ("", "void"):
            section.fail("missing or void parameter type")
        _check_type(section, spelling)
    if section.count():
        section.fail("unresolved generic parameters")
    _check_type(section, section.text(empty=True))  # legacy untyped return


def _functions(section):
    names = set()
    opcodes, calls, targets = Counter(), Counter(), Counter()
    instructions = annotations = 0
    count = section.count(_MAX_FUNCTIONS)
    for _ in range(count):
        name = section.text()
        if name in names:
            section.fail("duplicate function name")
        names.add(name)
        _signature(section)
        if section.u32() > 3 or section.u32() > 0x7FFF_FFFF:
            section.fail("invalid function flags or line")
        annotations += section.annotations()
        length = section.count(_MAX_INSTRUCTIONS - instructions)
        instructions += length
        for _ in range(length):
            opcode = section.text(limit=64)
            arity = section.u32()
            if arity not in _ARITIES.get(opcode, ()):
                section.fail("unknown opcode or invalid operand count")
            args = [section.text(empty=True) for _ in range(arity)]
            if section.u32() > 0x7FFF_FFFF:
                section.fail("invalid instruction line")
            opcodes[opcode] += 1
            if opcode in _COUNT_POSITION and args:
                limit = _MAX_INSTRUCTIONS if opcode.startswith("NEW_ARRAY") else _MAX_MEMBERS
                _check_count(section, args[_COUNT_POSITION[opcode]], limit)
            if opcode == "INTEROP_CALL":
                namespace, target = args[:2]
                if not namespace or not target or not namespace.isprintable() or not target.isprintable():
                    section.fail("invalid interop target")
                targets[namespace, target] += 1
                if len(targets) > _MAX_TARGETS:
                    section.fail("too many distinct interop targets")
            elif opcode == "CALL":
                if not args[0] or not args[0].isprintable():
                    section.fail("invalid call target")
                calls[args[0]] += 1
                if len(calls) > _MAX_FUNCTIONS:
                    section.fail("too many distinct call targets")
    section.finish()

    # Group by the first component only within the SDK's intrinsic namespace.
    # Report literal targets too, including unfamiliar ones, without granting them.
    families = Counter()
    for (namespace, target), sites in targets.items():
        family = "intrinsic." + target.partition(".")[0] if namespace == "intrinsic" else namespace
        families[family] += sites
    return {
        "functions": count,
        "function_annotations": annotations,
        "encoded_instructions": instructions,
        "opcodes": dict(sorted(opcodes.items())),
        "external_calls": {name: calls[name] for name in sorted(calls.keys() - names)},
        "direct_interop_sites": sum(targets.values()),
        "unique_direct_interop_targets": len(targets),
        "interop_targets": [
            {"namespace": ns, "target": target, "sites": sites}
            for (ns, target), sites in sorted(targets.items())
        ],
        "service_families": dict(sorted(families.items())),
    }


def inspect_edition(data: bytes) -> dict:
    """Inspect all encoded functions, including dead code, or raise InspectionError.

    service_families counts INTEROP_CALL sites, independent of direct external
    CALL sites and dedicated opcodes. None of these counts is a grant request.
    """
    version, flags, sections = _sections(data)
    annotated = bool(flags & 2)
    types = _types(sections[1], annotated)
    classes = _classes(sections[7], annotated) if version == 4 else 0
    functions = _functions(sections[2])
    constants = sections[3]
    strings = constants.count(_MAX_INSTRUCTIONS)
    for _ in range(strings):
        constants.text()
        constants.raw()  # Arbitrary payload bytes, never instructions.
    constants.finish()
    if sections[4].u32():
        sections[4].fail("unexpected symbol records")
    sections[4].finish()
    module = sections[5]
    name = module.text()
    for _ in range(module.count(_MAX_FUNCTIONS)):
        module.text()
    module.finish()
    return {
        "sha256": sha256(data).hexdigest(),
        "size_bytes": len(data),
        "version": version,
        "flags": flags,
        "section_count": len(sections),
        "module": name,
        "classes": classes,
        "string_constants": strings,
        **types,
        **functions,
    }
