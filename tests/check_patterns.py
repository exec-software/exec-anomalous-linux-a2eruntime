#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Compare A2E pattern validation and the binary search adapter to the SDK engine."""

import argparse
import ctypes
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from a2e.inspect_nil import _sections, _signature


# Both engines receive the same explicit byte length, including embedded NULs.
# One reused buffer also tests recovery after syntax and budget failures.
BRIDGE = r"""
#include "pattern_engine.hpp"
#include <iostream>
extern "C" {
#include "nil_pattern.h"

int compare(const char *s, uint32_t n) {
    alignas(16) static uint8_t scratch[NIL_PATTERN_SCRATCH];
    const auto expected = ny::patterns::validate(std::string_view(s, n));
    Span error{};
    if (!nil_pattern_validate({reinterpret_cast<const uint8_t *>(s), n}, scratch, &error))
        return -1;
    const std::string_view actual(error.n ? reinterpret_cast<const char *>(error.p) : "", error.n);
    if (expected != actual) {
        std::cerr << "SDK [" << expected << "], A2E [" << actual << "]\n";
        return -1;
    }
    return expected.empty() ? 1 : 0;
}

// Compare the direct SDK result to independently specified test vectors.
// Do not use the adapter's wire framing to interpret this reference.
bool check_search(const char *pattern, size_t pn, const char *input, size_t n,
                  int64_t start, bool full, const int64_t *words, size_t count) {
    const auto found = ny::patterns::search({pattern, pn}, {input, n}, start, full);
    if (count != 1 + 2 * found.spans.size() || words[0] != static_cast<int64_t>(found.code))
        return false;
    for (size_t i = 0; i < found.spans.size(); ++i)
        if (found.spans[i].first != words[1 + 2*i] || found.spans[i].second != words[2 + 2*i])
            return false;
    return true;
}
}
"""


def build(sdk, tmp):
    cache = (sdk / "CMakeCache.txt").read_text().splitlines()
    home = next(line.partition("=")[2] for line in cache if line.startswith("CMAKE_HOME_DIRECTORY:"))
    compiler = Path(home) / "nilcompiler/src"
    native = ROOT / "native"
    subprocess.run(["cc", "-std=c11", "-O2", "-fPIC", "-ffreestanding", "-fno-builtin",
                    "-c", native / "nil_pattern.c", "-o", "pattern.o"], cwd=tmp, check=True)
    subprocess.run(["c++", "-std=c++17", "-O2", "-shared", "-fPIC", "-I", native, "-I", compiler,
                    compiler / "pattern_engine.cpp", "pattern.o", "-x", "c++", "-", "-o", "check.so"],
                   input=BRIDGE, text=True, cwd=tmp, check=True)
    library = ctypes.CDLL(str(tmp / "check.so"))
    compare = library.compare
    compare.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
    compare.restype = ctypes.c_int
    search = library.check_search
    search.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_int64, ctypes.c_bool, ctypes.POINTER(ctypes.c_int64), ctypes.c_size_t]
    search.restype = ctypes.c_bool
    adapter = tmp / "probe-pattern"
    subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-O2", "-I", compiler,
                    native / "probe_pattern.cpp", compiler / "pattern_engine.cpp",
                    "-Wl,-z,relro,-z,now,-z,noexecstack", "-o", adapter], cwd=tmp, check=True)
    return compare, search, adapter


def global_patterns(path):
    """Fold only the literal text fed to compile_pattern in __globals_init__."""
    sections = _sections(path.read_bytes())[2]
    strings = sections[3]
    pool = {strings.text(): strings.raw() for _ in range(strings.count(1_000_000))}
    code = sections[2]
    for _ in range(code.count(100_000)):
        name = code.text()
        _signature(code)
        code.u32()  # flags
        code.u32()  # source line
        code.annotations()
        values, stack, patterns = {}, [], []
        for _ in range(code.count(1_000_000)):
            op = code.text()
            args = [code.text(empty=True) for _ in range(code.count(5))]
            code.u32()
            if name != "__globals_init__":
                continue
            if op == "PUSH_CONST_STR":
                stack.append(pool[args[0]])
            elif op == "STORE_GLOBAL" and stack:
                values[args[0]] = stack[-1]
                stack.clear()
            elif op == "LOAD_GLOBAL" and args[0] in values:
                stack.append(values[args[0]])
            elif op == "STR_CONCAT" and len(stack) >= 2:
                stack[-2:] = [stack[-2] + stack[-1]]
            elif op == "CALL" and args == ["nil__std__text__trim", "1"] and stack:
                stack[-1] = stack[-1].strip()
            elif op == "CALL" and args == ["nil__std__text__replace", "3"] and len(stack) >= 3:
                stack[-3:] = [stack[-3].replace(stack[-2], stack[-1])]
            elif op == "CALL" and args == ["nil__std__text__compile_pattern", "1"]:
                if len(stack) != 1:
                    raise AssertionError(f"{path}: unresolved pattern literal")
                patterns.append(stack.pop())
            else:
                stack.clear()
        if name == "__globals_init__" and patterns:
            return patterns
    raise AssertionError(f"{path}: missing global pattern literals")


def corpus():
    yield from (
        b"", b"abc", b"^$", b"a|", b"(^|x)+?", rb"(?<id>\w+)=(?:\d+|none)",
        b"(?=ab)(?!c)a", b"[A-Za-z0-9_-]{22}", b"[a-z-]", b"[z-a]", rb"[a-\s]",
        b"[", b"[]", b"[[:alpha:]]", b"^*", b"a**", b"x?+", b"a{2,1}", b"b{,3}",
        b"a{0,1000}", b"a{1001}", b"(?<id>a)(?<id>b)", b"(?<=a)b", b"(?<!a)",
        b"(?i:x)", b"(?<1bad>a)", b"(", b")", b"a\0b", b"\xff", rb"\x00", rb"\xFF",
        b"(a{1000}){1000}", b"(?:(?:){1000}){1000}", b"(a*){300}", b"(?<fresh>a)",
    )
    for byte in range(128):
        yield b"\\" + bytes([byte])
    for n in (32, 33):
        yield b"(" * n + b"a" + b")" * n
    for n in (64, 65):
        yield b"()" * n
        yield b"(?<" + b"x" * n + b">a)"
    for n in (4095, 4096, 4097):
        yield b"a" * n
    yield b"(?<fresh>a)"


def check_search(search, adapter):
    # Adapted from the pinned SDK's tests/pattern_engine_tests.cpp. Each
    # tuple is (pattern, input, byte start, full match, status and spans).
    utf8 = "é".encode()
    named = b"(?<word>[A-Za-z]+)([0-9]+)?"
    cases = (
        (b"", b"", 0, False, (1, 0, 0)),
        (b"", b"abc", 3, False, (1, 3, 0)),
        (b"bc", b"abcabc", 2, False, (1, 4, 2)),
        (b"bc", b"abcabc", 5, False, (0,)),
        (b"a|ab", b"ab", 0, False, (1, 0, 1)),
        (b"a|ab", b"ab", 0, True, (1, 0, 2)),
        (b"abc", b"xabc", 0, True, (0,)),
        (b".", utf8, 0, False, (1, 0, 1)),
        (b".", utf8, 0, True, (0,)),
        (b"..", utf8, 0, True, (1, 0, 2)),
        (utf8, utf8 + utf8, 1, False, (1, 2, 2)),
        (rb"\xFF", b"\xff", 0, False, (1, 0, 1)),
        (named, b"hello42", 0, True, (1, 0, 7, 0, 5, 5, 2)),
        (named, b"hello", 0, True, (1, 0, 5, 0, 5, -1, -1)),
        (b"()(a?)", b"", 0, False, (1, 0, 0, 0, 0, 0, 0)),
        (b"(?=(ab|a))a", b"ab", 0, False, (1, 0, 1, 0, 2)),
        (b"(a(b)?)+", b"aba", 0, True, (1, 0, 3, 2, 1, 1, 1)),
        (b"[z-a]", b"abc", 0, False, (2,)),
        (b"a\0b", b"abc", 0, False, (2,)),
        (b"a", b"a", -1, False, (3,)),
        (b"a", b"a", 2**63 - 1, False, (3,)),
        (b"a", b"ba", 1, True, (3,)),
        (b"a{1001}", b"", 0, False, (4,)),
        (b"(a{1000}){1000}", b"", 0, False, (4,)),
        (b"^(a+)+$", b"a" * 28 + b"!", 0, False, (4,)),
        (b".", b"a\0b", 0, False, (5,)),
        (b".", b"a" * 1023, 1022, False, (1, 1022, 1)),
        # The SDK permits more groups than the 1024-byte reply can hold.
        *((b"()" * n, b"", 0, True, (1, 0, 0) + (0, 0) * n) for n in (62, 63, 64)),
        (b"()" * 65, b"", 0, True, (4,)),
        (b"(?<fresh>a)", b"a", 0, False, (1, 0, 1, 0, 1)),
    )
    header = struct.Struct("<4q")

    def exchange(request, code, reply, label):
        run = subprocess.run([adapter], input=request, capture_output=True, timeout=10)
        if (run.returncode, run.stdout, run.stderr) != (code, reply, b""):
            raise AssertionError(f"{label}: expected exit {code}, reply {reply!r}, "
                                 f"got {run.returncode}, {run.stdout!r}, stderr {run.stderr!r}")

    matches = overflows = 0
    for pattern, data, start, full, expected in cases:
        label = f"search {pattern!r} on {data[:50]!r} at {start} full={full}"
        words = (ctypes.c_int64 * len(expected))(*expected)
        if not search(pattern, len(pattern), data, len(data), start, full, words, len(words)):
            raise AssertionError(f"{label}: SDK differed from expected {expected}")
        request = header.pack(len(pattern), len(data), start, full) + pattern + data
        reply = struct.pack(f"<{len(expected)}q", *expected)
        if len(reply) <= 1024:
            exchange(request, 0, reply, label)
            matches += 1
        else:
            exchange(request, 3, b"", label)
            overflows += 1

    invalid = (
        bytes(header.size - 1), header.pack(1, 1, 0, 0) + b"a", header.pack(0, 0, 0, 0) + b"x",
        header.pack(-1, 0, 0, 0), header.pack(0, -1, 0, 0), header.pack(0, 0, 0, 2),
        header.pack(1, 1024, 0, 0) + b"." + b"a" * 1024,
    )
    for i, request in enumerate(invalid):
        exchange(request, 2, b"", f"malformed request {i}")
    print(f"Matched {matches} search replies against SDK vectors and the direct API. "
          f"Refused {overflows} oversized replies and {len(invalid)} malformed requests.")


def check(sdk, linux, tmp):
    compare, search, adapter = build(sdk, tmp)
    for role in ("server", "desktop"):
        patterns = global_patterns(linux / "share/antimatter" / f"{role}.nil")
        for i, pattern in enumerate(patterns):
            if compare(pattern, len(pattern)) != 1:
                raise AssertionError(f"{role} global pattern {i} did not validate identically")
        print(f"{role}: {len(patterns)} global patterns validated in both engines")
    accepted = rejected = 0
    for pattern in corpus():
        result = compare(pattern, len(pattern))
        if result < 0:
            raise AssertionError(f"validator mismatch on {len(pattern)} bytes: {pattern[:80]!r}")
        accepted += result
        rejected += 1 - result
    print(f"Matched {accepted} valid patterns and {rejected} exact SDK diagnostics")
    check_search(search, adapter)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True, help="NIL SDK CMake build directory")
    parser.add_argument("--linux", type=Path, required=True, help="Linux application directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="a2e-patterns-") as tmp:
        check(args.sdk.resolve(strict=True), args.linux.resolve(strict=True), Path(tmp).resolve())
