#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Compare signed guest calls to the same unmodified NIL programs in the Linux SDK VM."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


REVISION = "antimatter__workspace__valid_revision"
FIELD = "antimatter__workspace__json_field"
ADDRESS = "antimatter__about_host__trusted_desktop_address"
TITLE = "antimatter__desktop__main_window_title"
VALIDATE = "nil__std__text___pattern_validate"
# Validation returns empty text on success and the full diagnostic otherwise.
# Use both actual editions and exercise byte offsets, syntax and resource limits.
PATTERNS = [
    (VALIDATE, "[A-Za-z0-9_-]{22}"),
    (VALIDATE, r"^(?<key>[a-z]+)=(?:\d{1,3}|none)$"),
    (VALIDATE, "(?=abc)ab.*?"),
    (VALIDATE, "[z-a]"),
    (VALIDATE, "(?<=a)b"),
    (VALIDATE, "(?<id>a)(?<id>b)"),
    (VALIDATE, "(unclosed"),
    (VALIDATE, "a{1001}"),
]
EXAMPLE_REVISION = "0123456789abcdef" * 4
# The relay discovers the compiler with rooted paths. Preserve the SDK's
# treatment of trailing separators and parents at the virtual root.
ROOTED_PATHS = (
    "/home/Desktop/exec-nil-framework/sdk/nilcompiler", r"\home/./Desktop//../sdk\bin",
    "/a/b/..", "/a/.", "/.config/..x/.../x//", "/../../x", "//../../", "/", "//",
    "///a//b", "/a/./b//c/../", "/h//.///../..", "/a//b//c//d/../..", "/.a/b/..",
    "/home/./", "/home/../x", "/a/b/../../..", r"/\a\.\b\..\c", "/a/.././/..",
)
# Linux takes the parent of the selected engine binary, then checks
# whether that directory's final component is "bin". Splitting keeps
# dots literal and preserves the root.
COMPONENT_PATHS = (
    "/state/vendor/beholdd/bin/beholdd", "/state/vendor/beholdd/bin",
    "/usr/bin/beholdd", "/bin/beholdd", "beholdd", "", "/", "//", "///host///",
    "/srv//tools///bin/", "/srv/./bin/..", "a/b/.", ".", "..", "../a", "a//b/c",
    r"C:\tools\bin\service", r"\srv\tools//bin\\service", "a b/c d",
)
CASES = (
    ("server", None, [
        (REVISION, EXAMPLE_REVISION),
        (REVISION, "0" * 64),
        (REVISION, EXAMPLE_REVISION[:-1]),
        (REVISION, EXAMPLE_REVISION + "0"),
        (REVISION, "A" + EXAMPLE_REVISION[1:]),
        (REVISION, EXAMPLE_REVISION[:-1] + "g"),
        (FIELD, "mounted", "true"),
        (FIELD, "label", '"a value"'),
        ("antimatter__setup__default_setup",),
        *(("nil__std__io__is_absolute", path) for path in ("", "/", "/a/b", r"\root", r"C:\tmp", "../a")),
        *(("nil__std__io__normalize", path) for path in ROOTED_PATHS),
        *((f"nil__std__io__{fn}", path) for fn in ("dirname", "basename") for path in COMPONENT_PATHS),
        *PATTERNS,
    ]),
    ("desktop", None, [
        (ADDRESS, "http://127.0.0.1:1/"),
        (ADDRESS, "http://127.0.0.1:54321/"),
        (ADDRESS, "http://127.0.0.1:123456/"),
        (ADDRESS, "http://127.0.0.1:/"),
        (ADDRESS, "http://127.0.0.1:12x/"),
        (ADDRESS, "http://127.0.0.1:1234"),
        (ADDRESS, "http://localhost:1234/"),
        (TITLE,),
        *PATTERNS,
    ]),
    ("desktop", "oracle-2", [(TITLE,)]),
)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def build_oracle(sdk, output):
    # Reuse this SDK's include paths, ABI defines and actual link libraries.
    # Ninja's read-only command listing accounts for optional SDK dependencies.
    commands = subprocess.check_output(
        ["ninja", "-C", sdk, "-t", "commands", "bin/nilinterpreter"], text=True
    ).splitlines()
    compile_args = shlex.split(next(line for line in commands if "/nilinterpreter/src/main.cpp" in line
                                    and " -c " in line))
    flags = [arg for arg in compile_args if arg.startswith(("-I", "-D", "-std=", "-O"))]
    link = shlex.split(next(line for line in commands if " -o bin/nilinterpreter " in line))
    libraries = link[link.index("bin/nilinterpreter") + 1:]
    if "&&" in libraries:
        libraries = libraries[:libraries.index("&&")]
    require("lib/libnilcompiler_core.a" in libraries, "expected the Linux interpreter core")
    source = Path(__file__).resolve().with_name("linux_oracle.cpp")
    subprocess.run([compile_args[0], *flags, source, "-o", output, *libraries],
                   cwd=sdk, check=True, timeout=120)


def check(sdk, linux, bundle, scratch):
    require(digest(sdk / "bin/nilinterpreter") == digest(linux / "bin/nilinterpreter"),
            "SDK and Linux application use different interpreters")
    oracle = scratch / "linux_oracle"
    build_oracle(sdk, oracle)
    cli, image = bundle / "a2e", bundle / "antimatter-next.re"
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(scratch),
           "TMPDIR": str(scratch), "PYTHONDONTWRITEBYTECODE": "1"}
    admitted = json.loads(subprocess.check_output([cli, "inspect", image], cwd=scratch,
                                                  env=env, timeout=30))
    for role, instance, cases in CASES:
        program = linux / "share/antimatter" / f"{role}.nil"
        identity = digest(program)
        require(admitted["roles"][role] == identity, f"{role}: signed and Linux NIL differ")
        context = env if instance is None else dict(env, ANTIMATTER_INSTANCE=instance)
        arguments = [arg for case in cases for arg in case]
        output = subprocess.check_output([oracle, role, program, *arguments], cwd=scratch,
                                         env=context, timeout=120)
        reference = [json.loads(line) for line in output.splitlines()]
        require(len(reference) == len(cases), f"{role}: incomplete Linux VM results")
        for case, expected in zip(cases, reference):
            label = f"{role} {case!r} (instance={instance!r})"
            result = json.loads(subprocess.check_output([cli, "call", image, role, *case],
                                                        cwd=scratch, env=context, timeout=30))
            require(result["execution"] == "anpg-native-nil" and result["sha256"] == identity,
                    f"{label}: wrong execution mode or NIL identity")
            require(type(result["steps"]) is int and result["steps"] > 0
                    and type(result["calls"]) is int and result["calls"] > 0,
                    f"{label}: missing native execution counts")
            actual = result["value"]
            require(type(actual) is type(expected) and actual == expected,
                    f"{label}: Linux returned {expected!r}, guest returned {actual!r}")
        print(f"{role} (instance={instance!r}): {len(cases)}/{len(cases)} matched the Linux VM")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True, help="NIL SDK Ninja build directory")
    parser.add_argument("--linux", type=Path, required=True, help="Linux application directory")
    parser.add_argument("--bundle", type=Path, required=True, help="signed bundle directory containing a2e")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="a2e-oracle-") as tmp:
        check(args.sdk.resolve(strict=True), args.linux.resolve(strict=True),
              args.bundle.resolve(strict=True), Path(tmp).resolve())
