# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Build the Antimatter Next ANPG deployment from one Linux release's application bytes."""
import argparse
import ctypes as c
from hashlib import sha256
import json
import stat
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from . import reliquary
from .inspect_nil import inspect_edition, MAX_EDITION_BYTES

ROOT = Path(__file__).resolve().parent.parent
NATIVE = ROOT / "native"
PAGE = 4096
SOURCE_LIMIT = 16 << 20
ARENA = 64 << 20
VM_RO_BYTES = 2 * PAGE
VM_RO_BASE = 0x804000 + ARENA - VM_RO_BYTES
ROLES = ("server", "desktop")


def compress(raw):
    # Each ANPG read handle refers to exactly one immutable raw LZ4 block.
    lz4 = c.CDLL("liblz4.so.1")
    encode = lz4.LZ4_compress_default
    encode.argtypes = (c.c_char_p, c.c_char_p, c.c_int, c.c_int)
    encode.restype = c.c_int
    out = c.create_string_buffer(SOURCE_LIMIT)
    size = encode(raw, out, len(raw), len(out))
    if not size or size + len(raw) > ARENA:
        raise ValueError("edition exceeds the ANPG source or working arena limit")
    return out.raw[:size]


def descriptor(role, size):
    if role not in ROLES or not 0 < size <= SOURCE_LIMIT:
        raise ValueError("invalid ANPG descriptor")
    return struct.pack("<4sHH6Q8xB191s", b"ANPG", 1, 256, 0x804000, ARENA,
                       0x41, size, 0, 2, len(role), role.encode("ascii"))


def deployment(code, records):
    if not 0 < len(code) <= 8 * PAGE or len(records) != 160:
        raise ValueError("invalid ANEL geometry")
    data_offset = PAGE + ((len(code) + PAGE - 1) // PAGE) * PAGE
    header = struct.pack("<16sHHIQQQI6H", b"\x7fELF\x02\x01\x01", 2, 62, 1,
                         0x400000, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    for flags, start, addr, size, memory in ((5, PAGE, 0x400000, len(code), len(code)),
                                            (6, data_offset, 0x800000, len(records), 2 * PAGE)):
        header += struct.pack("<II6Q", 1, flags, start, addr, addr, size, memory, PAGE)
    return (header.ljust(PAGE, b"\0") + code).ljust(data_offset, b"\0") + records


def build_loader(stage, scratch, records, *, vm=False):
    def run(*cmd):
        subprocess.run(cmd, cwd=scratch, check=True)
    cc = os.environ.get("CC", "cc")
    flags = ["-std=c11", "-Wall", "-Wextra", "-Werror"]
    # Keep the freestanding ABI and optimization flags out of the Linux host.
    guest_flags = ["-Oz" if vm else "-Os", "-ffreestanding", "-fno-pie", "-fno-stack-protector",
                   "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-mgeneral-regs-only"]
    units = ["guest"]
    if vm:
        units.extend(["nil_index", "nil_vm", "nil_pattern", "nil_data"])
        # Keep the full interpreter inside ANEL's eight executable pages.
        # Link through the compiler driver so the same LTO pass sees all C
        # units. The freestanding entry, script and size checks still apply.
        flags.extend(["-DA2E_VM", f"-DVM_RO_BASE={VM_RO_BASE}", f"-DVM_RO_BYTES={VM_RO_BYTES}"])
        guest_flags.append("-flto")
        # On GCC these passes enlarge the freestanding VM past eight pages.
        # Keep other drivers and the delivery guest on their normal options.
        macros = subprocess.check_output([cc, "-dM", "-E", "-x", "c", "-"], input=b"")
        if b"__GNUC__" in macros and b"__clang__" not in macros:
            guest_flags.extend(["-fno-tree-dominator-opts", "-fno-tree-forwprop", "-fno-tree-fre",
                                "-fno-tree-tail-merge", "-fno-tree-pta", "-fno-delete-null-pointer-checks",
                                "-fno-if-conversion", "-fno-optimize-sibling-calls", "-fno-shrink-wrap",
                                "-fno-inline-small-functions"])
    # Only the delivery guest uses Dimension. Its driver supplies the
    # freestanding target flags. The VM needs the host compiler's LTO link.
    compiler = [cc, *flags, *guest_flags]
    if not vm and (dimension := os.environ.get("A2E_DIMENSION")):
        compiler = [Path(dimension).resolve(strict=True), "cc", *flags, "-Os"]
    for unit in units:
        run(*compiler, "-c", NATIVE / f"{unit}.c", "-o", f"{unit}.o")
    run("as", "--64", "-o", "entry.o", NATIVE / "entry.S")
    if vm:
        run("as", "--64", "-o", "clock.o", NATIVE / "clock.S")
        units.append("clock")
    linker = ([cc, *flags, *guest_flags, "-no-pie", "-Wl,--no-undefined,--build-id=none"] if vm else
              ["ld", "--no-undefined", "--build-id=none"])
    if vm:
        linker.extend([f"-Wl,--defsym=VM_RO_BASE={VM_RO_BASE}", f"-Wl,--defsym=VM_RO_BYTES={VM_RO_BYTES}"])
    run(*linker, "-nostdlib", "-static", "-T",
        NATIVE / ("interpreter.ld" if vm else "guest.ld"), "-o", "guest.elf", "entry.o",
        *(f"{unit}.o" for unit in units))
    run("objcopy", "-O", "binary", "-j", ".text", "guest.elf", "guest.rx")
    code = (scratch / "guest.rx").read_bytes()
    symbols = subprocess.check_output(["nm", "-n", scratch / "guest.elf"], text=True)
    addresses = {line.split()[2]: int(line.split()[0], 16) for line in symbols.splitlines()
                 if len(line.split()) == 3}
    if addresses["_start"] != 0x400000:
        raise ValueError("entry address drifted")
    if vm:
        # The interpreter is supplied by the runtime. No application bytes
        # are copied into its executable and the signed ELF stays unchanged.
        image = (stage / "antimatter-next.an").read_bytes()
        if not 0 < len(code) <= 8 * PAGE:
            raise ValueError("interpreter exceeds the native code profile")
    else:
        image = deployment(code, records)
        (stage / "antimatter-next.an").write_bytes(image)
    lines = [f"#define IMAGE_SIZE {len(image)}", f"#define DATA_OFFSET {len(image)-160}",
             f"#define CODE_SIZE {len(code)}",
             "static const unsigned char loader_hash[32] = {" +
             ",".join(map(str, sha256(image[:-160]).digest())) + "};"]
    if vm:
        run("objcopy", "-O", "binary", "-j", ".rodata", "guest.elf", "guest.ro")
        constants = (scratch / "guest.ro").read_bytes()
        if not 0 < len(constants) <= VM_RO_BYTES or addresses.get("VM_RO_BASE") != VM_RO_BASE:
            raise ValueError("invalid interpreter constant pool")
        for name, data in (("program_rx", code), ("program_ro", constants)):
            lines.append(f"static const unsigned char {name}[] = {{")
            for pos in range(0, len(data), 32):
                lines.append(",".join(map(str, data[pos:pos+32])) + ",")
            lines.append("};")
    gates = ("startup_gate", "read_gate", "exit_gate")
    for name in gates + (("clock_gate",) if vm else ()):
        address = addresses[name]
        pos = address - 0x400000
        if pos < 0 or code[pos:pos+2] != b"\xcd\xf4":
            raise ValueError("expected ANPG gate missing")
        lines.append(f"#define {name.upper()} {address}")
    (scratch / "profile.h").write_text("\n".join(lines) + "\n")
    run(cc, *flags, "-O2", "-fPIE", "-pie", "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-I", scratch, NATIVE / "host.c", NATIVE / "enter.S", "-lcrypto",
        "-o", stage / ("bin/a2e-nil" if vm else "bin/a2e"))
    return sha256(image).hexdigest()


def signing_key(path, create):
    if create and not os.path.lexists(path):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = path.parent.stat()
        if mode.st_uid != os.getuid() or mode.st_mode & 0o077 or path.parent.is_symlink():
            raise ValueError("development signing directory must be private")
        key = Ed25519PrivateKey.generate()
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            f.write(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
        try:
            os.link(temp, path)
        except FileExistsError:
            pass  # A concurrent packager may have just installed the key.
        finally:
            temp.unlink()
    info = path.lstat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
        raise ValueError("expected a private owner-only signing key")
    return Ed25519PrivateKey.from_private_bytes(reliquary.snapshot(path, 32))


def install_probe(stage, report, *, wide_locals=False, repeat_health=False, renderer_index=False,
                  renderer_assets=False, renderer_session=False, live_renderer=False, first_run_profile=False,
                  lambda_desktop=False, lambda_layout=False, lambda_edit=False, setup_completion=False,
                  conversation_restart=False, conversation_edit=False, renderer_checkpoint=False,
                  conversation_draft=False, clear_draft=False, stale_draft=False, preserve_clear=False,
                  message_bookmark=False, remove_bookmark=False, draft_revisions=False, multiline_draft=False,
                  unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
                  empty_selection=False, selection_fallback=False, selection_switch=False):
    if any(type(flag) is not bool for flag in (
            draft_revisions, multiline_draft, unicode_escapes, thread_rename, stale_rename, stale_selection,
            empty_selection, selection_fallback, selection_switch)):
        raise ValueError("invalid draft revision flags")
    if empty_selection and selection_fallback:
        raise ValueError("selection fallback requires two populated chats")
    if selection_switch and (empty_selection or selection_fallback):
        raise ValueError("selection switch requires two populated chats with a saved selection")
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    message_bookmark = message_bookmark or remove_bookmark
    stale_draft = stale_draft or preserve_clear
    clear_draft = clear_draft or stale_draft
    conversation_draft = conversation_draft or clear_draft or message_bookmark or draft_revisions
    renderer_checkpoint = renderer_checkpoint or conversation_draft
    conversation_edit = conversation_edit or renderer_checkpoint
    conversation_restart = conversation_restart or conversation_edit
    setup_completion = setup_completion or conversation_restart
    lambda_layout = lambda_layout or lambda_edit or setup_completion
    lambda_desktop = lambda_desktop or lambda_layout
    first_run_profile = first_run_profile or lambda_desktop
    live_renderer = live_renderer or first_run_profile
    renderer_session = renderer_session or live_renderer
    renderer_assets = renderer_assets or renderer_session
    # The WebView and pattern adapters need the matching SDK source tree. A Linux
    # package alone can still be repackaged for direct calls and state probes.
    libexec = stage / "libexec"
    libexec.mkdir(exist_ok=True)
    for name, installed in (("probe", "a2e_probe"), ("probe_state", "probe_state"),
                            ("probe_listener", "probe_listener"), ("probe_renderer", "probe_renderer"),
                            ("probe_hosted", "probe_hosted")):
        shutil.copyfile(ROOT / "a2e" / (name + ".py"), libexec / (installed + ".py"))
    sdk = os.environ.get("NIL_SDK")
    adapter_hash = pattern_hash = ""
    if sdk and (Path(sdk) / "CMakeCache.txt").is_file():
        sdk = Path(sdk)
        cache = (sdk / "CMakeCache.txt").read_text().splitlines()
        src = next((Path(line.partition("=")[2]) / "nilcompiler/src" for line in cache
                    if line.startswith("CMAKE_HOME_DIRECTORY:")), None)
        if src and any((src / name).is_file() for name in ("webview_runtime.cpp", "pattern_engine.cpp")):
            if sha256((sdk / "bin/nilinterpreter").read_bytes()).hexdigest() != report["runtime"]["bin/nilinterpreter"]:
                raise ValueError("probe adapter SDK differs from the Linux reference")
        if src and (src / "pattern_engine.cpp").is_file():
            output = libexec / "probe-pattern"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-O2", "-I", src,
                            NATIVE / "probe_pattern.cpp", src / "pattern_engine.cpp",
                            "-Wl,-z,relro,-z,now,-z,noexecstack", "-o", output], check=True)
            pattern_hash = sha256(output.read_bytes()).hexdigest()
        if src and (src / "webview_runtime.cpp").is_file():
            output = libexec / "probe-webview"
            # Split SDKs also define Context::mount here. Discard that unused UI
            # path while requiring every standalone WebView symbol to resolve.
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-O2", "-ffunction-sections",
                            "-I", src, NATIVE / "probe_webview.cpp", src / "webview_runtime.cpp",
                            "-ldl", "-pthread", "-Wl,--gc-sections,--no-undefined,-z,relro,-z,now,-z,noexecstack",
                            "-o", output], check=True)
            adapter_hash = sha256(output.read_bytes()).hexdigest()
    renderer_index = renderer_index or renderer_assets
    repeat_health = repeat_health or renderer_index
    if (wide_locals or repeat_health) and not pattern_hash:
        raise ValueError("wide locals require the matching SDK pattern adapter")
    members = None
    fonts = None
    if renderer_assets:
        index = stage / "share/antimatter/renderer/index.html"
        members = reliquary.asset_members(reliquary.snapshot(index, reliquary.INDEX_POLICY["snapshot"]["max_bytes"]))
        if live_renderer:
            if not adapter_hash:
                raise ValueError("live renderer requires the matching SDK WebView adapter")
            fonts = reliquary.linked_fonts(
                reliquary.snapshot(index.parent / name, reliquary.ASSET_POLICY["snapshot"]["max_bytes"])
                for name in members if name.endswith(".css"))
            shutil.copyfile(ROOT / "a2e/probe_live.py", libexec / "probe_live.py")
    report["linux_probe"] = reliquary.probe_policy(
        adapter_hash, (stage / "share/antimatter/desktop.anpg").read_bytes(),
        listener=(stage / "share/antimatter/server.anpg").read_bytes(), startup=True, catalog=True,
        settings=True, relay=True, pattern=pattern_hash, engine=bool(pattern_hash), movie=bool(pattern_hash),
        health=bool(pattern_hash), wide=wide_locals or repeat_health, repeat=repeat_health,
        renderer_index=renderer_index, asset_members=members, renderer_session=renderer_session, live_fonts=fonts,
        first_run_profile=first_run_profile, lambda_desktop=lambda_desktop, lambda_layout=lambda_layout,
        lambda_edit=lambda_edit, setup_completion=setup_completion, conversation_restart=conversation_restart,
        conversation_edit=conversation_edit, renderer_checkpoint=renderer_checkpoint,
        conversation_draft=conversation_draft, clear_draft=clear_draft, stale_draft=stale_draft,
        preserve_clear=preserve_clear, message_bookmark=message_bookmark, remove_bookmark=remove_bookmark,
        draft_revisions=draft_revisions, multiline_draft=multiline_draft,
        unicode_escapes=unicode_escapes, thread_rename=thread_rename, stale_rename=stale_rename,
        stale_selection=stale_selection, empty_selection=empty_selection, selection_fallback=selection_fallback,
        selection_switch=selection_switch)


def verify_first_run_profile(stage, report, receipt):
    # Call the packaged image itself. The direct entry path projects only
    # server.anpg (edition_read), with no service channel or clock descriptor.
    function = report["linux_probe"]["live"]["profile_function"]
    env = {"HOME": str(stage.parent), "TMPDIR": str(stage.parent), "PATH": os.environ.get("PATH", os.defpath),
           "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run([stage / "a2e", "call", stage / "antimatter-next.re", "server", function],
                            cwd=stage.parent, env=env, capture_output=True, timeout=30)
    if result.returncode or result.stderr:
        raise ValueError(f"first-run profile requires an edition-only server call to {function}")

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate first-run profile field")
        return obj

    reply = json.loads(result.stdout, object_pairs_hook=unique)
    if (type(reply) is not dict or reply.get("event") != "nil.executed"
            or reply.get("execution") != "anpg-native-nil" or reply.get("role") != "server"
            or reply.get("function") != function or reply.get("sha256") != report["roles"]["server"]["sha256"]
            or reply.get("reliquary_sha256") != receipt["sha256"] or type(reply.get("value")) is not str):
        raise ValueError("wrong first-run profile function, edition or return type")
    profile = json.loads(reply["value"], object_pairs_hook=unique)
    if (profile != {"name": "", "pronouns": "", "about": "", "updatedAt": 0}
            or type(profile["updatedAt"]) is not int):
        raise ValueError("server did not return the fresh first-run profile")


def seal(stage, report, key_path, create):
    private = signing_key(key_path, create)
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    files = {name: (stage / name).read_bytes() for name in reliquary.FIXED}
    for item in report["renderer"]:
        name = reliquary.DATA + "renderer/" + item
        files[name] = (stage / name).read_bytes()
    image = reliquary.encode(files, report, private, public)
    receipt, _, _ = reliquary.admit(image, public)
    # A2E and platform providers are separate from the signed application.
    libexec = stage / "libexec"
    libexec.mkdir(exist_ok=True)
    (libexec / "reliquary.pub").write_bytes(public)
    (stage / "antimatter").rename(libexec / "launch")
    shutil.copyfile(ROOT / "a2e/reliquary.py", stage / "a2e")
    (stage / "a2e").chmod(0o755)
    (stage / "antimatter").write_text(
        '#!/bin/sh\nset -eu\n'
        'root=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd -P)\n'
        'exec "$root/a2e" run "$root/antimatter-next.re" "$@"\n')
    (stage / "antimatter").chmod(0o755)
    artifact = stage / "antimatter-next.re"
    artifact.write_bytes(image)
    artifact.chmod(0o444)
    if "profile_function" in report.get("linux_probe", {}).get("live", {}):
        verify_first_run_profile(stage, report, receipt)
    for name in reliquary.FIXED:
        (stage / name).unlink()
    shutil.rmtree(stage / reliquary.DATA / "renderer")
    print(f"Signed experimental Reliquary {artifact.name}, SHA-256 {receipt['sha256']}")
    print(f"Ed25519 verification key SHA-256 {receipt['key_sha256']}")


def package(source, destination, key_path=None, *, wide_locals=False, repeat_health=False, renderer_index=False,
            renderer_assets=False, renderer_session=False, live_renderer=False, first_run_profile=False,
            lambda_desktop=False, lambda_layout=False, lambda_edit=False, setup_completion=False,
            conversation_restart=False, conversation_edit=False, renderer_checkpoint=False,
            conversation_draft=False, clear_draft=False, stale_draft=False, preserve_clear=False,
            message_bookmark=False, remove_bookmark=False, draft_revisions=False, multiline_draft=False,
            unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
            empty_selection=False, selection_fallback=False, selection_switch=False):
    if key_path is None:
        key_path = os.environ.get("A2E_SIGNING_KEY")
    create = not key_path
    key_path = Path(key_path) if key_path else ROOT / "build/signing/development.key"
    source = source.resolve(strict=True)
    destination = destination.parent.resolve() / destination.name
    if key_path.resolve().is_relative_to(source) or key_path.resolve().is_relative_to(destination):
        raise ValueError("keep signing keys outside the release")
    if destination.exists() or destination.is_symlink() or destination.is_relative_to(source):
        raise ValueError("choose a new destination outside the Linux bundle")
    if b'bin/a2e' not in (source / "antimatter").read_bytes():
        raise ValueError("rebuild the reference with the A2E-aware Antimatter launcher")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".a2e-") as folder:
        scratch = Path(folder)
        stage = scratch / "anomalous"
        originals = source / "share/antimatter"
        # This portable comparison must never update or uninstall the daily ELF.
        excluded = {
            source: {"install"},
            source / "bin": {"antimatter-apply-update"},
            originals: {"server.nil", "desktop.nil", "elf-uninstall-releases.nil"},
        }

        def omit(path, _files):
            return excluded.get(Path(path), set())
        shutil.copytree(source, stage, symlinks=True, ignore=omit)
        for entry in stage.rglob("*"):
            if entry.is_symlink() and not entry.resolve(strict=True).is_relative_to(stage):
                raise ValueError("external link in runtime bundle")
        data = stage / "share/antimatter"
        report = {"schema": "a2e.antimatter.v1", "delivery": "ANPG v1, int 0xf4, LZ4 block",
                  "execution": "linux-hosted-nil", "native_anomalous_execution": False,
                  "roles": {}, "runtime": {}}
        for rel in ("bin/nilinterpreter", "bin/nilbuild", "lib/libnilwebview.so"):
            report["runtime"][rel] = sha256((stage / rel).read_bytes()).hexdigest()
        records = bytearray()
        for role in ROLES:
            with (originals / (role + ".nil")).open("rb") as stream:
                raw = stream.read(MAX_EDITION_BYTES + 1)
            info = inspect_edition(raw)
            packed = compress(raw)
            records += struct.pack("<QQ32s32s", len(packed), len(raw),
                                   sha256(packed).digest(), sha256(raw).digest())
            (data / (role + ".nil.lz4")).write_bytes(packed)
            (data / (role + ".anpg")).write_bytes(descriptor(role, len(packed)))
            report["roles"][role] = {**info, "packed_bytes": len(packed),
                                     "packed_sha256": sha256(packed).hexdigest()}
            print(f"{role} NIL v{info['version']}, {len(raw):,} bytes, {len(packed):,} on ANPG")
        report["image_sha256"] = build_loader(stage, scratch, records)
        build_loader(stage, scratch, records, vm=True)
        report["renderer"] = {p.relative_to(data / "renderer").as_posix(): sha256(p.read_bytes()).hexdigest()
                              for p in sorted((data / "renderer").rglob("*")) if p.is_file()}
        shutil.copyfile(ROOT / "LICENSE", stage / "licenses/A2E.txt")
        # Publish only after both native guest runs return the exact original editions.
        for role in ROLES:
            dest = scratch / (role + ".nil")
            subprocess.run([stage / "bin/a2e", stage / "antimatter-next.an", role,
                            data / (role + ".nil.lz4"), data / (role + ".anpg"), dest],
                           check=True, timeout=15, env=dict(os.environ, A2E_TRACE=""))
            if sha256(dest.read_bytes()).hexdigest() != report["roles"][role]["sha256"]:
                raise ValueError(f"ANPG delivery mismatch for {role}")
        install_probe(stage, report, wide_locals=wide_locals, repeat_health=repeat_health,
                      renderer_index=renderer_index, renderer_assets=renderer_assets,
                      renderer_session=renderer_session, live_renderer=live_renderer,
                      first_run_profile=first_run_profile, lambda_desktop=lambda_desktop,
                      lambda_layout=lambda_layout, lambda_edit=lambda_edit, setup_completion=setup_completion,
                      conversation_restart=conversation_restart, conversation_edit=conversation_edit,
                      renderer_checkpoint=renderer_checkpoint, conversation_draft=conversation_draft,
                      clear_draft=clear_draft, stale_draft=stale_draft, preserve_clear=preserve_clear,
                      message_bookmark=message_bookmark, remove_bookmark=remove_bookmark,
                      draft_revisions=draft_revisions, multiline_draft=multiline_draft,
                      unicode_escapes=unicode_escapes, thread_rename=thread_rename, stale_rename=stale_rename,
                      stale_selection=stale_selection, empty_selection=empty_selection,
                      selection_fallback=selection_fallback, selection_switch=selection_switch)
        seal(stage, report, key_path, create)
        stage.rename(destination)
        print(f"A2E hosted deployment verified at {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--key", type=Path, help="existing owner-only raw Ed25519 private key")
    parser.add_argument("--wide-locals", action="store_true",
                        help="sign v11 movie and health probes for the Particle-enabled server")
    parser.add_argument("--repeat-health", action="store_true",
                        help="sign v12 with two sequential private health requests (includes wide locals)")
    parser.add_argument("--renderer-index", action="store_true",
                        help="sign v13 with one private renderer index request (includes repeat health)")
    parser.add_argument("--renderer-assets", action="store_true",
                        help="sign v14 for individual module and stylesheet requests (includes renderer index)")
    parser.add_argument("--renderer-session", action="store_true",
                        help="sign v15 for one server serving the index and all direct assets (includes v14)")
    parser.add_argument("--live-renderer", action="store_true",
                        help="sign v16 for the desktop WebView and guest renderer server (includes v15)")
    parser.add_argument("--first-run-profile", action="store_true",
                        help="verify the guest's fresh profile before publishing v17 for desktop live (includes v16)")
    parser.add_argument("--lambda-desktop", action="store_true",
                        help="sign v18 for the guest's Lambda surface and layout requests (includes v17)")
    parser.add_argument("--lambda-layout", action="store_true",
                        help="sign v19 for one guest Lambda layout commit and a second launch to reopen it (includes v18)")
    variants = parser.add_mutually_exclusive_group()
    variants.add_argument("--lambda-edit", action="store_true",
                          help="sign v20 to edit the saved desk and reject a stale update before reopening (includes v19)")
    variants.add_argument("--setup-completion", action="store_true",
                          help="sign v21 for one name, setup completion and read-back (includes v19)")
    variants.add_argument("--conversation-restart", action="store_true",
                          help="sign v22 to save a pinned conversation and restore it in the WebView (includes v21)")
    variants.add_argument("--conversation-edit", action="store_true",
                          help="sign v23 to save a user message and verify stale-save handling (includes v22)")
    variants.add_argument("--renderer-checkpoint", action="store_true",
                          help="sign v24 for one unchanged WebView autosave after restart (includes v23)")
    variants.add_argument("--conversation-draft", action="store_true",
                          help="sign v25 to save and restore an unsent draft before WebView autosave (includes v24)")
    variants.add_argument("--clear-draft", action="store_true",
                          help="sign v26 to clear a draft, retry and verify the saved note after restart")
    variants.add_argument("--stale-draft", action="store_true",
                          help="sign v27 to reproduce a cleared draft reappearing after a delayed WebView save")
    variants.add_argument("--preserve-clear", action="store_true",
                          help="sign v28 to verify a delayed save cannot restore a cleared draft")
    variants.add_argument("--message-bookmark", action="store_true",
                          help="sign v29 to keep a new message bookmark and draft through delayed saves and restart")
    variants.add_argument("--remove-bookmark", action="store_true",
                          help="sign v30 to remove a message bookmark and replay an older pinned save")
    variants.add_argument("--draft-revisions", action="store_true",
                          help="sign v31 to preserve a newer draft through delayed saves and accept a fresh edit")
    variants.add_argument("--multiline-draft", action="store_true",
                          help="sign v32 to verify UTF-8 and JSON escapes in the edited draft across restart")
    variants.add_argument("--selection-switch", action="store_true",
                          help="sign v39 to switch to the second stored row and replay the prior selection")
    variants.add_argument("--selection-fallback", action="store_true",
                          help="sign v38 to let the WebView select the first chat when the saved selection is null")
    variants.add_argument("--empty-selection", action="store_true",
                          help="sign v37 to reopen an empty selected chat after four stale saves")
    variants.add_argument("--stale-selection", action="store_true",
                          help="sign v36 to check thread selection and order after four stale saves")
    variants.add_argument("--stale-rename", action="store_true",
                          help="sign v35 to replay the old checkpoint after a thread rename without replacing the file")
    variants.add_argument("--thread-rename", action="store_true",
                          help="sign v34 to rename the thread after an escaped draft and check both revisions")
    variants.add_argument("--unicode-escapes", action="store_true",
                          help="sign v33 to check escaped Unicode input and a raw UTF-8 browser checkpoint")
    args = parser.parse_args()
    package(args.source, args.destination, args.key, wide_locals=args.wide_locals,
            repeat_health=args.repeat_health, renderer_index=args.renderer_index,
            renderer_assets=args.renderer_assets, renderer_session=args.renderer_session,
            live_renderer=args.live_renderer, first_run_profile=args.first_run_profile,
            lambda_desktop=args.lambda_desktop, lambda_layout=args.lambda_layout, lambda_edit=args.lambda_edit,
            setup_completion=args.setup_completion, conversation_restart=args.conversation_restart,
            conversation_edit=args.conversation_edit, renderer_checkpoint=args.renderer_checkpoint,
            conversation_draft=args.conversation_draft, clear_draft=args.clear_draft, stale_draft=args.stale_draft,
            preserve_clear=args.preserve_clear, message_bookmark=args.message_bookmark,
            remove_bookmark=args.remove_bookmark, draft_revisions=args.draft_revisions,
            multiline_draft=args.multiline_draft, unicode_escapes=args.unicode_escapes,
            thread_rename=args.thread_rename, stale_rename=args.stale_rename,
            stale_selection=args.stale_selection, empty_selection=args.empty_selection,
            selection_fallback=args.selection_fallback, selection_switch=args.selection_switch)
