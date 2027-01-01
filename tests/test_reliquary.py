# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Even a valid development signature cannot change the guest launch policy."""
from copy import deepcopy
import json
from pathlib import Path
import struct
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from a2e import probe, reliquary as re
from a2e.package import compress, deployment, descriptor, install_probe, seal, signing_key, verify_first_run_profile
from a2e.inspect_nil import inspect_edition
from a2e.probe_state import INITIAL_STORE, MIGRATION_STORE
from check_reliquary import check_assets, check_live, check_profile, check_session
from test_inspect_nil import function, image, instruction, word


HEALTH_SITES = (
    ("net.accept", 1, "i64"), ("net.set_no_delay", 2, "i64"), ("net.peer_address", 1, "text"),
    ("net.receive", 2, "i64"), ("net.received", 0, "text"), ("net.send_some", 3, "i64"),
    ("net.unwatch", 1, "i64"), ("net.close", 1, "i64"),
)


def probe_edition(role, timed=False, loopback=False, startup=False, catalog=False, settings=False, pattern=False,
                  wait=False, health=False, renderer_index=False):
    # Generate the inventory by decoding instructions, just like the packager.
    server = role == "server"
    args = (1, 1, 1, 2) if server else (1, 3, 1, 1)
    targets = zip(re.PROBE_OPS[role], args, strict=True)
    calls = [instruction("INTEROP_CALL", "intrinsic", name, str(count), "i64")
             for name, count in targets]
    if timed:
        clock = "now" if server else "monotonic_milliseconds"
        calls.append(instruction("INTEROP_CALL", "std_time", clock, "0", "i64"))
        if server:
            calls.append(instruction("INTEROP_CALL", "intrinsic", "net.listen", "3",
                                     "nil::std::core::Result<i64,text>"))
        else:
            for name, count in (("poll", 1), ("event_number", 2), ("event_text", 2),
                                ("release_event", 1), ("set_minimum_window_size", 3)):
                payload = "text" if name == "event_text" else "i64"
                calls.append(instruction("INTEROP_CALL", "intrinsic", "webview.v1." + name,
                                         str(count), f"nil::std::core::Result<{payload},text>"))
    if loopback:
        if server:
            calls.append(instruction("INTEROP_CALL", "std_time", "monotonic_milliseconds", "0", "i64"))
            additions = ("net.set_blocking", "net.watch")
        else:
            calls.append(instruction("TIME_SLEEP"))
            additions = ("webview.v1.navigate", "webview.v1.evaluate_function")
        for name in additions:
            calls.append(instruction("INTEROP_CALL", "intrinsic", name, "2", "nil::std::core::Result<i64,text>"))
    if startup and server:
        directory = "nil::std::core::Result<nil::std::io::RootedDirectory,text>"
        text = "nil::std::core::Result<text,text>"
        for name, count, result in (("random.hex", 1, text), ("file.is_executable", 1, "i64"),
                                    ("file.inspect_rooted_directory", 1, directory),
                                    ("file.probe_verified_rooted_path", 3, text),
                                    ("file.create_verified_rooted_private_directory", 3, directory)):
            calls.append(instruction("INTEROP_CALL", "intrinsic", name, str(count), result))
        if catalog:
            listing = "nil::std::core::Result<array<nil::std::io::RootedDirectoryEntry>,text>"
            snapshot = "nil::std::core::Result<nil::std::io::FileSnapshot,text>"
            for name, count, result in (("file.list_verified_rooted_directory", 4, listing),
                                        ("file.inspect_verified_rooted_directory", 3, directory),
                                        ("file.read_owned_rooted_snapshot", 4, snapshot),
                                        ("random.bytes", 1, text), ("checksum.sha256_hex", 1, text)):
                calls.append(instruction("INTEROP_CALL", "intrinsic", name, str(count), result))
            if settings:
                for name, count, kind in (("file.write_bytes_durable", 3, "bool"),
                                          ("file.is_private_regular_file", 1, "bool"),
                                          ("file.read_regular_bytes", 2, "array<u8>"),
                                          ("file.file_lock_is_held", 1, "bool")):
                    calls.append(instruction("INTEROP_CALL", "intrinsic", name, str(count),
                                             f"nil::std::core::Result<{kind},text>"))
    if pattern and server:
        calls.append(instruction("INTEROP_CALL", "intrinsic", "regex.search", "4", "array<i64>"))
    if wait and server:
        calls.append(instruction("INTEROP_CALL", "intrinsic", "net.wait", "1", "nil::std::core::Result<i64,text>"))
        calls.append(instruction("INTEROP_CALL", "intrinsic", "net.next_ready", "0",
                                 "nil::std::core::Result<i64,text>"))
    if health and server:
        for name, count, kind in HEALTH_SITES:
            calls.append(instruction("INTEROP_CALL", "intrinsic", name, str(count),
                                     f"nil::std::core::Result<{kind},text>"))
    if renderer_index and server:
        calls.append(instruction("INTEROP_CALL", "intrinsic", "file.read_rooted_snapshot", "3",
                                 "nil::std::core::Result<nil::std::io::FileSnapshot,text>"))
        calls.append(instruction("INTEROP_CALL", "intrinsic", "file.create_verified_rooted_file", "5",
                                 "nil::std::core::Result<bool,text>"))
        calls.append(instruction("INTEROP_CALL", "intrinsic", "file.read_verified_rooted_snapshot_with_permissions",
                                 "4", "nil::std::core::Result<nil::std::io::FileSnapshotWithPermissions,text>"))
        calls.append(instruction("INTEROP_CALL", "intrinsic", "file.rooted_stage_removal_open", "4",
                                 "nil::std::core::Result<i64,text>"))
        calls.append(instruction("INTEROP_CALL", "intrinsic", "file.rooted_stage_unlink_file", "1",
                                 "nil::std::core::Result<bool,text>"))
        calls.append(instruction("INTEROP_CALL", "intrinsic", "file.read_versioned_rooted_snapshot", "4",
                                 "nil::std::core::Result<nil::std::io::VersionedFileSnapshot,text>"))
        calls.append(instruction("INTEROP_CALL", "intrinsic", "file.replace_versioned_owned_rooted_file", "7",
                                 "nil::std::core::Result<text,text>"))
    functions = word(1) + function("main", *calls, instruction("RET"))
    return image(4 if server else 3, 2 if server else 0, {2: functions})


class SignedTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "private" / "local.key"
        self.key = signing_key(self.path, True)
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.files = {re.DATA + "icon.png": b"test fixture", re.DATA + "release-version": b"test",
                      re.DATA + "renderer/index.html": b"renderer"}
        self.report = {"schema": "a2e.antimatter.v1", "delivery": "ANPG v1, int 0xf4, LZ4 block",
                       "execution": "linux-hosted-nil", "native_anomalous_execution": False,
                       "roles": {}, "runtime": {path: re.digest(b"test") for path in re.RUNTIME},
                       "renderer": {"index.html": re.digest(b"renderer")}}
        self.install_editions()

    def install_editions(self, timed_roles=(), *, loopback=False, startup=False, catalog=False, settings=False,
                         pattern=False, wait=False, health=False, renderer_index=False):
        records = bytearray()
        for role in re.ROLES:
            raw = probe_edition(role, role in timed_roles, loopback, startup, catalog, settings,
                                pattern, wait, health, renderer_index)
            packed = compress(raw)
            records += struct.pack("<QQ32s32s", len(packed), len(raw),
                                   bytes.fromhex(re.digest(packed)), bytes.fromhex(re.digest(raw)))
            self.files[re.DATA + role + ".anpg"] = descriptor(role, len(packed))
            self.files[re.DATA + role + ".nil.lz4"] = packed
            self.report["roles"][role] = dict(inspect_edition(raw), packed_bytes=len(packed),
                                              packed_sha256=re.digest(packed))
        self.files[re.ENTRY] = deployment(b"\x0f\x0b", records)
        self.report["image_sha256"] = re.digest(self.files[re.ENTRY])

    def signed(self):
        return re.encode(self.files, self.report, self.key, self.public)

    def test_legacy_image_admits_but_cannot_activate_a_probe(self):
        receipt, report, spans = re.admit(self.signed(), self.public)
        self.assertNotIn("linux_probe", report)
        with patch.object(re, "trace"), patch.object(re.subprocess, "Popen") as start:
            with self.assertRaisesRegex(ValueError, "no Linux probe policy"):
                re.call(receipt, report, spans, ["server", "main"], scenario="fresh")
            start.assert_not_called()

    def test_signed_probe_requires_exact_role_operations_and_adapter_identity(self):
        policy = {"schema": "a2e.linux.probe.v1", "operations": re.PROBE_OPS,
                  "adapter_sha256": re.digest(b"test adapter")}
        server_only = dict(re.PROBE_OPS, desktop=[])
        for valid in (policy, dict(policy, adapter_sha256="", operations=server_only)):
            self.report["linux_probe"] = valid
            self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], valid)

        server, desktop = re.PROBE_OPS["server"], re.PROBE_OPS["desktop"]
        for changes in ({"schema": "a2e.linux.probe.v2"}, {"extra": True},
                        {"adapter_sha256": ""}, {"adapter_sha256": "z" * 64},
                        {"operations": {"server": desktop, "desktop": server}},
                        {"operations": dict(re.PROBE_OPS, server=server + ["file.delete"])},
                        {"operations": dict(re.PROBE_OPS, desktop=desktop + [desktop[0]])},
                        {"operations": {"server": server}}, {"operations": server_only}):
            self.report["linux_probe"] = dict(policy, **changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)

    def test_signed_probe_requires_declared_intrinsic_sites_for_each_role(self):
        self.report["linux_probe"] = {"schema": "a2e.linux.probe.v1", "operations": re.PROBE_OPS,
                                      "adapter_sha256": re.digest(b"test adapter")}
        for role in re.ROLES:
            inventory = self.report["roles"][role]["interop_targets"]
            original = inventory[0]
            for changes in ({"sites": 0}, {"sites": True}, {"sites": 1.5}, {"sites": "1"},
                            {"namespace": "std_sys"}, {"target": "file.decoy"}, {"target": None}):
                inventory[0] = dict(original, **changes)
                with self.subTest(role=role, changes=changes), self.assertRaisesRegex(
                        ValueError, "edition inventory"):
                    re.admit(self.signed(), self.public)
            inventory[0] = original
            for bad in ([], {}, [None], [{"sites": 1}]):
                self.report["roles"][role]["interop_targets"] = bad
                with self.subTest(role=role, bad=bad), self.assertRaisesRegex(ValueError, "edition inventory"):
                    re.admit(self.signed(), self.public)
            self.report["roles"][role]["interop_targets"] = inventory

    def test_signed_v2_only_adds_clock_to_separate_desktop_probe_descriptor(self):
        self.install_editions(re.ROLES)
        desktop = self.files[re.DATA + "desktop.anpg"]
        policy = re.probe_policy(re.digest(b"test adapter"), desktop)
        self.report["linux_probe"] = policy
        _, report, spans = re.admit(self.signed(), self.public)
        self.assertEqual(report["linux_probe"], policy)
        self.assertEqual(policy["schema"], "a2e.linux.probe.v2")
        self.assertIn("std_time.now", policy["operations"]["server"])
        self.assertIn("std_time.monotonic_milliseconds", policy["operations"]["desktop"])
        for role in re.ROLES:
            self.assertEqual(struct.unpack_from("<Q", spans[re.DATA + role + ".anpg"], 48)[0], 2)
        clock = bytes.fromhex(policy["desktop_anpg"])
        self.assertEqual(clock, desktop[:48] + struct.pack("<Q", 6) + desktop[56:])

        # Re-sign each mutation. A valid signature must not authorize a wider
        # grant, a descriptor for another role, or a changed ordinary launch.
        for offset, bit in ((48, 4), (48, 2), (48, 8), (56, 1), (65, 1)):
            changed = bytearray(clock)
            changed[offset] ^= bit
            self.report["linux_probe"] = dict(policy, desktop_anpg=changed.hex())
            with self.subTest(offset=offset, bit=bit), self.assertRaisesRegex(ValueError, "descriptor"):
                re.admit(self.signed(), self.public)
        self.report["linux_probe"] = policy
        self.files[re.DATA + "desktop.anpg"] = clock
        with self.assertRaisesRegex(ValueError, "ANPG grant"):
            re.admit(self.signed(), self.public)

    def test_signed_v2_server_only_does_not_authorize_desktop(self):
        self.install_editions(("server",))
        desktop = self.files[re.DATA + "desktop.anpg"]
        policy = re.probe_policy("", desktop)
        self.report["linux_probe"] = policy
        admitted = re.admit(self.signed(), self.public)[1]["linux_probe"]
        self.assertEqual(admitted["operations"], {"server": re.PROBE_OPS["server"] + ["std_time.now", "net.listen"],
                                                  "desktop": []})
        self.assertEqual(admitted["desktop_anpg"], "")
        timed = re.probe_policy(re.digest(b"test adapter"), desktop)
        for changes in ({"desktop_anpg": timed["desktop_anpg"]}, {"operations": timed["operations"]},
                        {"operations": dict(policy["operations"], server=re.PROBE_OPS["server"])},
                        {"schema": "a2e.linux.probe.v1"}):
            self.report["linux_probe"] = dict(policy, **changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "operations or descriptor"):
                re.admit(self.signed(), self.public)

    def test_server_wall_clock_opcode_satisfies_only_the_server_clock_requirement(self):
        original = instruction

        def lowered(name, *args):
            if name == "INTEROP_CALL" and args[:2] == ("std_time", "now"):
                return original("TIME_NOW")
            return original(name, *args)

        with patch(__name__ + ".instruction", side_effect=lowered):
            self.install_editions(re.ROLES)
        self.report["linux_probe"] = re.probe_policy(re.digest(b"test adapter"),
                                                     self.files[re.DATA + "desktop.anpg"])
        _, report, _ = re.admit(self.signed(), self.public)
        server = report["roles"]["server"]
        self.assertEqual(server["opcodes"]["TIME_NOW"], 1)
        self.assertNotIn("now", {s["target"] for s in server["interop_targets"]})
        for count in (None, 0, -1, 1.0, True, "1", 1_000_001):
            self.report["roles"]["server"]["opcodes"]["TIME_NOW"] = count
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "edition inventory"):
                re.admit(self.signed(), self.public)
        self.report["roles"]["server"]["opcodes"]["TIME_NOW"] = 1
        desktop = self.report["roles"]["desktop"]
        desktop["opcodes"]["TIME_NOW"] = 1
        desktop["interop_targets"] = [s for s in desktop["interop_targets"] if s["namespace"] != "std_time"]
        with self.assertRaisesRegex(ValueError, "edition inventory"):
            re.admit(self.signed(), self.public)

    def test_signed_v2_clock_sites_are_role_and_namespace_specific(self):
        self.install_editions(re.ROLES)
        self.report["linux_probe"] = re.probe_policy(re.digest(b"test adapter"),
                                                     self.files[re.DATA + "desktop.anpg"])
        for role, target, other in (("server", "now", "monotonic_milliseconds"),
                                    ("desktop", "monotonic_milliseconds", "now")):
            meta = self.report["roles"][role]
            original = meta["interop_targets"]
            clock = next(site for site in original if site["namespace"] == "std_time")
            self.assertEqual(clock["target"], target)
            for replacement in (None, dict(clock, namespace="intrinsic"), dict(clock, target=other),
                                dict(clock, namespace="intrinsic", target="std_time." + target)):
                meta["interop_targets"] = [site for site in original if site != clock]
                if replacement:
                    meta["interop_targets"].append(replacement)
                with self.subTest(role=role, replacement=replacement), self.assertRaisesRegex(
                        ValueError, "edition inventory"):
                    re.admit(self.signed(), self.public)
            meta["interop_targets"] = original

    def test_loopback_policy_binds_both_descriptors_script_setup_and_sleep(self):
        self.install_editions(re.ROLES, loopback=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        for adapter in ("", re.digest(b"probe")):
            policy = re.probe_policy(adapter, desktop, listener=server)
            self.report["linux_probe"] = policy
            _, verified, spans = re.admit(self.signed(), self.public)
            self.assertEqual(verified["linux_probe"], policy)
            self.assertEqual(policy["schema"], "a2e.linux.probe.v3")
            self.assertEqual("smoke" in policy, bool(adapter))
            self.assertEqual(bool(policy["operations"]["desktop"]), bool(adapter))
            self.assertEqual(bytes(spans[re.DATA + "server.anpg"]), server)
            expected = bytearray(server)
            struct.pack_into("<Q", expected, 48, 6)
            self.assertEqual(policy["listener_anpg"], expected.hex())
        for changes in ({"listener_anpg": server.hex()}, {"listener_anpg": policy["desktop_anpg"]},
                        {"schema": "a2e.linux.probe.v2"}, {"operations": re.TIMED_OPS},
                        {"smoke": dict(re.SMOKE, setup_function="main")},
                        {"smoke": dict(re.SMOKE, script_sha256="1"*64)},
                        {"smoke": dict(re.SMOKE, sleep_ms=25.0)}, {"smoke": dict(re.SMOKE, sleep_ms=250)}):
            self.report["linux_probe"] = dict(policy, **changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "operations or descriptor"):
                re.admit(self.signed(), self.public)
        self.report["linux_probe"] = policy
        for invalid in ({}, None, {"TIME_SLEEP": True}, {"TIME_SLEEP": 0}):
            self.report["roles"]["desktop"]["opcodes"] = invalid
            with self.assertRaisesRegex(ValueError, "sleep opcode"):
                re.admit(self.signed(), self.public)

    def test_legacy_loopback_cannot_activate_startup_or_paired(self):
        self.install_editions(re.ROLES, loopback=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        self.report["linux_probe"] = re.probe_policy(re.digest(b"probe"), desktop, listener=server)
        admitted = re.admit(self.signed(), self.public)
        with patch.object(re.subprocess, "Popen") as start:
            for role, scenario in (("server", "startup"), ("desktop", "paired")):
                with self.assertRaisesRegex(ValueError, "no signed"):
                    re.call(*admitted, [role, "main"], scenario=scenario)
            start.assert_not_called()

    def test_signed_v4_binds_startup_and_paired_scope(self):
        self.install_editions(re.ROLES, loopback=True, startup=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        with self.assertRaisesRegex(ValueError, "requires a listener"):
            re.probe_policy("", desktop, startup=True)
        for adapter in ("", re.digest(b"probe")):
            policy = re.probe_policy(adapter, desktop, listener=server, startup=True)
            self.report["linux_probe"] = policy
            _, verified, spans = re.admit(self.signed(), self.public)
            self.assertEqual(verified["linux_probe"], policy)
            self.assertEqual(policy["schema"], "a2e.linux.probe.v4")
            self.assertEqual("paired_server" in policy, bool(adapter))
            self.assertEqual(bytes(spans[re.DATA + "server.anpg"]), server)
            self.assertEqual(bytes(spans[re.DATA + "desktop.anpg"]), desktop)
        for changes in ({"schema": "a2e.linux.probe.v3"}, {"operations": re.LOOPBACK_OPS},
                        *({"startup": dict(policy["startup"], **delta)} for delta in (
                            {"draws": True}, {"draws": 2}, {"random_bytes": 32}, {"root": "/"},
                            {"child": "other"}, {"git_candidates": ["/usr/local/bin/git"]})),
                        *({"paired_server": dict(policy["paired_server"], **delta)} for delta in (
                            {"role": "desktop"}, {"network": "host"}, {"profile": "daily"},
                            {"execution": "anpg-native-nil"}))):
            self.report["linux_probe"] = dict(policy, **changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "operations or descriptor"):
                re.admit(self.signed(), self.public)
        self.report["linux_probe"] = policy
        server_meta = self.report["roles"]["server"]
        sites = server_meta["interop_targets"]
        for target in set(re.STARTUP_OPS["server"]) - set(re.LOOPBACK_OPS["server"]):
            server_meta["interop_targets"] = [site for site in sites if site["target"] != target]
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "edition inventory"):
                re.admit(self.signed(), self.public)

    def test_v5_is_required_to_activate_either_catalog_fixture(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        with self.assertRaisesRegex(ValueError, "requires startup"):
            re.probe_policy("", desktop, listener=server, catalog=True)
        # Stop inside the real dispatcher before os.unshare or any child process.
        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace"), \
                patch.object(probe, "private_loopback", side_effect=RuntimeError("signed loopback")) as isolate, \
                patch.object(re.subprocess, "Popen") as start:
            for adapter in ("", re.digest(b"probe")):
                self.report["linux_probe"] = re.probe_policy(adapter, desktop, listener=server, startup=True)
                v4 = re.admit(self.signed(), self.public)
                for scenario in ("catalog", "catalog-seeded"):
                    with self.subTest(scenario=scenario, adapter=adapter), self.assertRaisesRegex(
                            ValueError, "no signed catalog"):
                        re.call(*v4, ["server", "main"], scenario=scenario)
                isolate.assert_not_called()
                policy = re.probe_policy(adapter, desktop, listener=server, startup=True, catalog=True)
                self.report["linux_probe"] = policy
                v5 = re.admit(self.signed(), self.public)
                self.assertEqual(v5[1]["linux_probe"]["schema"], "a2e.linux.probe.v5")
                self.assertEqual(v5[1]["linux_probe"]["catalog"]["fixtures"], ["catalog", "catalog-seeded"])
                self.assertEqual(struct.unpack_from("<Q", v5[2][re.DATA + "server.anpg"], 48)[0], 2)
                self.assertEqual(bytes(v5[2][re.DATA + "server.anpg"]), server)
                self.assertEqual(policy["listener_anpg"], re.clock_descriptor(server))
                self.assertEqual("paired_server" in policy, bool(adapter))
                for scenario in ("catalog", "catalog-seeded"):
                    with self.subTest(scenario=scenario, adapter=adapter), self.assertRaisesRegex(
                            RuntimeError, "signed loopback"):
                        re.call(*v5, ["server", "main"], scenario=scenario)
                    isolate.assert_called_once_with()
                    isolate.reset_mock()
            start.assert_not_called()

    def test_signed_v5_checks_catalog_policy_and_real_intrinsic_inventory(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        policy = re.probe_policy(re.digest(b"probe"), desktop, listener=server, startup=True, catalog=True)
        self.report["linux_probe"] = policy
        re.admit(self.signed(), self.public)
        expected = {"file.list_verified_rooted_directory", "file.inspect_verified_rooted_directory",
                    "file.read_owned_rooted_snapshot", "random.bytes", "checksum.sha256_hex"}
        self.assertEqual(set(policy["operations"]["server"]) - set(re.STARTUP_OPS["server"]), expected)
        missing = {key: value for key, value in policy.items() if key != "catalog"}
        deltas = ({"fixtures": ["catalog"]}, {"fixtures": ["catalog", "catalog-seeded", "daily"]},
                  {"path": "/state"}, {"limit": 4097}, {"reply_bytes": 4096}, {"missing": []},
                  {"snapshot_bytes": 2048}, {"journal_bytes": 32}, {"draws": True}, {"draws": 2},
                  {"settings": "/state/other"}, {"lock": ".server.lock"}, {"checksum": "arbitrary"})
        changed = [missing, dict(policy, schema="a2e.linux.probe.v4"), dict(policy, operations=re.STARTUP_OPS),
                   dict(policy, listener_anpg=server.hex())]
        changed.extend(dict(policy, catalog=dict(policy["catalog"], **delta)) for delta in deltas)
        changed.extend(dict(policy, catalog={k: v for k, v in policy["catalog"].items() if k != field})
                       for field in policy["catalog"])
        root = self.path.parent
        (root / "libexec").mkdir()
        (root / "libexec/reliquary.pub").write_bytes(self.public)
        archive = root / "test.re"

        def refuse_before_launch(message):
            archive.write_bytes(self.signed())
            for scenario in ("catalog", "catalog-seeded"):
                with self.assertRaisesRegex(ValueError, message):
                    re.main(["probe", str(archive), "server", scenario])

        with patch.object(re, "ROOT", root), patch.object(re, "call") as launch, \
                patch.object(re.subprocess, "Popen") as start:
            for case, replacement in enumerate(changed):
                self.report["linux_probe"] = replacement
                with self.subTest(case=case):
                    refuse_before_launch("operations or descriptor")
            self.report["linux_probe"] = policy
            meta = self.report["roles"]["server"]
            sites = meta["interop_targets"]
            for target in expected:
                for wrong in ([], [{"namespace": "std_time", "target": target, "sites": 1}]):
                    meta["interop_targets"] = [s for s in sites if s["target"] != target] + wrong
                    with self.subTest(target=target, wrong=wrong):
                        refuse_before_launch("edition inventory")
            launch.assert_not_called()
            start.assert_not_called()

    def test_v6_is_required_to_activate_either_settings_fixture(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        with self.assertRaisesRegex(ValueError, "requires catalog"):
            re.probe_policy("", desktop, listener=server, startup=True, settings=True)
        fixtures = ["settings", "settings-reopen"]
        # Use the same editions for both policies. A declared site alone cannot
        # authorize either fixture. Stop the accepted requests before unshare.
        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace"), \
                patch.object(probe, "private_loopback", side_effect=RuntimeError("signed loopback")) as isolate, \
                patch.object(re.subprocess, "Popen") as start:
            for adapter in ("", re.digest(b"probe")):
                v5 = re.probe_policy(adapter, desktop, listener=server, startup=True, catalog=True)
                self.report["linux_probe"] = v5
                previous = re.admit(self.signed(), self.public)
                with patch.object(probe, "probe") as dispatch:
                    for scenario in fixtures:
                        with self.subTest(scenario=scenario, adapter=adapter), self.assertRaisesRegex(
                                ValueError, "no signed settings"):
                            re.call(*previous, ["server", "main"], scenario=scenario)
                    dispatch.assert_not_called()
                isolate.assert_not_called()
                self.report["linux_probe"] = re.probe_policy(adapter, desktop, listener=server, startup=True,
                                                            catalog=True, settings=True)
                admitted = re.admit(self.signed(), self.public)
                policy = admitted[1]["linux_probe"]
                self.assertEqual(policy["schema"], "a2e.linux.probe.v6")
                self.assertEqual(policy["settings"], {
                    "fixtures": fixtures, "path": "/state/dimension-settings/settings.bin",
                    "read_limit": 262144, "reopen": "same-inode-read-only",
                    "create_sha256": re.digest(INITIAL_STORE), "replace_sha256": re.digest(MIGRATION_STORE)})
                self.assertEqual(policy["operations"]["desktop"], v5["operations"]["desktop"])
                self.assertEqual(policy["desktop_anpg"], re.clock_descriptor(desktop) if adapter else "")
                self.assertEqual(policy["listener_anpg"], re.clock_descriptor(server))
                self.assertEqual("paired_server" in policy, bool(adapter))
                for role, raw in zip(re.ROLES, (server, desktop), strict=True):
                    self.assertEqual(bytes(admitted[2][re.DATA + role + ".anpg"]), raw)
                    self.assertEqual(struct.unpack_from("<Q", raw, 48)[0], 2)
                for scenario in fixtures:
                    with self.subTest(scenario=scenario, adapter=adapter), self.assertRaisesRegex(
                            RuntimeError, "signed loopback"):
                        re.call(*admitted, ["server", "main"], scenario=scenario)
                    isolate.assert_called_once_with()
                    isolate.reset_mock()
            start.assert_not_called()

    def test_signed_v6_checks_settings_scope_and_server_intrinsic_inventory(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        policy = re.probe_policy(re.digest(b"probe"), desktop, listener=server, startup=True,
                                 catalog=True, settings=True)
        expected = ["file.write_bytes_durable", "file.is_private_regular_file",
                    "file.read_regular_bytes", "file.file_lock_is_held"]
        self.assertEqual(policy["operations"]["server"], re.CATALOG_OPS["server"] + expected)
        scope = policy["settings"]
        deltas = ({"fixtures": ["settings"]}, {"fixtures": ["settings", "settings-reopen", "daily"]},
                  {"path": "/state/settings.bin"}, {"read_limit": 262145}, {"read_limit": 262144.0},
                  {"reopen": "read-write"}, {"create_sha256": scope["replace_sha256"]},
                  {"replace_sha256": scope["create_sha256"]}, {"extra": True})
        changed = [{key: value for key, value in policy.items() if key != "settings"},
                   dict(policy, schema="a2e.linux.probe.v5"), dict(policy, operations=re.CATALOG_OPS),
                   dict(policy, operations=dict(policy["operations"], desktop=re.CATALOG_OPS["desktop"] + expected)),
                   dict(policy, catalog=dict(policy["catalog"], lock="other.lock")),
                   dict(policy, listener_anpg=server.hex())]
        changed.extend(dict(policy, settings=dict(scope, **delta)) for delta in deltas)
        changed.extend(dict(policy, settings={k: v for k, v in scope.items() if k != field}) for field in scope)
        for case, replacement in enumerate(changed):
            self.report["linux_probe"] = replacement
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "operations or descriptor"):
                re.admit(self.signed(), self.public)

        self.report["linux_probe"] = policy
        meta = self.report["roles"]["server"]
        sites = meta["interop_targets"]
        for target in expected:
            for wrong in ([], [{"namespace": "std_time", "target": target, "sites": 1}]):
                meta["interop_targets"] = [s for s in sites if s["target"] != target] + wrong
                with self.subTest(target=target, wrong=wrong), self.assertRaisesRegex(ValueError, "edition inventory"):
                    re.admit(self.signed(), self.public)

    def test_v7_is_required_to_activate_relay_with_unchanged_v6_operations(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(listener=server, startup=True, catalog=True)
        with self.assertRaisesRegex(ValueError, "requires settings"):
            re.probe_policy("", desktop, **base, relay=True)
        scope = {"fixtures": ["relay", "relay-reopen"], "random_bytes": 8, "draws": 1,
                 "runtime": "/runtime", "home": "/home",
                 "sdk_candidates": ["/home/Desktop/exec-nil-framework/sdk/nilcompiler",
                                    "/home/exec-nil-framework/sdk/nilcompiler"],
                 "missing": ["model-download-location", "goetic-preferences.json"]}
        # All images declare the same random.hex site. Only the new signed
        # scope can authorize the later draw, even without a WebView adapter.
        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace"), \
                patch.object(probe, "private_loopback", side_effect=RuntimeError("signed loopback")) as isolate, \
                patch.object(re.subprocess, "Popen") as start:
            for adapter in ("", re.digest(b"probe")):
                previous = re.probe_policy(adapter, desktop, **base, settings=True)
                v1 = {"schema": "a2e.linux.probe.v1", "adapter_sha256": adapter,
                      "operations": re.PROBE_OPS if adapter else dict(re.PROBE_OPS, desktop=[])}
                older = (v1, re.probe_policy(adapter, desktop), re.probe_policy(adapter, desktop, listener=server),
                         re.probe_policy(adapter, desktop, listener=server, startup=True),
                         re.probe_policy(adapter, desktop, **base), previous)
                with patch.object(probe, "probe") as dispatch:
                    for version, policy in enumerate(older, 1):
                        self.report["linux_probe"] = policy
                        admitted = re.admit(self.signed(), self.public)
                        self.assertEqual(policy["schema"], f"a2e.linux.probe.v{version}")
                        for scenario in scope["fixtures"]:
                            with self.subTest(version=version, scenario=scenario, adapter=adapter), \
                                    self.assertRaisesRegex(ValueError, "no signed relay scenario"):
                                re.call(*admitted, ["server", "main"], scenario=scenario)
                    dispatch.assert_not_called()
                isolate.assert_not_called()

                self.report["linux_probe"] = re.probe_policy(adapter, desktop, **base, settings=True, relay=True)
                v7 = re.admit(self.signed(), self.public)
                expected = dict(previous, schema="a2e.linux.probe.v7", relay=scope)
                self.assertEqual(re.canonical(v7[1]["linux_probe"]), re.canonical(expected))
                for role in re.ROLES:
                    key = re.DATA + role + ".anpg"
                    self.assertEqual(v7[2][key], self.files[key])
                    self.assertEqual(struct.unpack_from("<Q", v7[2][key], 48)[0], 2)
                with patch.object(probe, "probe") as dispatch:
                    for scenario in scope["fixtures"]:
                        with self.subTest(scenario=scenario, adapter=adapter), self.assertRaisesRegex(
                                ValueError, "no signed relay scenario"):
                            re.call(*v7, ["desktop", "main"], scenario=scenario)
                    dispatch.assert_not_called()
                for scenario in (*previous["settings"]["fixtures"], *scope["fixtures"]):
                    with self.subTest(scenario=scenario, adapter=adapter):
                        with self.assertRaisesRegex(RuntimeError, "signed loopback"):
                            re.call(*v7, ["server", "main"], scenario=scenario)
                        isolate.assert_called_once_with()
                    isolate.reset_mock()
            start.assert_not_called()

    def test_signed_v7_checks_relay_scope_and_inherited_server_sites_before_launch(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        policy = re.probe_policy(re.digest(b"probe"), desktop, listener=server, startup=True,
                                 catalog=True, settings=True, relay=True)
        scope = policy["relay"]
        deltas = ({"fixtures": ["relay"]}, {"fixtures": ["relay", "relay-reopen", "daily"]},
                  {"random_bytes": 24}, {"random_bytes": 8.0}, {"draws": True}, {"draws": 2},
                  {"runtime": "/tmp"}, {"home": "/root"}, {"sdk_candidates": ["/usr/bin/nilcompiler"]},
                  {"sdk_candidates": scope["sdk_candidates"][::-1]}, {"missing": []}, {"extra": True})
        changes = [dict(policy, schema="a2e.linux.probe.v6"), dict(policy, listener_anpg=server.hex()),
                   dict(policy, settings=dict(policy["settings"], reopen="read-write")),
                   dict(policy, startup=dict(policy["startup"], random_bytes=8)),
                   dict(policy, operations=dict(re.SETTINGS_OPS, server=re.SETTINGS_OPS["server"] + ["random.hex"]))]
        changes.extend({k: v for k, v in policy.items() if k != key} for key in ("settings", "relay"))
        changes.extend(dict(policy, relay=dict(scope, **delta)) for delta in deltas)
        changes.extend(dict(policy, relay={k: v for k, v in scope.items() if k != key}) for key in scope)

        root = self.path.parent
        (root / "libexec").mkdir()
        (root / "libexec/reliquary.pub").write_bytes(self.public)
        archive = root / "test.re"

        def refuse(message):
            archive.write_bytes(self.signed())
            for scenario in scope["fixtures"]:
                with self.assertRaisesRegex(ValueError, message):
                    re.main(["probe", str(archive), "server", scenario])

        with patch.object(re, "ROOT", root), patch.object(re, "call") as launch:
            for index, changed in enumerate(changes):
                self.report["linux_probe"] = changed
                with self.subTest(index=index):
                    refuse("operations or descriptor")
            self.report["linux_probe"] = policy
            meta = self.report["roles"]["server"]
            sites = meta["interop_targets"]
            for target in ("random.hex", "file.is_private_directory", "file.inspect_rooted_directory",
                           "file.is_executable", "file.probe_verified_rooted_path", "file.file_lock_is_held"):
                for wrong in ([], [{"namespace": "std_time", "target": target, "sites": 1}]):
                    meta["interop_targets"] = [site for site in sites if site["target"] != target] + wrong
                    with self.subTest(target=target, wrong=wrong):
                        refuse("edition inventory")
            launch.assert_not_called()

    def test_signed_pattern_helper_requires_relay_and_server_search_site(self):
        base = dict(startup=True, catalog=True, settings=True)
        digest = re.digest(b"pattern helper")
        # A relay without this intrinsic can still exercise its other operations.
        self.install_editions(re.ROLES, loopback=True, **base)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        self.report["linux_probe"] = re.probe_policy("", desktop, listener=server, **base, relay=True)
        re.admit(self.signed(), self.public)
        with self.assertRaises(ValueError):
            re.probe_policy("", desktop, listener=server, **base, pattern=digest)
        self.report["linux_probe"] = re.probe_policy("", desktop, listener=server, **base, relay=True,
                                                       pattern=digest)
        with self.assertRaisesRegex(ValueError, "edition inventory"):
            re.admit(self.signed(), self.public)

        self.install_editions(re.ROLES, loopback=True, **base, pattern=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        for adapter in ("", re.digest(b"provider")):
            plain = re.probe_policy(adapter, desktop, listener=server, **base, relay=True)
            policy = re.probe_policy(adapter, desktop, listener=server, **base, relay=True, pattern=digest)
            self.assertNotIn("pattern_sha256", plain)
            self.assertNotIn("regex.search", plain["operations"]["server"])
            ops = dict(plain["operations"], server=plain["operations"]["server"] + ["regex.search"])
            self.assertEqual(policy, dict(plain, operations=ops, pattern_sha256=digest))
            for valid in (plain, policy):
                self.report["linux_probe"] = valid
                self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], valid)
            previous = re.probe_policy(adapter, desktop, listener=server, **base)
            changed = [dict(previous, pattern_sha256=digest), dict(plain, pattern_sha256=digest),
                       dict(plain, operations=ops), dict(policy, operations=dict(
                           ops, desktop=ops["desktop"] + ["regex.search"]))]
            changed.extend(dict(policy, pattern_sha256=value)
                           for value in ("", digest[:-1], digest + "0", digest.upper(), "z" * 64, True, None, 0))
            for index, altered in enumerate(changed):
                self.report["linux_probe"] = altered
                with self.subTest(adapter=adapter, index=index), self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)

        self.report["linux_probe"] = policy
        inventory = self.report["roles"]["server"]["interop_targets"]
        site, = [s for s in inventory if s["target"] == "regex.search"]
        site["namespace"] = "std_time"
        with self.assertRaisesRegex(ValueError, "edition inventory"):
            re.admit(self.signed(), self.public)

    def test_engine_movie_and_health_require_their_signed_version_and_server_role(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        adapter = re.digest(b"provider")
        pattern = re.digest(b"pattern")
        base = dict(listener=server, startup=True, catalog=True)
        relay = dict(base, settings=True, relay=True)
        v7 = re.probe_policy(adapter, desktop, **relay, pattern=pattern)
        earlier = ({"schema": "a2e.linux.probe.v1", "adapter_sha256": adapter, "operations": re.PROBE_OPS},
                   re.probe_policy(adapter, desktop), re.probe_policy(adapter, desktop, listener=server),
                   re.probe_policy(adapter, desktop, listener=server, startup=True),
                   re.probe_policy(adapter, desktop, **base),
                   re.probe_policy(adapter, desktop, **base, settings=True),
                   re.probe_policy(adapter, desktop, **relay), v7)
        engine = re.probe_policy(adapter, desktop, **relay, pattern=pattern, engine=True)
        movie = re.probe_policy(adapter, desktop, **relay, pattern=pattern, engine=True, movie=True)
        health = re.probe_policy(adapter, desktop, **relay, pattern=pattern, engine=True, movie=True, health=True)
        self.assertEqual(engine, dict(v7, schema="a2e.linux.probe.v8", engine=engine["engine"]))
        operations = dict(engine["operations"],
                          server=[*engine["operations"]["server"], "net.wait", "net.next_ready"])
        self.assertEqual(movie, dict(engine, schema="a2e.linux.probe.v9", movie=movie["movie"],
                                     operations=operations))
        self.assertEqual(movie["operations"]["server"][-3:], ["regex.search", "net.wait", "net.next_ready"])
        appended = [name for name, _, _ in HEALTH_SITES]
        self.assertEqual(health, dict(movie, schema="a2e.linux.probe.v10", health=health["health"],
                                      operations=dict(operations, server=[*operations["server"], *appended])))
        self.assertEqual(health["listener_anpg"], movie["listener_anpg"])
        for policy in (*earlier, engine):
            self.assertNotIn("net.wait", policy["operations"]["server"])
            self.assertNotIn("net.next_ready", policy["operations"]["server"])
        # v7 with a signed matcher already has every server interop v8 uses.
        # Neither v7 nor v8 grants the movie paths or its larger call limit.
        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace"), \
                patch.object(probe, "probe") as dispatch:
            for family, current, old in (("engine", engine, earlier), ("movie", movie, (*earlier, engine)),
                                         ("health", health, (*earlier, engine, movie))):
                fixtures = [family, family + "-reopen"]
                self.assertEqual(current[family]["fixtures"], fixtures)
                for policy in (*old, current):
                    self.report["linux_probe"] = policy
                    admitted = re.admit(self.signed(), self.public)
                    role = "desktop" if policy is current else "server"
                    for scenario in fixtures:
                        with self.subTest(schema=policy["schema"], scenario=scenario, role=role), \
                                self.assertRaisesRegex(ValueError, f"no signed {family} scenario"):
                            re.call(*admitted, [role, "main"], scenario=scenario)
            dispatch.assert_not_called()

    def test_signed_engine_scope_fixes_environment_paths_and_helper(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True, pattern=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        options = dict(listener=server, startup=True, catalog=True, settings=True, relay=True, engine=True)
        with self.assertRaisesRegex(ValueError, "requires the relay pattern adapter"):
            re.probe_policy("", desktop, **options)
        policy = re.probe_policy("", desktop, **options, pattern=re.digest(b"pattern"))
        self.report["linux_probe"] = policy
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        scope = policy["engine"]
        deltas = ({"fixtures": ["engine"]}, {"fixtures": ["engine", "engine-reopen", "daily"]},
                  {"keyring": "auto"}, {"keyring": False}, {"search_path": "/tmp:/usr/bin:/bin"},
                  {"beholdd": scope["beholdd"][::-1]}, {"manifest": "/home/manifest.json"},
                  {"read_limit": 65537}, {"read_limit": 65536.0}, {"missing": []},
                  {"tools": ["git", "gh", "sh"]}, {"extra": True})
        changes = [dict(policy, schema="a2e.linux.probe.v7"), dict(policy, listener_anpg=server.hex()),
                   dict(policy, pattern_sha256=""), dict(policy, pattern_sha256="z" * 64),
                   dict(policy, relay=dict(policy["relay"], home="/root")),
                   dict(policy, operations=dict(re.SETTINGS_OPS, desktop=[]))]
        changes.extend({k: v for k, v in policy.items() if k != key} for key in ("engine", "relay", "pattern_sha256"))
        changes.extend(dict(policy, engine=dict(scope, **delta)) for delta in deltas)
        changes.extend(dict(policy, engine={k: v for k, v in scope.items() if k != key}) for key in scope)
        for index, change in enumerate(changes):
            self.report["linux_probe"] = change
            with self.subTest(index=index), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
        self.report["linux_probe"] = policy
        role = self.report["roles"]["server"]
        sites = role["interop_targets"]
        for target in ("regex.search", "file.is_executable", "file.exists", "file.read_regular_bytes"):
            role["interop_targets"] = [site for site in sites if site["target"] != target]
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "edition inventory"):
                re.admit(self.signed(), self.public)

    def test_signed_movie_scope_pins_call_limit_paths_and_inherited_authority(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        options = dict(listener=server, startup=True, catalog=True, settings=True, relay=True, movie=True)
        pattern = re.digest(b"matcher")
        with self.assertRaisesRegex(ValueError, "movie requires engine"):
            re.probe_policy("", desktop, **options, pattern=pattern)
        with self.assertRaisesRegex(ValueError, "requires the relay pattern adapter"):
            re.probe_policy("", desktop, **options, engine=True)
        policy = re.probe_policy("", desktop, **options, pattern=pattern, engine=True)
        self.report["linux_probe"] = policy
        admitted = re.admit(self.signed(), self.public)[1]["linux_probe"]
        self.assertEqual(admitted, policy)
        scope = admitted["movie"]
        self.assertEqual(scope, {
            "fixtures": ["movie", "movie-reopen"], "call_limit": 8192,
            "clock_limit": 96, "local_limit": 256,
            "missing": ["/state/movie-generator-binding.json", "/state/movie-comfy-binding.json",
                        "/state/movie-video-endpoint-binding.json"],
            "rooted_missing": ["/state/universes", "/state/node-agent"],
            "profile_missing": ["/state/desktop-avatar.json", "/state/features.json",
                                "/state/local-providers.json"],
            "wait": {"timeout_ms": 100, "count": 1, "ready": 0},
        })
        deltas = ({"fixtures": ["movie"]}, {"fixtures": ["movie", "movie-reopen", "daily"]},
                  {"call_limit": 8191}, {"call_limit": 8193}, {"call_limit": 8192.0},
                  {"clock_limit": 97}, {"clock_limit": 96.0}, {"local_limit": 257}, {"local_limit": 256.0},
                  {"missing": scope["missing"][::-1]}, {"missing": scope["missing"][:-1]},
                  {"missing": [*scope["missing"], "/state/other.json"]},
                  {"rooted_missing": scope["rooted_missing"][::-1]}, {"rooted_missing": ["/state"]},
                  {"profile_missing": scope["profile_missing"][::-1]},
                  {"profile_missing": [*scope["profile_missing"], "/state/other.json"]}, {"extra": True})
        wait_changes = ({"timeout_ms": 101}, {"timeout_ms": 100.0}, {"count": 2}, {"count": True},
                        {"ready": 1}, {"ready": False}, {"extra": True})
        changes = [dict(policy, schema="a2e.linux.probe.v8"), dict(policy, listener_anpg=server.hex()),
                   dict(policy, pattern_sha256=""), dict(policy, engine=dict(policy["engine"], keyring="auto")),
                   dict(policy, operations=dict(re.SETTINGS_OPS, desktop=[]))]
        changes.extend({k: v for k, v in policy.items() if k != key}
                       for key in ("movie", "engine", "relay", "pattern_sha256"))
        changes.extend(dict(policy, movie=dict(scope, **delta)) for delta in deltas)
        changes.extend(dict(policy, movie=dict(scope, wait=dict(scope["wait"], **delta)))
                       for delta in wait_changes)
        changes.extend(dict(policy, movie={k: v for k, v in scope.items() if k != key}) for key in scope)
        for index, change in enumerate(changes):
            self.report["linux_probe"] = change
            with self.subTest(index=index), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)

    def test_wait_and_next_ready_require_v9_server_sites_and_exact_operation_order(self):
        options = dict(startup=True, catalog=True, settings=True)
        self.install_editions(re.ROLES, loopback=True, **options, pattern=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(options, listener=server, relay=True, pattern=re.digest(b"matcher"), engine=True)
        self.report["linux_probe"] = re.probe_policy("", desktop, **base, movie=True)
        with self.assertRaisesRegex(ValueError, "edition inventory"):
            re.admit(self.signed(), self.public)

        self.install_editions(re.ROLES, loopback=True, **options, pattern=True, wait=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base["listener"] = server
        engine = re.probe_policy("", desktop, **base)
        movie = re.probe_policy("", desktop, **base, movie=True)
        operations = movie["operations"]
        targets = operations["server"]
        reordered = [*targets[:-3], "net.wait", "regex.search", "net.next_ready"]
        for policy, ops in ((engine, operations), (movie, engine["operations"]),
                            (movie, dict(operations, server=targets[:-1])),
                            (movie, dict(operations, server=[*targets[:-2], "net.next_ready"])),
                            (movie, dict(operations, server=[*targets[:-2], "net.next_ready", "net.wait"])),
                            (movie, dict(operations, server=reordered)),
                            (movie, dict(operations, server=[*targets, "net.wait"])),
                            (movie, dict(operations, desktop=["net.wait", "net.next_ready"]))):
            self.report["linux_probe"] = dict(policy, operations=ops)
            with self.subTest(schema=policy["schema"], ops=ops), self.assertRaisesRegex(
                    ValueError, "unknown Linux probe operations"):
                re.admit(self.signed(), self.public)
        self.report["linux_probe"] = movie
        inventory = self.report["roles"]["server"]["interop_targets"]
        for target in ("net.wait", "net.next_ready"):
            site, = [s for s in inventory if s["target"] == target]
            site["namespace"] = "std_time"
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "edition inventory"):
                re.admit(self.signed(), self.public)
            site["namespace"] = "intrinsic"

    def test_signed_health_scope_pins_one_request_and_inherits_the_idle_policy(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(listener=server, startup=True, catalog=True, settings=True, relay=True,
                    pattern=re.digest(b"matcher"), engine=True, health=True)
        with self.assertRaisesRegex(ValueError, "health requires movie"):
            re.probe_policy("", desktop, **base)
        policy = self.report["linux_probe"] = re.probe_policy("", desktop, **base, movie=True)
        _, admitted, spans = re.admit(self.signed(), self.public)
        self.assertEqual(struct.unpack_from("<Q", spans[re.DATA + "server.anpg"], 48), (2,))
        self.assertEqual(struct.unpack_from("<Q", bytes.fromhex(policy["listener_anpg"]), 48), (6,))
        self.assertEqual(admitted["linux_probe"], policy)
        scope = policy["health"]
        self.assertEqual(scope, {
            "fixtures": ["health", "health-reopen"], "call_limit": 8192, "clock_limit": 128, "local_limit": 256,
            "wait": {"timeout_ms": 100, "count": 2, "ready": 1},
            "request": {"method": "GET", "path": "/healthz", "max_bytes": 128},
            "response": {"status": 200, "max_bytes": 1024}, "clients": 1,
        })
        self.assertEqual(policy["movie"]["wait"], {"timeout_ms": 100, "count": 1, "ready": 0})
        self.assertEqual(policy["movie"]["clock_limit"], 96)
        changes = [dict(policy, schema="a2e.linux.probe.v9"), dict(policy, listener_anpg=server.hex()),
                   dict(policy, pattern_sha256=""), dict(policy, movie=dict(policy["movie"], clock_limit=128)),
                   dict(policy, movie=dict(policy["movie"], wait=scope["wait"]))]
        changes.extend({k: v for k, v in policy.items() if k != key}
                       for key in ("health", "movie", "engine", "relay", "pattern_sha256"))
        changes.extend(dict(policy, health={k: v for k, v in scope.items() if k != key}) for key in scope)
        for delta in ({"clients": True}, {"clients": 2}, {"call_limit": 8193}, {"clock_limit": 129},
                      {"local_limit": 257}, {"fixtures": ["health"]}, {"fixtures": ["health", "serve"]},
                      {"extra": False}):
            changes.append(dict(policy, health=dict(scope, **delta)))
        for section, deltas in (
                ("wait", ({"count": 3}, {"count": 2.0}, {"timeout_ms": 0}, {"ready": True}, {"ready": 0})),
                ("request", ({"method": "POST"}, {"path": "/"}, {"max_bytes": 129}, {"max_bytes": 128.0})),
                ("response", ({"status": 201}, {"status": 200.0}, {"max_bytes": 1025}, {"body": "test"}))):
            for delta in deltas:
                change = deepcopy(policy)
                change["health"][section].update(delta)
                changes.append(change)
        for index, change in enumerate(changes):
            self.report["linux_probe"] = change
            with self.subTest(index=index), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)

    def test_v11_widens_only_the_two_signed_local_limits(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(listener=server, startup=True, catalog=True, settings=True, relay=True,
                    pattern=re.digest(b"matcher"), engine=True, movie=True)
        with self.assertRaisesRegex(ValueError, "wide locals require health"):
            re.probe_policy("", desktop, **base, wide=True)
        for adapter in ("", re.digest(b"webview")):
            old = re.probe_policy(adapter, desktop, **base, health=True)
            encoded = re.canonical(old)
            wide = re.probe_policy(adapter, desktop, **base, health=True, wide=True)
            self.assertEqual(wide, dict(old, schema="a2e.linux.probe.v11",
                                        movie=dict(old["movie"], local_limit=288),
                                        health=dict(old["health"], local_limit=288)))
            self.assertEqual(re.canonical(old), encoded)
            for policy, expected, other in ((wide, 288, 256), (old, 256, 288)):
                self.report["linux_probe"] = policy
                self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
                for limits in ((expected, other), (other, expected), (other, other), (287, 287),
                               (289, 289), (float(expected), expected), (expected, str(expected))):
                    self.report["linux_probe"] = dict(policy, movie=dict(policy["movie"], local_limit=limits[0]),
                                                      health=dict(policy["health"], local_limit=limits[1]))
                    with self.subTest(schema=policy["schema"], limits=limits), self.assertRaisesRegex(
                            ValueError, "unknown Linux probe operations"):
                        re.admit(self.signed(), self.public)

    def test_v12_binds_two_sequential_exchanges_without_expanding_health(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(listener=server, startup=True, catalog=True, settings=True, relay=True,
                    pattern=re.digest(b"matcher"), engine=True, movie=True, health=True)
        with self.assertRaisesRegex(ValueError, "repeat requires wide locals"):
            re.probe_policy("", desktop, **base, repeat=True)
        old = re.probe_policy("", desktop, **base, wide=True)
        policy = re.probe_policy("", desktop, **base, wide=True, repeat=True)
        scope = dict(old["health"], fixtures=["repeat", "repeat-reopen"], clients=2,
                     wait={"timeout_ms": 100, "count": 4, "ready": 1},
                     step_limit=327680, call_limit=10240, clock_limit=192)
        self.assertEqual(policy, dict(old, schema="a2e.linux.probe.v12", repeat=scope))
        for profile, role in ((old, "server"), (policy, "desktop")):
            self.report["linux_probe"] = profile
            admitted = re.admit(self.signed(), self.public)
            with patch.object(re.subprocess, "Popen") as start:
                for name in scope["fixtures"]:
                    with self.assertRaisesRegex(ValueError, "no signed repeat"):
                        re.call(*admitted, [role, "main"], scenario=name)
                start.assert_not_called()

        changes = [dict(old, repeat=scope), dict(old, schema=policy["schema"]),
                   dict(policy, health=scope), dict(policy, repeat=old["health"])]
        changes.extend(dict(policy, repeat={k: v for k, v in scope.items() if k != key}) for key in scope)
        for key, value in (("clients", 1), ("clients", 3), ("clients", 2.0), ("local_limit", 289),
                           ("step_limit", 327681), ("clock_limit", 193), ("call_limit", 10241),
                           ("fixtures", ["repeat-reopen", "repeat"])):
            changes.append(dict(policy, repeat=dict(scope, **{key: value})))
        for section, delta in (("wait", {"count": 5}), ("wait", {"ready": 2}),
                               ("request", {"path": "/"}), ("request", {"max_bytes": 129}),
                               ("response", {"max_bytes": 1025})):
            changed = deepcopy(policy)
            changed["repeat"][section].update(delta)
            changes.append(changed)
        for change in changes:
            self.report["linux_probe"] = change
            with self.subTest(repeat=change.get("repeat")), self.assertRaisesRegex(
                    ValueError, "unknown Linux probe operations"):
                re.admit(self.signed(), self.public)

    def test_v13_binds_the_index_request_and_only_the_signed_renderer_entry(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True, renderer_index=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(listener=server, startup=True, catalog=True, settings=True, relay=True,
                    pattern=re.digest(b"matcher"), engine=True, movie=True, health=True, wide=True)
        with self.assertRaisesRegex(ValueError, "renderer index requires repeat"):
            re.probe_policy("", desktop, **base, renderer_index=True)
        old = re.probe_policy("", desktop, **base, repeat=True)
        policy = re.probe_policy("", desktop, **base, repeat=True, renderer_index=True)
        scope = dict(old["health"], fixtures=["index", "index-reopen"], step_limit=327680, cell_limit=10240,
                     call_limit=10240, clock_limit=192,
                     request={"method": "GET", "path": "/", "max_bytes": 128},
                     setup={"path": "/state/setup.json", "function": "antimatter__setup__default_setup"},
                     snapshot={"path": "/renderer/index.html", "max_bytes": 2048,
                               "read_limit": 2097152, "modified_ms": 1700000000000},
                     response={"status": 200, "max_bytes": 2816})
        ops = dict(old["operations"], server=[*old["operations"]["server"], "file.read_rooted_snapshot"])
        self.assertEqual(policy, dict(old, schema="a2e.linux.probe.v13", index=scope, operations=ops))
        for profile, role in ((old, "server"), (policy, "desktop")):
            self.report["linux_probe"] = profile
            admitted = re.admit(self.signed(), self.public)
            with patch.object(re.subprocess, "Popen") as start:
                for name in scope["fixtures"]:
                    with self.assertRaisesRegex(ValueError, "no signed index"):
                        re.call(*admitted, [role, "main"], scenario=name)
                start.assert_not_called()

        changes = [dict(old, index=scope), dict(policy, operations=old["operations"]),
                   dict(policy, repeat=scope), dict(policy, index=old["repeat"])]
        changes.extend(dict(policy, index={k: v for k, v in scope.items() if k != key}) for key in scope)
        for key, value in (("clients", True), ("clients", 2), ("cell_limit", 10241), ("fixtures", ["index", "serve"]),
                           ("step_limit", 327681), ("local_limit", 289), ("clock_limit", 193),
                           ("call_limit", 10241)):
            changes.append(dict(policy, index=dict(scope, **{key: value})))
        for section, delta in (("wait", {"count": 4}), ("request", {"method": "POST"}),
                               ("request", {"path": "/index.html"}), ("request", {"max_bytes": 129}),
                               ("setup", {"path": "/state/other"}), ("setup", {"function": "override"}),
                               ("snapshot", {"path": "/renderer/other"}), ("snapshot", {"max_bytes": 2049}),
                               ("snapshot", {"read_limit": 2097153}), ("snapshot", {"modified_ms": 0}),
                               ("response", {"status": 404}), ("response", {"max_bytes": 2817})):
            changed = deepcopy(policy)
            changed["index"][section].update(delta)
            changes.append(changed)
        for change in changes:
            self.report["linux_probe"] = change
            with self.subTest(index=change.get("index")), self.assertRaisesRegex(
                    ValueError, "unknown Linux probe operations"):
                re.admit(self.signed(), self.public)

        self.report["linux_probe"] = policy
        self.files[re.DATA + "renderer/assets/other.js"] = b"other"
        self.report["renderer"]["assets/other.js"] = re.digest(b"other")
        admitted = re.admit(self.signed(), self.public)

        def check_projection(bundle, root, receipt, report, role, scenario, command, snapshot, renderer):
            self.assertEqual(command[4].read_bytes(), bytes.fromhex(policy["listener_anpg"]))
            if scenario in scope["fixtures"]:
                self.assertEqual((root / re.DATA / "server.anpg").read_bytes(), server)
                self.assertEqual(renderer, {"index.html": b"renderer"})
            else:
                self.assertIsNone(renderer)
            return {"status": "blocked"}

        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace"), \
                patch.object(probe, "probe", side_effect=check_projection), patch("builtins.print"):
            for name in (*scope["fixtures"], "repeat", "health"):
                self.assertEqual(re.call(*admitted, ["server", "main"], scenario=name), 1)
        inventory = self.report["roles"]["server"]["interop_targets"]
        inventory[:] = [site for site in inventory if site["target"] != "file.read_rooted_snapshot"]
        with self.assertRaisesRegex(ValueError, "outside edition inventory"):
            re.admit(self.signed(), self.public)

    def install_assets(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True, renderer_index=True)
        index = (b'<script type="module" crossorigin src="/assets/main-01xY_z-C.js"></script>'
                 b'<link href="/assets/base-12345678.css" rel="stylesheet">'
                 b'<link rel="modulepreload" href="/assets/util-abcdefgh.js">'
                 b'<!-- <link rel="stylesheet" href="/assets/extra-01234567.css"> -->')
        files = {"index.html": index, "assets/main-01xY_z-C.js": b"main", "assets/util-abcdefgh.js": b"util",
                 "assets/base-12345678.css": b"css", "assets/extra-01234567.css": b"not linked"}
        for name, body in files.items():
            self.files[re.DATA + "renderer/" + name] = body
            self.report["renderer"][name] = re.digest(body)
        members = re.asset_members(index)
        self.assertEqual(members, ["assets/base-12345678.css", "assets/main-01xY_z-C.js", "assets/util-abcdefgh.js"])
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(listener=server, startup=True, catalog=True, settings=True, relay=True, engine=True,
                    pattern=re.digest(b"matcher"), movie=True, health=True, wide=True, repeat=True)
        with self.assertRaisesRegex(ValueError, "renderer assets require index"):
            re.probe_policy("", desktop, **base, asset_members=members)
        old = re.probe_policy("", desktop, **base, renderer_index=True)
        policy = self.report["linux_probe"] = re.probe_policy(
            "", desktop, **base, renderer_index=True, asset_members=members)
        self.assertEqual(policy, dict(old, schema="a2e.linux.probe.v14", asset=dict(re.ASSET_POLICY, members=members)))
        return old, policy, files

    def test_v14_binds_exact_assets_and_limits_even_with_a_valid_signature(self):
        old, policy, files = self.install_assets()
        re.admit(self.signed(), self.public)
        renderer = self.path.parent / "renderer"
        (renderer / "assets").mkdir(parents=True)
        for name, body in files.items():
            (renderer / name).write_bytes(body)
        scope = policy["asset"]
        check_assets(renderer, scope, policy["index"])
        members = scope["members"]
        changes = [{k: v for k, v in scope.items() if k != key} for key in scope]
        for key, value in (("clients", True), ("text_limit", 6291457), ("fixtures", ["asset"]),
                           ("members", []), ("members", members[1:]), ("members", members[::-1]),
                           ("members", members * 2), ("members", [*members, "assets/extra-01234567.css"])):
            changes.append(dict(scope, **{key: value}))
        for key, value in (("wait", {"count": 3}), ("snapshot", {"max_bytes": 2097153}),
                           ("request", {"path": "/"}), ("snapshot", {"path": "/renderer/index.html"}),
                           ("response", {"max_bytes": 2098177}), ("setup", {"path": "/state/other"})):
            changes.append(dict(scope, **{key: dict(scope[key], **value)}))
        for change in changes:
            self.report["linux_probe"] = dict(policy, asset=change)
            with self.subTest(scope=change):
                with self.assertRaisesRegex(ValueError, "unknown Linux probe operations"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_assets(renderer, change, policy["index"])
        for changed in (dict(old, asset=scope), dict(old, schema=policy["schema"])):
            self.report["linux_probe"] = changed
            with self.assertRaisesRegex(ValueError, "unknown Linux probe operations"):
                re.admit(self.signed(), self.public)

    def test_v14_refuses_missing_empty_oversize_and_retargeted_signed_assets(self):
        _, policy, files = self.install_assets()
        member = policy["asset"]["members"][0]
        name = re.DATA + "renderer/" + member
        for size in (1, 2097152, 0, 2097153):
            body = b"x" * size
            self.files[name] = body
            self.report["renderer"][member] = re.digest(body)
            with self.subTest(size=size):
                if 0 < size <= 2097152:
                    re.admit(self.signed(), self.public)
                else:
                    with self.assertRaisesRegex(ValueError, "invalid signed renderer asset"):
                        re.admit(self.signed(), self.public)
        del self.files[name], self.report["renderer"][member]
        with self.assertRaisesRegex(ValueError, "invalid signed renderer asset"):
            re.admit(self.signed(), self.public)
        index = files["index.html"].replace(member.encode(), b"assets/extra-01234567.css")
        self.files[re.DATA + "renderer/index.html"] = index
        self.report["renderer"]["index.html"] = re.digest(index)
        with self.assertRaisesRegex(ValueError, "unknown Linux probe operations"):
            re.admit(self.signed(), self.public)

    def test_asset_references_are_local_bounded_module_or_stylesheet_paths(self):
        link = b'<link rel="modulepreload" href="/assets/main-abcdefgh.js">'
        self.assertEqual(re.asset_members(link * 2), ["assets/main-abcdefgh.js"])
        for url in (b"", b"//example.org/assets/x-abcdefgh.js", b"https://example.org/x.js",
                    b"/assets/../main-abcdefgh.js", b"/assets/m%61in-abcdefgh.js",
                    b"/assets/x-abcdefgh.js?q=1", b"/assets/x-abcdefgh.js#anchor", b"assets/main-abcdefgh.js",
                    b"/assets/a/b-abcdefgh.js", b"/assets/-abcdefgh.js", b"/assets/main.js",
                    b"/assets/abc-abcdefg.js", b"/assets/name-abcdefgh.css", b"/assets/name-abcdefgh.png",
                    b"/assets/" + b"x" * 50 + b"-abcdefgh.js"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                re.asset_members(link + link.replace(b"/assets/main-abcdefgh.js", url))
        for invalid in (b"<html></html>", b"\xff", b'<script src="/assets/basic-abcdefgh.js"></script>',
                        b'<link rel="stylesheet">', link.replace(b"href", b"href=\"/a.js\" href")):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                re.asset_members(invalid)
        tags = [f"<link rel=modulepreload href=/assets/x-{i:08d}.js>".encode() for i in range(33)]
        self.assertEqual(len(re.asset_members(b"".join(tags[:-1]))), 32)
        with self.assertRaisesRegex(ValueError, "asset count"):
            re.asset_members(b"".join(tags))

    def test_v14_cli_projects_just_one_selected_asset_and_no_guest_argument(self):
        old, policy, files = self.install_assets()
        root = self.path.parent
        (root / "libexec").mkdir()
        (root / "libexec/reliquary.pub").write_bytes(self.public)
        archive = root / "test.re"
        archive.write_bytes(self.signed())

        def check_projection(bundle, folder, receipt, report, role, scenario, command, snapshot, renderer):
            self.assertEqual(command[5:], ["main"])
            self.assertEqual(command[4].read_bytes(), bytes.fromhex(policy["listener_anpg"]))
            self.assertEqual((folder / re.DATA / "server.anpg").read_bytes(), self.files[re.DATA + "server.anpg"])
            self.assertEqual(renderer, {selected: files[selected]})
            self.assertFalse((folder / re.DATA / "renderer").exists())
            return {"status": "blocked"}

        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace") as trace, \
                patch.object(re, "ROOT", root), patch.object(probe, "probe", side_effect=check_projection) as start, \
                patch("builtins.print"):
            for selected in policy["asset"]["members"]:
                for scenario in policy["asset"]["fixtures"]:
                    self.assertEqual(re.main(["probe", archive, "server", scenario, selected]), 1)
            self.assertEqual(start.call_count, 6)
            start.reset_mock()
            trace.reset_mock()
            for args in (("server", "asset"), ("server", "asset-reopen", ""), ("server", "asset", selected, selected),
                         ("desktop", "asset", selected), ("server", "index", selected), ("server", "health", selected),
                         ("server", "asset", "index.html"), ("server", "asset", "assets/extra-01234567.css"),
                         ("server", "asset", "/" + selected), ("server", "asset", "../" + selected)):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    re.main(["probe", archive, *args])
            self.report["linux_probe"] = old
            archive.write_bytes(self.signed())
            with self.assertRaisesRegex(ValueError, "no signed asset"):
                re.main(["probe", archive, "server", "asset", selected])
            trace.assert_not_called()
            start.assert_not_called()

    def install_session(self):
        _, old, files = self.install_assets()
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        base = dict(listener=server, startup=True, catalog=True, settings=True, relay=True, engine=True,
                    pattern=old["pattern_sha256"], movie=True, health=True, wide=True, repeat=True,
                    renderer_index=True, renderer_session=True)
        with self.assertRaisesRegex(ValueError, "session requires assets"):
            re.probe_policy("", desktop, **base)
        policy = self.report["linux_probe"] = re.probe_policy(
            "", desktop, **base, asset_members=old["asset"]["members"])
        self.assertEqual(policy, dict(old, schema="a2e.linux.probe.v15", session=policy["session"]))
        return old, policy, files

    def test_v15_binds_one_index_then_all_direct_assets_with_separate_session_limits(self):
        old, policy, files = self.install_session()
        re.admit(self.signed(), self.public)
        renderer = self.path.parent / "renderer"
        (renderer / "assets").mkdir(parents=True)
        for name, body in files.items():
            (renderer / name).write_bytes(body)
        scope = policy["session"]
        check_assets(renderer, policy["asset"], policy["index"])
        check_session(renderer, scope, policy["asset"])
        self.assertEqual(scope["clients"], 4)
        self.assertEqual(scope["wait"]["count"], 8)
        members = scope["members"]
        changes = [{k: v for k, v in scope.items() if k != key} for key in scope]
        changes.extend(dict(scope, **{k: v + 1}) for k, v in scope.items() if type(v) is int)
        changes.extend(dict(scope, **{k: v}) for k, v in (
            ("fixtures", ["session"]), ("clients", 4.0), ("members", members[1:]),
            ("members", members[::-1]), ("members", [*members, "assets/extra-01234567.css"]),
            ("wait", dict(scope["wait"], count=6)), ("request", dict(scope["request"], path="/")),
            ("snapshot", dict(scope["snapshot"], max_bytes=2097153))))
        for change in changes:
            self.report["linux_probe"] = dict(policy, session=change)
            with self.subTest(session=change):
                with self.assertRaisesRegex(ValueError, "unknown Linux probe operations"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_session(renderer, change, policy["asset"])
        for changed in (dict(old, session=scope), dict(old, schema=policy["schema"]), dict(policy, asset=scope)):
            self.report["linux_probe"] = changed
            with self.assertRaisesRegex(ValueError, "unknown Linux probe operations"):
                re.admit(self.signed(), self.public)

    def test_v15_counts_index_and_direct_assets_only_toward_aggregate_limits(self):
        old, policy, files = self.install_session()
        renderer = self.path.parent / "renderer"
        (renderer / "assets").mkdir(parents=True)

        def replace(name, body):
            self.files[re.DATA + "renderer/" + name] = body
            self.report["renderer"][name] = re.digest(body)
            (renderer / name).write_bytes(body)

        for name, body in files.items():
            replace(name, body)
        first, second, third = policy["asset"]["members"]
        replace(first, b"a" * (2 << 20))
        room = (2 << 20) - len(files["index.html"]) - len(files[third])
        replace(second, b"b" * room)
        check_session(renderer, policy["session"], policy["asset"])
        re.admit(self.signed(), self.public)
        replace(second, b"b" * (room + 1))
        with self.assertRaisesRegex(AssertionError, "total byte limit"):
            check_session(renderer, policy["session"], policy["asset"])
        with self.assertRaisesRegex(ValueError, "total byte limit"):
            re.admit(self.signed(), self.public)
        self.report["linux_probe"] = old
        re.admit(self.signed(), self.public)

        for count in (19, 20):
            members = [f"assets/x-{i:08d}.js" for i in range(count)]
            for name in members:
                replace(name, b"x")
            replace("index.html", "".join(f"<link rel=modulepreload href=/{m}>" for m in members).encode())
            asset = dict(policy["asset"], members=members)
            scope = dict(policy["session"], members=members, clients=count+1,
                         wait=dict(policy["session"]["wait"], count=2*(count+1)))
            self.report["linux_probe"] = dict(policy, asset=asset, session=scope)
            if count == 19:
                re.admit(self.signed(), self.public)
                check_session(renderer, scope, asset)
            else:
                with self.assertRaisesRegex(ValueError, "too many renderer session clients"):
                    re.admit(self.signed(), self.public)
                with self.assertRaisesRegex(AssertionError, "client count"):
                    check_session(renderer, scope, asset)

    def test_v15_cli_projects_only_session_inputs_without_guest_arguments(self):
        old, policy, files = self.install_session()
        root = self.path.parent
        (root / "libexec").mkdir()
        (root / "libexec/reliquary.pub").write_bytes(self.public)
        archive = root / "session.re"
        archive.write_bytes(self.signed())

        def check_projection(bundle, folder, receipt, report, role, scenario, command, snapshot, renderer):
            self.assertEqual(command[5:], ["main"])
            self.assertEqual(command[4].read_bytes(), bytes.fromhex(policy["listener_anpg"]))
            self.assertEqual((folder / re.DATA / "server.anpg").read_bytes(), self.files[re.DATA + "server.anpg"])
            self.assertEqual(list(renderer), ["index.html", *policy["asset"]["members"]])
            self.assertEqual(renderer, {name: files[name] for name in renderer})
            self.assertFalse((folder / re.DATA / "renderer").exists())
            return {"status": "blocked"}

        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace") as trace, \
                patch.object(re, "ROOT", root), patch.object(probe, "probe", side_effect=check_projection) as start, \
                patch("builtins.print"):
            for scenario in policy["session"]["fixtures"]:
                self.assertEqual(re.main(["probe", archive, "server", scenario]), 1)
            self.assertEqual(start.call_count, 2)
            start.reset_mock()
            trace.reset_mock()
            for scenario in policy["session"]["fixtures"]:
                for args in (("desktop", scenario), ("server", scenario, policy["asset"]["members"][0])):
                    with self.subTest(args=args), self.assertRaises(ValueError):
                        re.main(["probe", archive, *args])
            self.report["linux_probe"] = old
            archive.write_bytes(self.signed())
            for scenario in policy["session"]["fixtures"]:
                with self.assertRaisesRegex(ValueError, "no signed session"):
                    re.main(["probe", archive, "server", scenario])
            trace.assert_not_called()
            start.assert_not_called()

    def install_live(self):
        _, session, files = self.install_session()
        font = "assets/ussr-stencil-Cg3kV7Lg.ttf"
        files[font] = b"\x00\x01\x00\x00font"
        files["assets/base-12345678.css"] = (
            b'@font-face{src:url(/assets/ussr-stencil-Cg3kV7Lg.ttf) format("truetype")}'
            b'@font-face{src:URL( "/assets/ussr-stencil-Cg3kV7Lg.ttf" )}'
            b'@font-face{src:url(/assets/keyboard-dhYxGVVj.woff2)}'
            b'/* url(/assets/comment-01234567.ttf) */'
            b'a:before{content:"url(/assets/string-01234567.ttf)"}')
        files["assets/extra-01234567.css"] = b"@font-face{src:url(/assets/unlinked-01234567.ttf)}"
        renderer = self.path.parent / "renderer"
        (renderer / "assets").mkdir(parents=True)
        for name, body in files.items():
            self.files[re.DATA + "renderer/" + name] = body
            self.report["renderer"][name] = re.digest(body)
            (renderer / name).write_bytes(body)
        desktop = self.files[re.DATA + "desktop.anpg"]
        opts = dict(listener=self.files[re.DATA + "server.anpg"], startup=True, catalog=True, settings=True,
                    relay=True, pattern=session["pattern_sha256"], engine=True, movie=True, health=True,
                    wide=True, repeat=True, renderer_index=True, asset_members=session["asset"]["members"])
        adapter = re.digest(b"webview")
        for value, enabled in (("", True), (adapter, False)):
            with self.assertRaisesRegex(ValueError, "live renderer requires"):
                re.probe_policy(value, desktop, **opts, renderer_session=enabled, live_fonts=[font])
        old = re.probe_policy(adapter, desktop, **opts, renderer_session=True)
        policy = self.report["linux_probe"] = re.probe_policy(
            adapter, desktop, **opts, renderer_session=True, live_fonts=[font])
        self.assertEqual(policy, dict(old, schema="a2e.linux.probe.v16", live=policy["live"]))
        return old, policy, files, renderer, font

    def test_v16_requires_exact_live_contract_both_roles_and_no_extra_operations(self):
        old, policy, files, renderer, font = self.install_live()
        re.admit(self.signed(), self.public)
        scope = policy["live"]
        check_live(renderer, scope, old["session"])
        members = scope["members"]
        self.assertEqual(members, sorted([*old["session"]["members"], font]))
        self.assertEqual((scope["clients"], scope["wait"]["count"]), (5, 10))
        changes = [{k: v for k, v in scope.items() if k != key} for key in scope]
        changes.extend(dict(scope, **{k: v + 1}) for k, v in scope.items() if type(v) is int)
        changes.extend(dict(scope, **{k: v}) for k, v in (
            ("fixtures", ["live", "live-reopen"]), ("clients", 5.0), ("members", members[::-1]),
            ("members", old["session"]["members"]), ("members", [*members, "assets/extra-01234567.css"]),
            ("bridge", ["setup:get", "setup:set"]), ("ready", True), ("order", "any"),
            ("wait", dict(scope["wait"], count=8)), ("request", dict(scope["request"], method="POST")),
            ("snapshot", dict(scope["snapshot"], max_bytes=2097153))))
        for changed in changes:
            with self.subTest(live=changed):
                self.report["linux_probe"] = dict(policy, live=changed)
                with self.assertRaisesRegex(ValueError, "unknown Linux probe operations"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, old["session"])
        for changed in (dict(old, live=scope), dict(old, schema=policy["schema"]),
                        dict(policy, adapter_sha256=""), dict(policy, desktop_anpg=policy["listener_anpg"]),
                        dict(policy, listener_anpg=policy["desktop_anpg"]),
                        dict(policy, operations=dict(policy["operations"], desktop=[]))):
            self.report["linux_probe"] = changed
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
        self.report["linux_probe"] = policy
        for role in re.ROLES:
            with patch.dict(self.report["roles"][role], interop_targets=[]), \
                    self.assertRaisesRegex(ValueError, "outside edition inventory"):
                re.admit(self.signed(), self.public)

    def test_v16_checks_signed_css_font_paths_and_snapshot_limits(self):
        old, policy, files, renderer, font = self.install_live()

        def replace(name, body):
            self.files[re.DATA + "renderer/" + name] = body
            self.report["renderer"][name] = re.digest(body)
            (renderer / name).write_bytes(body)

        def refused(reason):
            with self.assertRaisesRegex(ValueError, reason):
                re.admit(self.signed(), self.public)
            with self.assertRaises(AssertionError):
                check_live(renderer, self.report["linux_probe"]["live"], old["session"])

        css = "assets/base-12345678.css"
        for path in ("../" + font, "/" + font + "?x", "/" + font + "#x", "/assets/a.ttf",
                     "//example.org/" + font, "/assets/sub/a-12345678.ttf", "/assets/" + "x" * 49 + "-01234567.ttf"):
            with self.subTest(path=path):
                replace(css, f"@font-face{{src:url('{path}')}}".encode())
                refused("invalid renderer font URL")
        replace(css, files[css])
        del self.files[re.DATA + "renderer/" + font], self.report["renderer"][font]
        (renderer / font).unlink()
        refused("invalid signed renderer font")
        for size in (0, (2 << 20) + 1):
            replace(font, b"x" * size)
            refused("invalid signed renderer font")
        replace(font, b"x" * (2 << 20))
        main = "assets/main-01xY_z-C.js"
        room = (2 << 20) - sum(len(files[name]) for name in ("index.html", *old["session"]["members"])
                               if name != main)
        replace(main, b"x" * room)
        re.admit(self.signed(), self.public)
        check_live(renderer, policy["live"], old["session"])
        replace(main, b"x" * (room + 1))
        refused("total byte limit")
        self.report["linux_probe"] = old
        re.admit(self.signed(), self.public)

    def test_live_guest_posts_do_not_change_the_static_file_bound(self):
        old, policy, files, renderer, font = self.install_live()
        css = "assets/base-12345678.css"
        for count in (16, 17):
            fonts = [f"assets/x-{i:08d}.ttf" for i in range(count)]
            changed = {name: b"x" for name in fonts}
            changed[css] = "".join(f"@font-face{{src:url('/{name}')}}" for name in fonts).encode()
            for name, body in changed.items():
                self.files[re.DATA + "renderer/" + name] = body
                self.report["renderer"][name] = re.digest(body)
                (renderer / name).write_bytes(body)
            clients = old["session"]["clients"] + count
            scope = dict(policy["live"], members=sorted([*old["session"]["members"], *fonts]),
                         clients=clients, wait=dict(policy["live"]["wait"], count=2 * clients))
            static = dict(policy, live=scope)
            surface = self.lambda_policy(static)
            layout = self.layout_policy(surface)
            completion = self.completion_policy(layout)
            history = self.history_policy(completion)
            edited = self.message_policy(history)
            checkpoint = self.checkpoint_policy(edited)
            draft = self.draft_policy(checkpoint)
            clear = self.clear_policy(draft)
            for candidate, posts in ((static, 0), (surface, 2), (layout, 3), (self.edit_policy(layout), 3),
                                     (completion, 3), (history, 3), (edited, 3), (checkpoint, 3),
                                     (draft, 3), (clear, 3), (self.stale_policy(clear), 3),
                                     (self.preserve_policy(clear), 3), (self.bookmark_policy(draft), 3),
                                     (self.unpin_policy(draft), 3), (self.revisions_policy(draft), 3),
                                     (self.multiline_policy(draft), 3), (self.escaped_policy(draft), 3),
                                     (self.renamed_policy(draft), 3), (self.stale_rename_policy(draft), 3),
                                     (self.stale_selection_policy(draft), 3), (self.empty_selection_policy(draft), 3),
                                     (self.fallback_policy(draft), 3), (self.switch_policy(draft), 3)):
                self.report["linux_probe"] = candidate
                live = candidate["live"]
                options = dict(lambda_desktop=posts >= 2, lambda_layout=posts == 3,
                               lambda_edit="edit" in live, setup_completion="completion" in live,
                               conversation_restart="history" in live, conversation_edit="history_edit" in live,
                               renderer_checkpoint="checkpoint" in live, conversation_draft="history_draft" in live,
                               clear_draft="history_clear" in live, stale_draft="history_clear" in live and "history_stale" in live,
                               preserve_clear=candidate["schema"] == "a2e.linux.probe.v28",
                               message_bookmark="history_bookmark" in live, remove_bookmark="history_unpin" in live,
                               draft_revisions="history_newer" in live,
                               multiline_draft=candidate["schema"] == "a2e.linux.probe.v32",
                               unicode_escapes=candidate["schema"] == "a2e.linux.probe.v33",
                               thread_rename=candidate["schema"] == "a2e.linux.probe.v34",
                               stale_rename=candidate["schema"] == "a2e.linux.probe.v35",
                               stale_selection=candidate["schema"] == "a2e.linux.probe.v36",
                               empty_selection=candidate["schema"] == "a2e.linux.probe.v37",
                               selection_fallback=candidate["schema"] == "a2e.linux.probe.v38",
                               selection_switch=candidate["schema"] == "a2e.linux.probe.v39")
                if clients == 20:
                    re.admit(self.signed(), self.public)
                    check_live(renderer, live, old["session"], **options)
                    self.assertEqual(live["clients"], 20 + posts)
                    self.assertEqual(live["wait"]["count"], 2 * (20 + posts))
                    if posts == 3:
                        reopened = 23 if "checkpoint" in live else 22
                        self.assertEqual(live["layout"]["reopen"]["clients"], reopened)
                        self.assertEqual(live["layout"]["reopen"]["waits"], 2 * reopened)
                else:
                    with self.assertRaisesRegex(ValueError, "too many live renderer clients"):
                        re.admit(self.signed(), self.public)
                    with self.assertRaisesRegex(AssertionError, "client count"):
                        check_live(renderer, live, old["session"], **options)

    def test_live_cli_projects_only_live_members_and_both_guest_descriptors(self):
        old, policy, files, _, font = self.install_live()
        root = self.path.parent
        (root / "libexec").mkdir()
        (root / "libexec/reliquary.pub").write_bytes(self.public)
        archive = root / "live.re"

        def check_projection(bundle, folder, receipt, report, role, scenario, command, snapshot, renderer):
            self.assertEqual((role, scenario), ("desktop", "live"))
            self.assertEqual(command[5:], ["main"])
            self.assertEqual(command[4].read_bytes(), bytes.fromhex(policy["desktop_anpg"]))
            data = folder / re.DATA
            for name in ("desktop.nil.lz4", "server.nil.lz4", "server.anpg"):
                self.assertEqual((data / name).read_bytes(), self.files[re.DATA + name])
            self.assertEqual((data / "server-listener.anpg").read_bytes(), bytes.fromhex(policy["listener_anpg"]))
            self.assertEqual(list(renderer), ["index.html", *policy["live"]["members"]])
            self.assertEqual(renderer, {name: files[name] for name in renderer})
            self.assertFalse((data / "renderer").exists())
            return {"status": "returned"}

        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace") as trace, \
                patch.object(re, "ROOT", root), patch.object(probe, "probe", side_effect=check_projection) as start, \
                patch("builtins.print"):
            surface = self.lambda_policy(policy)
            for candidate in (policy, surface, self.layout_policy(surface)):
                self.report["linux_probe"] = candidate
                archive.write_bytes(self.signed())
                self.assertEqual(re.main(["probe", archive, "desktop", "live"]), 0)
                start.assert_called_once()
                start.reset_mock()
                trace.reset_mock()
                for args in (("server", "live"), ("desktop", "live", font), ("server", "asset", font),
                             ("desktop", "live", "surface:get"), ("desktop", "live", "surface:commit-layout")):
                    with self.assertRaises(ValueError):
                        re.main(["probe", archive, *args])
                trace.assert_not_called()
                start.assert_not_called()
            self.report["linux_probe"] = old
            archive.write_bytes(self.signed())
            with self.assertRaisesRegex(ValueError, "no signed live"):
                re.main(["probe", archive, "desktop", "live"])
            trace.assert_not_called()
            start.assert_not_called()

    def install_profile(self):
        _, old, _, renderer, _ = self.install_live()
        live = dict(old["live"], bridge=["setup:get", "user:get"],
                    profile_function="antimatter__preferences__default_profile")
        policy = self.report["linux_probe"] = dict(old, schema="a2e.linux.probe.v17", live=live)
        return old, policy, renderer

    @staticmethod
    def lambda_policy(base):
        clients = base["live"]["clients"] + 2
        bridge = {"channels": ["surface:get", "surface:open-layout"], "method": "POST", "path": "/api/bridge",
                  "max_bytes": 256, "response_limit": 1024,
                  "missing": ["/state/desktop-surface.json", "/state/lambda-layout.json"]}
        live = dict(base["live"], clients=clients, wait=dict(base["live"]["wait"], count=2 * clients),
                    bridge=["setup:get", "user:get"], profile_function="antimatter__preferences__default_profile",
                    guest_bridge=bridge)
        return dict(base, schema="a2e.linux.probe.v18", live=live)

    @staticmethod
    def layout_policy(surface):
        previous = surface["live"]
        guest = dict(previous["guest_bridge"], max_bytes=4096,
                     channels=["surface:get", "surface:open-layout", "surface:commit-layout"])
        reopen = dict(clients=previous["clients"], waits=previous["wait"]["count"],
                      response_limit=4096, read_limit=921600)
        live = dict(previous, clients=previous["clients"] + 1, guest_bridge=guest,
                    wait=dict(previous["wait"], count=previous["wait"]["count"] + 2),
                    layout={"expected_version": 0, "max_bytes": 3072, "commits": 1, "reopen": reopen})
        operations = dict(surface["operations"], server=[*surface["operations"]["server"],
                                                         "file.create_verified_rooted_file",
                                                         "file.read_verified_rooted_snapshot_with_permissions"])
        return dict(surface, schema="a2e.linux.probe.v19", live=live, operations=operations)

    @staticmethod
    def edit_policy(layout):
        previous = layout["live"]
        edit = dict(clients=6, waits=12, member=previous["members"][0], expected_version=1,
                    commits=2, name="Plan", stale_name="Old!")
        operations = dict(layout["operations"], server=[*layout["operations"]["server"],
                                                        "file.rooted_stage_removal_open",
                                                        "file.rooted_stage_unlink_file"])
        return dict(layout, schema="a2e.linux.probe.v20", live=dict(previous, edit=edit), operations=operations)

    @staticmethod
    def completion_policy(layout):
        previous = layout["live"]
        completion = dict(clients=4, waits=8, member=previous["members"][0], name="Ada",
                          save=["user:set", "setup:complete"], read=["user:get", "setup:get"],
                          read_limit=32768, max_bytes=768, request_limit=256, response_limit=1024)
        operations = dict(layout["operations"], server=[*layout["operations"]["server"],
                                                        "file.read_versioned_rooted_snapshot",
                                                        "file.replace_versioned_owned_rooted_file"])
        return dict(layout, schema="a2e.linux.probe.v21", live=dict(previous, completion=completion),
                    operations=operations)

    def assert_server_operations(self, previous, policy):
        first, second = policy["operations"]["server"][-2:]
        ops = previous["operations"]
        for appended in ([], [first], [second], [second, first], [first, second, second]):
            self.report["linux_probe"] = dict(policy, operations=dict(ops, server=[*ops["server"], *appended]))
            with self.subTest(appended=appended), self.assertRaisesRegex(ValueError, "operations or descriptor"):
                re.admit(self.signed(), self.public)
        server = self.report["roles"]["server"]
        for op in (first, second):
            self.assertNotIn(op, ops["server"])
            for changed in (dict(previous, operations=dict(ops, server=[*ops["server"], op])),
                            dict(policy, operations=dict(policy["operations"], desktop=[*ops["desktop"], op]))):
                self.report["linux_probe"] = changed
                with self.assertRaisesRegex(ValueError, "operations or descriptor"):
                    re.admit(self.signed(), self.public)
            without = [site for site in server["interop_targets"] if site["target"] != op]
            with patch.dict(server, interop_targets=without):
                self.report["linux_probe"] = previous
                re.admit(self.signed(), self.public)
                self.report["linux_probe"] = policy
                with self.assertRaisesRegex(ValueError, "outside edition inventory"):
                    re.admit(self.signed(), self.public)

    def test_layout_and_edit_each_require_their_own_pair_of_server_operations(self):
        _, profile, _ = self.install_profile()
        surface = self.lambda_policy(profile)
        layout = self.layout_policy(surface)
        self.assert_server_operations(surface, layout)
        self.assert_server_operations(layout, self.edit_policy(layout))
        self.assert_server_operations(layout, self.completion_policy(layout))

    @staticmethod
    def history_policy(completion):
        live = completion["live"]
        history = {
            "member": live["members"][0], "save": ["conversations:load", "conversations:save"],
            "read": ["conversations:load"], "save_clients": 4, "read_clients": 3,
            "save_waits": 8, "read_waits": 6, "request_limit": 1024, "response_limit": 1024,
            "max_bytes": 768, "read_limit": 32505856, "drain_ms": 10000,
            "thread": {"id": "desk-1", "title": "A2E notebook", "messages": [],
                       "createdAt": 1700000000000, "pinnedAt": 1700000000001},
        }
        return dict(completion, schema="a2e.linux.probe.v22", live=dict(live, history=history))

    @staticmethod
    def message_policy(history):
        live = history["live"]
        edit = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": live["members"][0], "base_revision": 1, "request_limit": 1024, "response_limit": 1024,
            "message": {"id": "note-1", "role": "user", "content": "Keep this note after restart."},
            "stale_content": "Replace this with a stale note.",
        }
        return dict(history, schema="a2e.linux.probe.v23", live=dict(live, history_edit=edit))

    @staticmethod
    def checkpoint_policy(edited):
        live = deepcopy(edited["live"])
        live["layout"]["reopen"].update(clients=live["clients"], waits=2 * live["clients"])
        live["checkpoint"] = {
            "channel": "conversations:save", "mode": "receipt", "revision": 2, "requests": 1,
            "request_limit": 1024, "response_limit": 1024,
            "body_sha256": "912fc2e069e007523be7ad263010ba04f13c15e4ca69ec4eff53171d517eb231",
            "reply_sha256": "5def99c07e990a054c68bd2da389a3c0beea65c443bdf20a0385d1c9919afdda",
        }
        return dict(edited, schema="a2e.linux.probe.v24", live=live)

    @staticmethod
    def draft_policy(checkpoint):
        live = deepcopy(checkpoint["live"])
        live["history_draft"] = {
            "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
            "member": live["members"][0], "base_revision": 2, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024,
            "draft": {"text": "Keep this draft.", "attachments": []},
            "body_sha256": "0a21facf16f14157f0fc369bb95ee5e0384792fb8750740f0bcb6bc4abfb517c",
        }
        live["checkpoint"].update(
            revision=3,
            body_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
            reply_sha256="d4bda96f2055da1109941c01926d9821b5fc738c99245e4bff4fb02547320858",
        )
        return dict(checkpoint, schema="a2e.linux.probe.v25", live=live)

    @staticmethod
    def clear_policy(draft):
        live = deepcopy(draft["live"])
        live["history_clear"] = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": live["members"][0], "base_revision": 3, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024, "drafts": {},
            "body_sha256": "433af46d5b81463779464de9d4c9f82762a1d347ff3089b9e2c831ba04336a9f",
        }
        live["checkpoint"].update(
            revision=4,
            body_sha256="b0ad2fea077d6c3167a859e617bab92048e63ff1cca96027768815874232a665",
            reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f",
        )
        return dict(draft, schema="a2e.linux.probe.v26", live=live)

    @staticmethod
    def stale_policy(cleared):
        live = deepcopy(cleared["live"])
        live["history_stale"] = {
            "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
            "member": live["members"][0], "base_revision": 3, "current_revision": 4, "thread_revision": 2,
            "mode": "receipt", "request_limit": 1024, "response_limit": 1024,
            "body_sha256": "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
        }
        live["checkpoint"].update(
            revision=5,
            body_sha256="5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e",
            reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c",
        )
        return dict(cleared, schema="a2e.linux.probe.v27", live=live)

    def preserve_policy(self, cleared):
        live = deepcopy(cleared["live"])
        live["history_stale"] = dict(self.stale_policy(cleared)["live"]["history_stale"], allow_replace=False)
        return dict(cleared, schema="a2e.linux.probe.v28", live=live)

    def bookmark_policy(self, draft):
        live = deepcopy(draft["live"])
        live["history_bookmark"] = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": live["members"][0], "base_revision": 3, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024,
            "bookmark": {"id": "pin-note-1", "threadId": "desk-1", "messageId": "note-1",
                         "createdAt": 1700000000002, "snippet": "Keep this note after restart.", "sourceName": "Ada"},
            "body_sha256": "9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6",
            "delayed_sha256": draft["live"]["checkpoint"]["body_sha256"],
        }
        live["history_stale"] = dict(self.stale_policy(draft)["live"]["history_stale"], allow_replace=False)
        live["checkpoint"].update(
            revision=4,
            body_sha256="dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191",
            reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f",
        )
        return dict(draft, schema="a2e.linux.probe.v29", live=live)

    def unpin_policy(self, draft):
        live = self.bookmark_policy(draft)["live"]
        pinned = live["checkpoint"]["body_sha256"]
        live["history_bookmark"]["save"][1] = "conversations:load"
        del live["history_bookmark"]["delayed_sha256"]
        live["history_unpin"] = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": live["members"][0], "base_revision": 4, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024, "pinned": [],
            "body_sha256": "0f6380f18550dfe150631d9fa81bbbef3503bc2b35b8a7b576b2c9a809cd5b57",
            "delayed_sha256": pinned,
        }
        live["history_stale"].update(base_revision=4, current_revision=5, body_sha256=pinned)
        live["checkpoint"] = self.stale_policy(draft)["live"]["checkpoint"]
        return dict(draft, schema="a2e.linux.probe.v30", live=live)

    def revisions_policy(self, draft):
        live = self.preserve_policy(draft)["live"]
        live["history_newer"] = dict(
            live["history_draft"], base_revision=3, save=["conversations:save"] * 2,
            draft={"text": "This is a newer unsent message.", "attachments": []},
            body_sha256="cf849d576929d09309b22b10a4efe81ccfabddf1e8bc4bb16bab978374e21047",
            delayed_sha256=live["checkpoint"]["body_sha256"],
        )
        live["history_fresh"] = dict(
            live["history_draft"], base_revision=4,
            draft={"text": "Fresh edit after restart.", "attachments": []},
            body_sha256="f43646c792466eadf0976ac76a37be9091497fbccb276d5426d0f7b024b729ea",
        )
        live["checkpoint"].update(
            revision=5,
            body_sha256="a23bdf98a853dacd06988356e5a7cba6e2e9458f6a11034f50a381b369b3b55f",
            reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c",
        )
        return dict(draft, schema="a2e.linux.probe.v31", live=live)

    def multiline_policy(self, draft):
        live = self.revisions_policy(draft)["live"]
        live["history_fresh"].update(
            draft={"text": "Café 東京 📝\nSave \"cafe\u0301\" in C:\\notes", "attachments": []},
            body_sha256="53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930",
        )
        live["checkpoint"]["body_sha256"] = "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"
        return dict(draft, schema="a2e.linux.probe.v32", live=live)

    def escaped_policy(self, draft):
        profile = self.multiline_policy(draft)
        profile["schema"] = "a2e.linux.probe.v33"
        profile["live"]["history_fresh"]["body_sha256"] = (
            "0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192")
        return profile

    def renamed_policy(self, draft):
        profile = self.escaped_policy(draft)
        profile["schema"] = "a2e.linux.probe.v34"
        live = profile["live"]
        live["history_rename"] = dict(
            live["history_fresh"], base_revision=5, title="Café 東京 📝",
            body_sha256="5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212",
        )
        del live["history_rename"]["draft"]
        live["checkpoint"].update(
            revision=6,
            body_sha256="e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f",
            reply_sha256="782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1",
        )
        return profile

    def stale_rename_policy(self, draft):
        profile = self.renamed_policy(draft)
        profile["schema"] = "a2e.linux.probe.v35"
        live = profile["live"]
        live["history_rename_replay"] = dict(
            live["history_stale"], base_revision=5, current_revision=6, thread_revision=2, current_thread_revision=3,
            body_sha256="115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354", allow_replace=False,
        )
        return profile

    def stale_selection_policy(self, draft):
        profile = self.stale_rename_policy(draft)
        profile["schema"] = "a2e.linux.probe.v36"
        live = profile["live"]
        for phase, base, current, writable, digest in (
                ("history_select", 6, 6, True,
                 "c61b939f797839a9df91d5dcc3960307b187231a9d7ccdded5e6337b79dd435a"),
                ("history_selection_replay", 5, 7, False,
                 "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"),
                ("history_selection_omitted", 5, 7, False,
                 "c866731d5674006d27b658db573083fd4dabe54476b68e2c29c81d4e816ec00e"),
                ("history_selection_only", 5, 7, False,
                 "b3b6b24dc7fadefb3d8564b641e5de6bae2ef0893eee79faee665077c794e925"),
                ("history_selection_ordered", 5, 7, False,
                 "00913cc904daeb824676677ca7592f99422661e90d8d82aa9badff87bb0f8afb")):
            live[phase] = dict(
                save=["conversations:save", "conversations:load"], clients=4, waits=8,
                member=live["history_rename"]["member"], mode="receipt", request_limit=1024, response_limit=1024,
                base_revision=base, current_revision=current, active_thread_id="desk-2",
                allow_replace=writable, body_sha256=digest,
            )
        live["checkpoint"].update(
            revision=7,
            body_sha256="b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d",
            reply_sha256="514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4",
        )
        return profile

    def empty_selection_policy(self, draft):
        policy = self.stale_selection_policy(draft)
        policy["schema"] = "a2e.linux.probe.v37"
        live = policy["live"]
        live["history_select"]["body_sha256"] = "3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc"
        live["history_selection_ordered"]["body_sha256"] = "bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b"
        live["checkpoint"]["body_sha256"] = "a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032"
        return policy

    def switch_policy(self, draft):
        policy = self.stale_selection_policy(draft)
        policy["schema"] = "a2e.linux.probe.v39"
        live = policy["live"]
        live["history_switch"] = dict(
            live["history_select"], current_revision=7, base_revision=7, active_thread_id="desk-1",
            body_sha256="2613071c73ecdc16bd66dcf7b65e187908017f8e9154bb9ac6b30e6a81786f6d",
        )
        live["history_switch_replay"] = dict(
            live["history_selection_only"], current_revision=8, base_revision=7, active_thread_id="desk-1",
            body_sha256=live["checkpoint"]["body_sha256"],
        )
        live["checkpoint"].update(
            revision=8,
            body_sha256="3ea99ea4b12ab02e5fd63c89dd22e3944ab384c63132307b4e6dfc5c4f51baaa",
            reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1",
        )
        return policy

    def test_v39_binds_both_selection_edits_and_allows_only_the_current_one_to_publish(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        source = self.switch_policy(draft)
        self.report["linux_probe"] = source
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], source)
        check_live(renderer, source["live"], profile["session"], selection_switch=True)
        live = source["live"]
        for phase, field, value in (
                ("history_switch", "base_revision", 5), ("history_switch", "current_revision", 7.0),
                ("history_switch", "body_sha256", live["history_selection_only"]["body_sha256"]),
                ("history_switch", "active_thread_id", "desk-2"), ("history_switch", "allow_replace", False),
                ("history_switch_replay", "allow_replace", True), ("history_switch_replay", "base_revision", 8),
                ("history_switch_replay", "body_sha256", live["checkpoint"]["body_sha256"]),
                ("history_switch_replay", "active_thread_id", "desk-2"), ("checkpoint", "revision", 7),
                ("checkpoint", "allow_replace", True), ("checkpoint", "result_revision", 8),
                ("checkpoint", "body_sha256", live["history_switch_replay"]["body_sha256"])):
            changed = self.report["linux_probe"] = deepcopy(source)
            changed["live"][phase][field] = value
            with self.subTest(phase=phase, field=field), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed["live"], profile["session"], selection_switch=True)
        for prior in (self.stale_selection_policy(draft), self.empty_selection_policy(draft), self.fallback_policy(draft)):
            for old, new in ((prior, source), (source, prior)):
                self.report["linux_probe"] = dict(old, schema=new["schema"])
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)

    def fallback_policy(self, draft):
        policy = self.stale_selection_policy(draft)
        policy["schema"] = "a2e.linux.probe.v38"
        live = policy["live"]
        for phase in ("history_select", "history_selection_replay", "history_selection_omitted",
                      "history_selection_only", "history_selection_ordered"):
            live[phase]["active_thread_id"] = None
        live["history_select"]["body_sha256"] = "995f94a7af4ec2368089698e182c2cf3d97afb178c82d497fd5c47b766d2dd8b"
        live["checkpoint"].update(allow_replace=True, result_revision=8, active_thread_id="desk-2",
                                  reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1")
        return policy

    def test_v38_binds_null_on_all_five_turns_and_only_replaces_on_fallback(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        source = self.fallback_policy(draft)
        prior = self.stale_selection_policy(draft)
        self.report["linux_probe"] = source
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], source)
        check_live(renderer, source["live"], profile["session"], selection_fallback=True)
        for phase, field, value in (
                ("checkpoint", "result_revision", 7), ("checkpoint", "result_revision", 8.0),
                ("checkpoint", "active_thread_id", "desk-1"), ("checkpoint", "allow_replace", 1),
                ("checkpoint", "allow_replace", False),
                ("checkpoint", "reply_sha256", prior["live"]["checkpoint"]["reply_sha256"]),
                ("history_select", "body_sha256", prior["live"]["history_select"]["body_sha256"]),
                ("history_selection_only", "allow_replace", True),
                *((name, "active_thread_id", "desk-2") for name in source["live"] if name.startswith("history_select"))):
            changed = self.report["linux_probe"] = deepcopy(source)
            changed["live"][phase][field] = value
            with self.subTest(phase=phase, field=field, value=value), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed["live"], profile["session"], selection_fallback=True)
        for phase, field in (("history_select", "active_thread_id"), ("checkpoint", "allow_replace")):
            changed = self.report["linux_probe"] = deepcopy(source)
            del changed["live"][phase][field]
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
        for old, new in ((prior, source), (source, prior)):
            self.report["linux_probe"] = dict(old, schema=new["schema"])
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)

    def test_v37_cannot_substitute_a_populated_chat_or_accept_a_late_write(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        full, empty = self.stale_selection_policy(draft), self.empty_selection_policy(draft)
        for source, other in ((empty, full), (full, empty)):
            self.report["linux_probe"] = source
            self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], source)
            options = dict(stale_selection=True, empty_selection=source is empty)
            check_live(renderer, source["live"], profile["session"], **options)
            self.report["linux_probe"] = dict(source, schema=other["schema"])
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            for phase in ("history_select", "history_selection_ordered", "checkpoint"):
                changed = self.report["linux_probe"] = deepcopy(source)
                changed["live"][phase]["body_sha256"] = other["live"][phase]["body_sha256"]
                with self.subTest(schema=source["schema"], phase=phase), self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                    check_live(renderer, changed["live"], profile["session"], **options)
        for phase in ("history_selection_replay", "history_selection_omitted",
                      "history_selection_only", "history_selection_ordered"):
            changed = self.report["linux_probe"] = deepcopy(empty)
            changed["live"][phase]["allow_replace"] = True
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
        for flag in (True, 1, 0, None):
            with self.assertRaisesRegex(ValueError, "empty selection"):
                re.probe_policy("", self.files[re.DATA + "desktop.anpg"], empty_selection=flag)

    def test_v36_binds_one_selection_and_four_read_only_replays(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        previous = self.stale_rename_policy(draft)
        policy = self.report["linux_probe"] = self.stale_selection_policy(draft)
        live = policy["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], stale_selection=True)
        for source, target in ((previous, policy), (policy, previous)):
            self.report["linux_probe"] = dict(source, schema=target["schema"])
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, source["live"], profile["session"],
                           stale_rename=True, stale_selection=target is policy)
        for phase, field, value in (
                ("history_select", "base_revision", 5), ("history_select", "allow_replace", False),
                ("history_selection_replay", "allow_replace", True), ("history_selection_replay", "allow_replace", 0),
                ("history_selection_omitted", "body_sha256", live["history_selection_replay"]["body_sha256"]),
                ("history_selection_only", "current_revision", 7.0), ("history_selection_only", "clients", 5),
                ("history_selection_ordered", "active_thread_id", "desk-1"),
                ("history_selection_ordered", "thread_revision", 1),
                ("checkpoint", "body_sha256", live["history_select"]["body_sha256"]),
                ("checkpoint", "reply_sha256", previous["live"]["checkpoint"]["reply_sha256"])):
            changed = self.report["linux_probe"] = deepcopy(policy)
            changed["live"][phase][field] = value
            with self.subTest(phase=phase, field=field), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed["live"], profile["session"], stale_selection=True)
        for flag in (True, 1, 0, None):
            with self.assertRaisesRegex(ValueError, "stale selection"):
                re.probe_policy("", self.files[re.DATA + "desktop.anpg"], stale_selection=flag)

    def test_v35_requires_the_old_checkpoint_and_read_only_replay(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        previous = self.renamed_policy(draft)
        policy = self.report["linux_probe"] = self.stale_rename_policy(draft)
        live = policy["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], stale_rename=True)
        self.assertEqual({k: v for k, v in live.items() if k != "history_rename_replay"}, previous["live"])
        for source, target in ((previous, policy), (policy, previous)):
            self.report["linux_probe"] = dict(source, schema=target["schema"])
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, source["live"], profile["session"],
                           thread_rename=True, stale_rename=target is policy)
        for field, value in (("base_revision", 3), ("current_revision", 6.0), ("thread_revision", 3),
                             ("current_thread_revision", 2), ("allow_replace", True), ("allow_replace", 0),
                             ("allow_replace", None), ("save", ["conversations:save"] * 2),
                             ("body_sha256", live["history_stale"]["body_sha256"]),
                             ("body_sha256", live["history_rename"]["body_sha256"]),
                             ("body_sha256", live["checkpoint"]["body_sha256"])):
            changed = self.report["linux_probe"] = deepcopy(policy)
            replay = changed["live"]["history_rename_replay"]
            if value is None:
                del replay[field]
            else:
                replay[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed["live"], profile["session"], stale_rename=True)
        for flag in (True, 1, 0, None):
            with self.assertRaisesRegex(ValueError, "stale rename"):
                re.probe_policy("", self.files[re.DATA + "desktop.anpg"], stale_rename=flag)

    def test_v34_requires_a_separate_rename_at_store_five_and_thread_two(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        previous = self.escaped_policy(draft)
        policy = self.report["linux_probe"] = self.renamed_policy(draft)
        live = policy["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], thread_rename=True)
        self.assertEqual(previous["live"]["history_fresh"], live["history_fresh"])
        for source, target in ((previous, policy), (policy, previous)):
            self.report["linux_probe"] = dict(source, schema=target["schema"])
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, source["live"], profile["session"],
                           unicode_escapes=True, thread_rename=target is policy)
        for phase, field, value in (
                ("history_rename", "title", "Cafe\u0301 東京 📝"), ("history_rename", "base_revision", 5.0),
                ("history_rename", "thread_revision", 3), ("history_rename", "draft", {}),
                ("history_rename", "body_sha256", live["checkpoint"]["body_sha256"]),
                ("checkpoint", "body_sha256", live["history_rename"]["body_sha256"]),
                ("checkpoint", "reply_sha256", previous["live"]["checkpoint"]["reply_sha256"]),
                ("checkpoint", "revision", 5)):
            changed = self.report["linux_probe"] = deepcopy(policy)
            changed["live"][phase][field] = value
            with self.subTest(phase=phase, field=field), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed["live"], profile["session"], thread_rename=True)
        for flag in (True, 1, 0, None):
            with self.assertRaisesRegex(ValueError, "thread rename"):
                re.probe_policy("", self.files[re.DATA + "desktop.anpg"], thread_rename=flag)

    def test_v33_binds_the_escaped_save_and_the_same_raw_browser_checkpoint(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        previous = self.multiline_policy(draft)
        policy = self.report["linux_probe"] = self.escaped_policy(draft)
        live = policy["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], unicode_escapes=True)
        self.assertEqual(previous["live"]["checkpoint"], live["checkpoint"])
        self.assertEqual(previous["live"]["history_fresh"]["draft"], live["history_fresh"]["draft"])
        for source, target in ((previous, policy), (policy, previous)):
            self.report["linux_probe"] = dict(source, schema=target["schema"])
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, source["live"], profile["session"],
                           multiline_draft=True, unicode_escapes=target is policy)
        for phase in ("history_newer", "history_fresh", "checkpoint"):
            changed = deepcopy(policy)
            changed["live"][phase]["body_sha256"] = previous["live"]["history_fresh"]["body_sha256"]
            self.report["linux_probe"] = changed
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed["live"], profile["session"], unicode_escapes=True)
        for flag in (True, 1, 0, None):
            with self.assertRaisesRegex(ValueError, "Unicode escapes"):
                re.probe_policy("", self.files[re.DATA + "desktop.anpg"], unicode_escapes=flag)

    def test_v32_binds_exact_utf8_edit_and_browser_checkpoint(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        previous = self.revisions_policy(draft)
        policy = self.report["linux_probe"] = self.multiline_policy(draft)
        live, old = policy["live"], previous["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], draft_revisions=True, multiline_draft=True)
        for flag in (True, 1, None):
            with self.assertRaisesRegex(ValueError, "multiline draft"):
                re.probe_policy("", self.files[re.DATA + "desktop.anpg"], multiline_draft=flag)
        fresh = live["history_fresh"]
        edit = fresh["draft"]
        changes = [dict(live, history_fresh=old["history_fresh"]), dict(live, checkpoint=old["checkpoint"]),
                   dict(live, history_fresh=dict(fresh, body_sha256=old["history_fresh"]["body_sha256"]))]
        for before, after in (("\n", "\r\n"), ("e\u0301", "é"), ("é", "e\u0301"), ("📝", "🗒"), ("\\", "/")):
            changed = dict(edit, text=edit["text"].replace(before, after))
            changes.append(dict(live, history_fresh=dict(fresh, draft=changed)))
        for changed in changes:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed, profile["session"], draft_revisions=True, multiline_draft=True)
        for source, target in ((previous, policy), (policy, previous)):
            self.report["linux_probe"] = dict(source, schema=target["schema"])
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)

    def test_v31_binds_both_edits_the_replay_and_the_fresh_checkpoint(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        policy = self.report["linux_probe"] = self.revisions_policy(draft)
        live = policy["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], draft_revisions=True)
        with self.assertRaisesRegex(ValueError, "draft revisions"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], draft_revisions=True)
        newer, fresh, replay = (live[k] for k in ("history_newer", "history_fresh", "history_stale"))
        for changed in [dict(live, checkpoint=self.unpin_policy(draft)["live"]["checkpoint"]),
                        dict(live, history_newer=dict(newer, delayed_sha256=fresh["body_sha256"])),
                        dict(live, history_newer=dict(newer, save=fresh["save"])),
                        dict(live, history_fresh=dict(fresh, base_revision=4.0)),
                        dict(live, history_fresh=dict(fresh, draft=newer["draft"])),
                        dict(live, history_fresh=dict(fresh, body_sha256=live["checkpoint"]["body_sha256"])),
                        dict(live, history_stale=dict(replay, allow_replace=0)),
                        dict(live, history_stale=dict(replay, current_revision=5)),
                        dict(live, history_clear=self.clear_policy(draft)["live"]["history_clear"]),
                        *({k: v for k, v in live.items() if k != omit}
                          for omit in ("history_draft", "history_newer", "history_stale", "history_fresh"))]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            with self.assertRaisesRegex(AssertionError, "wrong live renderer policy"):
                check_live(renderer, changed, profile["session"], draft_revisions=True)

    def test_v30_requires_readback_before_removal_and_the_old_pinned_save_twice(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        prior = self.bookmark_policy(draft)
        restored = self.stale_policy(self.clear_policy(draft))
        policy = self.report["linux_probe"] = self.unpin_policy(draft)
        live = policy["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], remove_bookmark=True)
        with self.assertRaisesRegex(ValueError, "bookmark removal"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], remove_bookmark=True)
        removal, replay = live["history_unpin"], live["history_stale"]
        self.assertEqual(live["checkpoint"], restored["live"]["checkpoint"])
        changes = [dict(removal, **{key: value}) for key, value in (
            ("pinned", [live["history_bookmark"]["bookmark"]]), ("base_revision", 4.0),
            ("thread_revision", 3), ("body_sha256", removal["delayed_sha256"]),
            ("delayed_sha256", live["history_bookmark"]["body_sha256"]),
            ("save", replay["save"]), ("mode", "snapshot"), ("allow_replace", True))]
        for changed in [prior["live"], restored["live"], dict(live, history_bookmark=prior["live"]["history_bookmark"]),
                        dict(live, history_stale=prior["live"]["history_stale"]),
                        dict(live, history_stale=dict(replay, allow_replace=0)),
                        dict(live, checkpoint=prior["live"]["checkpoint"]),
                        *(dict(live, history_unpin=change) for change in changes),
                        *({k: v for k, v in live.items() if k != omit}
                          for omit in ("history_unpin", "history_bookmark", "history_stale"))]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(unpin=changed.get("history_unpin")):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], remove_bookmark=True)
        for old in (prior, restored):
            self.report["linux_probe"] = dict(old, live=live)
            with self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)

    def test_v29_binds_the_bookmark_both_delayed_saves_and_the_reopened_checkpoint(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        draft = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        previous = self.preserve_policy(self.clear_policy(draft))
        policy = self.report["linux_probe"] = self.bookmark_policy(draft)
        live = policy["live"]
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        check_live(renderer, live, profile["session"], message_bookmark=True)
        with self.assertRaisesRegex(ValueError, "bookmark requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], message_bookmark=True)
        turn = live["history_bookmark"]
        pin, replay, checkpoint = turn["bookmark"], live["history_stale"], live["checkpoint"]
        mutations = [dict(turn, bookmark=dict(pin, **{key: value})) for key, value in (
            ("id", "desk-1"), ("messageId", "note-2"), ("threadId", "desk-2"), ("sourceName", ""),
            ("snippet", "edited"), ("createdAt", float(pin["createdAt"])), ("pinnedAt", 1))]
        mutations.extend(dict(turn, **{key: value}) for key, value in (
            ("delayed_sha256", turn["body_sha256"]), ("body_sha256", checkpoint["body_sha256"]),
            ("base_revision", 4), ("thread_revision", 2.0), ("save", replay["save"]), ("waits", 10),
            ("request_limit", 1025), ("response_limit", 1025), ("mode", "snapshot"), ("drafts", {})))
        for changed in [previous["live"], dict(live, history_clear=previous["live"]["history_clear"]),
                        dict(live, checkpoint=previous["live"]["checkpoint"]),
                        dict(live, checkpoint=dict(checkpoint, body_sha256=turn["body_sha256"])),
                        dict(live, history_stale=dict(replay, allow_replace=0)),
                        dict(live, history_stale=dict(replay, body_sha256=turn["body_sha256"])),
                        *(dict(live, history_bookmark=change) for change in mutations),
                        *({k: v for k, v in live.items() if k != omit}
                          for omit in ("history_bookmark", "history_draft", "history_stale"))]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], message_bookmark=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], preserve_clear=True)

    def test_v28_replay_cannot_replace_the_clear_or_claim_a_new_checkpoint(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        cleared = self.clear_policy(self.draft_policy(self.checkpoint_policy(self.message_policy(history))))
        previous = self.stale_policy(cleared)
        policy = self.report["linux_probe"] = self.preserve_policy(cleared)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], preserve_clear=True)
        with self.assertRaisesRegex(ValueError, "preserving a clear requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], preserve_clear=True)
        stale = live["history_stale"]
        mutations = [dict(stale, allow_replace=value) for value in (True, 0, 0.0, None, "false")]
        mutations.extend([previous["live"]["history_stale"], dict(stale, current_revision=5),
                          dict(stale, body_sha256=live["checkpoint"]["body_sha256"])])
        for changed in [cleared["live"], previous["live"], dict(live, checkpoint=previous["live"]["checkpoint"]),
                        *(dict(live, history_stale=change) for change in mutations)]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(stale=changed.get("history_stale"), checkpoint=changed["checkpoint"]):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], preserve_clear=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], stale_draft=True)

    def test_v27_binds_the_delayed_save_to_the_cleared_revision(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        previous = self.clear_policy(self.draft_policy(self.checkpoint_policy(self.message_policy(history))))
        policy = self.report["linux_probe"] = self.stale_policy(previous)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], stale_draft=True)
        with self.assertRaisesRegex(ValueError, "stale draft requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], stale_draft=True)
        stale = live["history_stale"]
        mutations = [{k: v for k, v in stale.items() if k != key} for key in stale]
        mutations.extend(dict(stale, **{k: v}) for k, v in (
            ("base_revision", 3.0), ("base_revision", 4), ("current_revision", 3), ("current_revision", 4.0),
            ("thread_revision", True), ("thread_revision", 3), ("save", stale["save"][::-1]),
            ("save", live["history_clear"]["save"]), ("mode", "snapshot"), ("clients", 5), ("waits", 8.0),
            ("request_limit", 2048), ("response_limit", 1025), ("member", "index.html"), ("extra", 0),
            ("body_sha256", live["checkpoint"]["body_sha256"]), ("body_sha256", live["history_clear"]["body_sha256"])))
        for changed in [previous["live"], {k: v for k, v in live.items() if k != "history_clear"},
                        dict(live, checkpoint=previous["live"]["checkpoint"]),
                        dict(live, checkpoint=dict(live["checkpoint"], body_sha256=stale["body_sha256"])),
                        *(dict(live, history_stale=change) for change in mutations)]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(stale=changed.get("history_stale"), checkpoint=changed["checkpoint"]):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], stale_draft=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], clear_draft=True)

    def test_v26_binds_the_clear_retry_and_the_distinct_reopened_save(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        previous = self.draft_policy(self.checkpoint_policy(self.message_policy(history)))
        policy = self.report["linux_probe"] = self.clear_policy(previous)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], clear_draft=True)
        with self.assertRaisesRegex(ValueError, "clearing requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], clear_draft=True)
        clear = live["history_clear"]
        mutations = [{k: v for k, v in clear.items() if k != key} for key in clear]
        mutations.extend(dict(clear, **{k: v}) for k, v in (
            ("base_revision", 3.0), ("base_revision", 4), ("thread_revision", True), ("thread_revision", 3),
            ("save", ["conversations:save"]), ("save", live["history_draft"]["save"]), ("mode", "snapshot"),
            ("clients", 5), ("waits", 10), ("request_limit", 2048), ("response_limit", 1024.0),
            ("body_sha256", live["checkpoint"]["body_sha256"]), ("drafts", []),
            ("drafts", {"desk-1": live["history_draft"]["draft"]}), ("member", "index.html"), ("extra", 0)))
        for changed in [previous["live"], {k: v for k, v in live.items() if k != "history_draft"},
                        dict(live, checkpoint=previous["live"]["checkpoint"]),
                        dict(live, checkpoint=dict(live["checkpoint"], body_sha256=clear["body_sha256"])),
                        *(dict(live, history_clear=change) for change in mutations)]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(clear=changed.get("history_clear"), checkpoint=changed["checkpoint"]):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], clear_draft=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], conversation_draft=True)

    def test_v25_preserves_thread_revision_and_binds_both_draft_saves(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        previous = self.checkpoint_policy(self.message_policy(history))
        policy = self.report["linux_probe"] = self.draft_policy(previous)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], conversation_draft=True)
        with self.assertRaisesRegex(ValueError, "draft requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], conversation_draft=True)
        options = live["history_draft"]
        mutations = [{k: v for k, v in options.items() if k != key} for key in options]
        mutations.extend(dict(options, **{k: v}) for k, v in (
            ("base_revision", True), ("base_revision", 2.0), ("base_revision", 3), ("thread_revision", 3),
            ("save", options["save"][::-1]), ("mode", "snapshot"), ("clients", 5), ("waits", 8.0),
            ("body_sha256", live["checkpoint"]["body_sha256"]), ("member", "index.html"), ("extra", 0),
            ("request_limit", 2048), ("response_limit", 1025), ("draft", {"text": "Keep this draft."}),
            ("draft", dict(options["draft"], attachments=["anything"])), ("draft", dict(options["draft"], text=""))))
        for changed in [previous["live"], dict(live, checkpoint=previous["live"]["checkpoint"]),
                        dict(live, checkpoint=dict(live["checkpoint"], body_sha256=options["body_sha256"])),
                        *(dict(live, history_draft=change) for change in mutations)]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(draft=changed.get("history_draft"), checkpoint=changed["checkpoint"]):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], conversation_draft=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], renderer_checkpoint=True)

    def test_v24_binds_one_unchanged_renderer_checkpoint_to_the_reopened_browser(self):
        _, profile, renderer = self.install_profile()
        history = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        previous = self.message_policy(history)
        policy = self.report["linux_probe"] = self.checkpoint_policy(previous)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], renderer_checkpoint=True)
        with self.assertRaisesRegex(ValueError, "checkpoint requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], renderer_checkpoint=True)
        options = live["checkpoint"]
        mutations = [{k: v for k, v in options.items() if k != key} for key in options]
        mutations.extend(dict(options, **{k: v}) for k, v in (
            ("channel", "conversations:load"), ("mode", "snapshot"), ("requests", True),
            ("requests", 2), ("revision", 2.0), ("revision", 1), ("body_sha256", options["reply_sha256"]),
            ("reply_sha256", "f" * 64), ("request_limit", 1025), ("response_limit", 4096), ("extra", 0)))
        for changed in [previous["live"], dict(live, layout=previous["live"]["layout"]),
                        *(dict(live, checkpoint=change) for change in mutations)]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(checkpoint=changed.get("checkpoint")):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], renderer_checkpoint=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], conversation_edit=True)

    def test_v23_pins_the_message_and_stale_alternative_to_the_same_revision(self):
        _, profile, renderer = self.install_profile()
        previous = self.history_policy(self.completion_policy(self.layout_policy(self.lambda_policy(profile))))
        policy = self.report["linux_probe"] = self.message_policy(previous)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], conversation_edit=True)
        with self.assertRaisesRegex(ValueError, "conversation edit requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], conversation_edit=True)
        edit = live["history_edit"]
        changes = [{k: v for k, v in edit.items() if k != key} for key in edit]
        changes.extend(dict(edit, **{k: v}) for k, v in (
            ("save", live["history"]["save"]), ("clients", 4.0), ("waits", 10), ("base_revision", True),
            ("base_revision", 2), ("request_limit", 1025), ("response_limit", 2048), ("member", "index.html"),
            ("extra", 1), ("stale_content", edit["message"]["content"])))
        changes.extend(dict(edit, message=dict(edit["message"], **{k: v})) for k, v in (
            ("id", "note-2"), ("content", "other"), ("role", "assistant"), ("extra", 1)))
        for changed in [previous["live"], *(dict(live, history_edit=change) for change in changes)]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(edit=changed.get("history_edit")):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], conversation_edit=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], conversation_restart=True)

    def test_v22_binds_one_history_patch_and_the_readback_without_new_operations(self):
        _, profile, renderer = self.install_profile()
        completion = self.completion_policy(self.layout_policy(self.lambda_policy(profile)))
        policy = self.report["linux_probe"] = self.history_policy(completion)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], conversation_restart=True)
        with self.assertRaisesRegex(ValueError, "conversation restart requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], conversation_restart=True)
        history = live["history"]
        changes = [{k: v for k, v in history.items() if k != key} for key in history]
        changes.extend(dict(history, **{k: v}) for k, v in (
            ("save_clients", 4.0), ("read_clients", 4), ("read_waits", 8), ("save_waits", 6),
            ("max_bytes", 769), ("request_limit", 2048), ("response_limit", 1023),
            ("save", history["save"][::-1]), ("read", history["save"]), ("read_limit", 768),
            ("extra", True), ("drain_ms", 8000), ("member", "index.html")))
        changes.extend(dict(history, thread=dict(history["thread"], **{k: v})) for k, v in (
            ("id", "desk-2"), ("title", "Draft"), ("createdAt", 0), ("pinnedAt", None), ("messages", [{}])))
        for change in [completion["live"], *(dict(live, history=item) for item in changes)]:
            self.report["linux_probe"] = dict(policy, live=change)
            with self.subTest(change=change.get("history")):
                with self.assertRaises(ValueError):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, change, profile["session"], conversation_restart=True)
        self.report["linux_probe"] = dict(completion, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)

    def test_v21_pins_both_profile_turns_and_excludes_layout_edits(self):
        _, profile, renderer = self.install_profile()
        layout = self.layout_policy(self.lambda_policy(profile))
        policy = self.report["linux_probe"] = self.completion_policy(layout)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], setup_completion=True)
        with self.assertRaisesRegex(ValueError, "setup completion requires"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], setup_completion=True)
        completion = live["completion"]
        changes = [{k: v for k, v in completion.items() if k != key} for key in completion]
        changes.extend(dict(completion, **{key: value}) for key, value in (
            ("clients", 5), ("waits", 8.0), ("read_limit", 65536), ("member", "index.html"),
            ("max_bytes", 769), ("request_limit", 1024), ("response_limit", 2048), ("name", "Eve"),
            ("save", completion["save"][::-1]), ("read", completion["save"]), ("extra", True)))
        mix = dict(live, edit=self.edit_policy(layout)["live"]["edit"])
        for change in [layout["live"], mix, *(dict(live, completion=item) for item in changes)]:
            self.report["linux_probe"] = dict(policy, live=change)
            with self.subTest(change=change.get("completion")):
                with self.assertRaisesRegex(ValueError, "operations or descriptor"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, change, profile["session"], setup_completion=True)
        self.report["linux_probe"] = dict(layout, live=live)
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)

    def test_v20_pins_the_middle_server_requests_and_both_names(self):
        _, profile, renderer = self.install_profile()
        layout = self.layout_policy(self.lambda_policy(profile))
        policy = self.report["linux_probe"] = self.edit_policy(layout)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], lambda_edit=True)
        with self.assertRaisesRegex(ValueError, "Lambda edit requires Lambda layout"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], lambda_edit=True)
        edit = live["edit"]
        changes = [{k: v for k, v in edit.items() if k != key} for key in edit]
        changes.extend(dict(edit, **{key: value}) for key, value in (
            ("clients", 7), ("waits", 12.0), ("waits", 10), ("member", "index.html"),
            ("member", live["members"][1]), ("expected_version", True), ("expected_version", 2),
            ("commits", 1), ("commits", 3), ("name", "Desk"), ("stale_name", "Plan"), ("extra", True)))
        for changed in [layout["live"], *(dict(live, edit=value) for value in changes)]:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(edit=changed.get("edit")):
                with self.assertRaisesRegex(ValueError, "operations or descriptor"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], lambda_edit=True)
        self.report["linux_probe"] = dict(layout, live=live)
        with self.assertRaisesRegex(ValueError, "operations or descriptor"):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], lambda_layout=True)

    def test_v19_requires_a_second_launch_with_two_reads_and_no_second_commit(self):
        _, profile, renderer = self.install_profile()
        policy = self.layout_policy(self.lambda_policy(profile))
        live = policy["live"]
        layout = live["layout"]
        reopen = layout["reopen"]
        self.assertEqual(reopen, {"clients": 7, "waits": 14, "response_limit": 4096, "read_limit": 921600})
        mutations = [{key: value for key, value in reopen.items() if key != missing} for missing in reopen]
        mutations.extend(dict(reopen, **{key: replacement}) for key, value in reopen.items()
                         for replacement in (value + 1, float(value)))
        mutations.extend((None, {}, dict(reopen, commits=1), dict(reopen, response_limit=1024),
                          dict(reopen, clients=live["clients"], waits=live["wait"]["count"])))
        for altered in mutations:
            scope = dict(live, layout=dict(layout, reopen=altered))
            self.report["linux_probe"] = dict(policy, live=scope)
            with self.subTest(reopen=altered):
                with self.assertRaisesRegex(ValueError, "operations or descriptor"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, scope, profile["session"], lambda_layout=True)

    def test_v19_only_allows_one_ordered_initial_layout_commit(self):
        _, profile, renderer = self.install_profile()
        previous = self.lambda_policy(profile)
        policy = self.report["linux_probe"] = self.layout_policy(previous)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, profile["session"], lambda_layout=True)
        with self.assertRaisesRegex(ValueError, "Lambda layout requires Lambda desktop"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], lambda_layout=True)
        layout = live["layout"]
        guest = live["guest_bridge"]
        channels = guest["channels"]
        changes = [{k: v for k, v in layout.items() if k != key} for key in layout]
        changes.extend(dict(layout, **{key: value}) for key, value in (
            ("expected_version", False), ("expected_version", 1), ("max_bytes", 3072.0), ("max_bytes", 3073),
            ("commits", True), ("commits", 0), ("commits", 2), ("extra", True)))
        scopes = [dict(live, layout=change) for change in changes]
        scopes.extend(dict(live, guest_bridge=dict(guest, **{key: value})) for key, value in (
            ("channels", channels[:2]), ("channels", [channels[0], channels[2], channels[1]]),
            ("channels", [*channels, channels[2]]), ("channels", [*channels[:2], "surface:save-layout"]),
            ("max_bytes", 256), ("max_bytes", 4097), ("response_limit", 1025), ("missing", [])))
        scopes.extend((previous["live"], {k: v for k, v in live.items() if k != "layout"},
                       dict(live, clients=previous["live"]["clients"]), dict(live, wait=previous["live"]["wait"]),
                       dict(live, bridge=[*live["bridge"], channels[2]])))
        for changed in scopes:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(ValueError, "operations or descriptor"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, profile["session"], lambda_layout=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaisesRegex(ValueError, "operations or descriptor"):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, profile["session"], lambda_desktop=True)

    def test_v18_only_authorizes_two_ordered_guest_surface_posts_for_desktop_live(self):
        _, previous, renderer = self.install_profile()
        policy = self.report["linux_probe"] = self.lambda_policy(previous)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        live = policy["live"]
        check_live(renderer, live, previous["session"], lambda_desktop=True)
        with self.assertRaisesRegex(ValueError, "Lambda desktop requires first-run profile"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], lambda_desktop=True)
        guest = live["guest_bridge"]
        changes = [{k: v for k, v in guest.items() if k != key} for key in guest]
        changes.extend(dict(guest, **{key: value}) for key, value in (
            ("channels", guest["channels"][::-1]), ("channels", ["surface:get"] * 2),
            ("channels", [*guest["channels"], "surface:set"]), ("path", "/api/bridge/"), ("method", "GET"),
            ("max_bytes", 256.0), ("max_bytes", 257), ("response_limit", 1025),
            ("missing", guest["missing"][::-1]), ("missing", [*guest["missing"], "/state/profile.json"]),
            ("extra", True)))
        scopes = [dict(live, guest_bridge=change) for change in changes]
        scopes.extend((previous["live"], dict(live, clients=live["clients"] - 2),
                       dict(live, wait=previous["live"]["wait"]), dict(live, request=dict(live["request"], method="POST")),
                       dict(live, bridge=[*live["bridge"], *guest["channels"]]), dict(live, order="any"),
                       dict(live, members=[*live["members"], "api/bridge"]), dict(live, fixtures=["lambda"])))
        for changed in scopes:
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(ValueError, "operations or descriptor"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, previous["session"], lambda_desktop=True)
        self.report["linux_probe"] = dict(previous, live=live)
        with self.assertRaisesRegex(ValueError, "operations or descriptor"):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, live, previous["session"], first_run_profile=True)

    def test_v17_only_extends_the_live_read_bridge(self):
        old, policy, renderer = self.install_profile()
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        scope = policy["live"]
        check_live(renderer, scope, old["session"], first_run_profile=True)
        with self.assertRaisesRegex(ValueError, "first-run profile requires live"):
            re.probe_policy("", self.files[re.DATA + "desktop.anpg"], first_run_profile=True)
        for changed in (old["live"], dict(scope, bridge=["user:get"]), dict(scope, bridge=["setup:get"]),
                        dict(scope, bridge=scope["bridge"][::-1]), dict(scope, bridge=[*scope["bridge"], "user:set"]),
                        dict(scope, profile_function="main"), dict(scope, profile_function=None),
                        dict(scope, fixtures=["profile"]), dict(scope, ready="profile")):
            self.report["linux_probe"] = dict(policy, live=changed)
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(ValueError, "operations or descriptor"):
                    re.admit(self.signed(), self.public)
                with self.assertRaises(AssertionError):
                    check_live(renderer, changed, old["session"], first_run_profile=True)
        self.report["linux_probe"] = dict(old, live=scope)
        with self.assertRaisesRegex(ValueError, "operations or descriptor"):
            re.admit(self.signed(), self.public)
        with self.assertRaises(AssertionError):
            check_live(renderer, scope, old["session"])

    def test_v17_checks_the_exact_signed_edition_and_fresh_profile_json(self):
        self.install_profile()
        receipt = re.admit(self.signed(), self.public)[0]
        receipt["roles"] = {role: self.report["roles"][role]["sha256"] for role in re.ROLES}
        fresh = {"name": "", "pronouns": "", "about": "", "updatedAt": 0}
        reply = dict(event="nil.executed", execution="anpg-native-nil", role="server", function=re.PROFILE_FUNCTION,
                     sha256=receipt["roles"]["server"], reliquary_sha256=receipt["sha256"], value=json.dumps(fresh))
        stage = self.path.parent

        def verify(row):
            output = CompletedProcess([], 0, json.dumps(row).encode(), b"")
            with patch("a2e.package.subprocess.run", return_value=output) as run:
                verify_first_run_profile(stage, self.report, receipt)
                self.assertEqual(run.call_args.args[0], [stage / "a2e", "call", stage / "antimatter-next.re",
                                                         "server", re.PROFILE_FUNCTION])
                self.assertNotIn("A2E_TRACE", run.call_args.kwargs["env"])

        verify(reply)
        check_profile(reply, receipt)
        changes = [dict(reply, **{key: "wrong"}) for key in reply if key != "value"]
        for value in (fresh, "null", "not JSON", '[""]', '{"name":"other",' + reply["value"][1:],
                      json.dumps(dict(fresh, extra="")), json.dumps({"name": "", "about": "", "updatedAt": 0})):
            changes.append(dict(reply, value=value))
        for key, value in (("name", "saved"), ("pronouns", "they"), ("about", None),
                           ("updatedAt", 1), ("updatedAt", False), ("updatedAt", 0.0)):
            changes.append(dict(reply, value=json.dumps(dict(fresh, **{key: value}))))
        for changed in changes:
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):
                    verify(changed)
                with self.assertRaises((ValueError, AssertionError)):
                    check_profile(changed, receipt)

    def test_first_run_profiles_require_a_successful_edition_only_guest_call_before_publication(self):
        old, policy, _ = self.install_profile()
        surface = self.lambda_policy(policy)
        layout = self.layout_policy(surface)
        for label, profile in (("legacy", old), ("missing", policy), ("fresh", policy),
                               ("lambda-missing", surface), ("lambda-fresh", surface),
                               ("layout-missing", layout), ("layout-fresh", layout)):
            stage = self.path.parent / label
            for name, body in self.files.items():
                (stage / name).parent.mkdir(parents=True, exist_ok=True)
                (stage / name).write_bytes(body)
            (stage / "antimatter").touch()
            self.report["linux_probe"] = profile
            if label.endswith("fresh"):
                # Keep the real signed CLI and inspect what it hands to the guest.
                binary = stage / "bin/a2e-nil"
                binary.parent.mkdir()
                reply = dict(event="nil.executed", execution="anpg-native-nil", role="server",
                             function=re.PROFILE_FUNCTION, sha256=self.report["roles"]["server"]["sha256"],
                             value='{"name":"","about":"","pronouns":"","updatedAt":0}')
                binary.write_text(
                    "#!/usr/bin/env python3\nfrom pathlib import Path\nimport sys\n"
                    "_, image, role, edition, descriptor, symbol = sys.argv\n"
                    f"assert role == 'server' and symbol == {re.PROFILE_FUNCTION!r}\n"
                    f"assert Path(descriptor).read_bytes() == {self.files[re.DATA + 'server.anpg']!r}\n"
                    f"assert Path(edition).read_bytes() == {self.files[re.DATA + 'server.nil.lz4']!r}\n"
                    f"print({json.dumps(reply)!r})\n")
                binary.chmod(0o700)
            with self.subTest(label=label), patch("builtins.print"):
                if label.endswith("missing"):
                    with self.assertRaisesRegex(ValueError, "edition-only server call"):
                        seal(stage, self.report, self.path, False)
                else:
                    seal(stage, self.report, self.path, False)

    def test_v13_limits_only_the_renderer_index_snapshot(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True, renderer_index=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        for enabled in (True, False):
            self.report["linux_probe"] = re.probe_policy(
                "", desktop, listener=server, startup=True, catalog=True, settings=True, relay=True,
                pattern=re.digest(b"matcher"), engine=True, movie=True, health=True, wide=True, repeat=True,
                renderer_index=enabled)
            for size in (0, 1, 2048, 2049):
                body = b"x" * size
                self.files[re.DATA + "renderer/index.html"] = body
                self.report["renderer"]["index.html"] = re.digest(body)
                with self.subTest(enabled=enabled, size=size):
                    if enabled and size in (0, 2049):
                        with self.assertRaisesRegex(ValueError, "invalid signed renderer index size"):
                            re.admit(self.signed(), self.public)
                    else:
                        re.admit(self.signed(), self.public)

    def test_health_operations_are_ordered_and_require_server_inventory(self):
        options = dict(loopback=True, startup=True, catalog=True, settings=True, pattern=True, wait=True)
        for present in (False, True):
            self.install_editions(re.ROLES, **options, health=present)
            server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
            base = dict(listener=server, startup=True, catalog=True, settings=True, relay=True,
                        pattern=re.digest(b"matcher"), engine=True, movie=True)
            policy = self.report["linux_probe"] = re.probe_policy("", desktop, **base, health=True)
            if not present:
                with self.assertRaisesRegex(ValueError, "edition inventory"):
                    re.admit(self.signed(), self.public)
        self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], policy)
        inventory = self.report["roles"]["server"]["interop_targets"]
        for target, _, _ in HEALTH_SITES:
            site, = [s for s in inventory if s["target"] == target]
            for field, bad in (("namespace", "std_time"), ("sites", 0), ("sites", True)):
                with self.subTest(target=target, field=field, value=bad), patch.dict(site, {field: bad}), \
                        self.assertRaisesRegex(ValueError, "edition inventory"):
                    re.admit(self.signed(), self.public)
        operations = policy["operations"]
        targets = operations["server"]
        movie = re.probe_policy("", desktop, **base)
        for prefix, ops in ((movie, operations), (policy, movie["operations"]),
                            (policy, dict(operations, server=targets[:-1])),
                            (policy, dict(operations, server=[*targets[:-2], "net.close", "net.unwatch"])),
                            (policy, dict(operations, server=[*targets, "net.accept"])),
                            (policy, dict(operations, desktop=["net.send_some"]))):
            self.report["linux_probe"] = dict(prefix, operations=ops)
            with self.subTest(schema=prefix["schema"], ops=ops), self.assertRaisesRegex(
                    ValueError, "unknown Linux probe operations"):
                re.admit(self.signed(), self.public)

    def test_packager_keeps_v7_without_the_matching_sdk(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True)
        stage = self.path.parent
        (stage / re.DATA).mkdir(parents=True)
        for role in re.ROLES:
            name = re.DATA + role + ".anpg"
            (stage / name).write_bytes(self.files[name])
        with patch.dict("os.environ", {"NIL_SDK": ""}):
            with self.assertRaisesRegex(ValueError, "matching SDK pattern adapter"):
                install_probe(stage, self.report, wide_locals=True)
            with self.assertRaisesRegex(ValueError, "matching SDK pattern adapter"):
                install_probe(stage, self.report, repeat_health=True)
            with self.assertRaisesRegex(ValueError, "matching SDK pattern adapter"):
                install_probe(stage, self.report, renderer_index=True)
            with self.assertRaisesRegex(ValueError, "matching SDK pattern adapter"):
                install_probe(stage, self.report, renderer_assets=True)
            with self.assertRaisesRegex(ValueError, "matching SDK pattern adapter"):
                install_probe(stage, self.report, renderer_session=True)
            with self.assertRaisesRegex(ValueError, "matching SDK pattern adapter"):
                install_probe(stage, self.report, live_renderer=True)
            install_probe(stage, self.report)
        _, report, spans = re.admit(self.signed(), self.public)
        expected = re.probe_policy("", spans[re.DATA + "desktop.anpg"], listener=spans[re.DATA + "server.anpg"],
                                   startup=True, catalog=True, settings=True, relay=True)
        self.assertEqual(report["linux_probe"], expected)
        self.assertEqual(expected["schema"], "a2e.linux.probe.v7")

    def test_packager_selects_the_requested_profile_with_the_matching_pattern_adapter(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True, renderer_index=True)
        stage = self.path.parent
        (stage / re.DATA).mkdir(parents=True)
        for role in re.ROLES:
            name = re.DATA + role + ".anpg"
            (stage / name).write_bytes(self.files[name])
        sdk = stage / "sdk"
        (sdk / "bin").mkdir(parents=True)
        (sdk / "bin/nilinterpreter").write_bytes(b"test")
        (sdk / "nilcompiler/src").mkdir(parents=True)
        (sdk / "nilcompiler/src/pattern_engine.cpp").touch()
        (sdk / "CMakeCache.txt").write_text(f"CMAKE_HOME_DIRECTORY:INTERNAL={sdk}\n")

        def build(command, *, check):
            self.assertTrue(check)
            outputs = {stage / "libexec/probe-pattern": b"matcher", stage / "libexec/probe-webview": b"webview"}
            command[-1].write_bytes(outputs[command[-1]])

        with patch.dict("os.environ", {"NIL_SDK": str(sdk)}), patch("a2e.package.subprocess.run", build):
            install_probe(stage, self.report)
            default = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(default["schema"], "a2e.linux.probe.v10")
            self.assertEqual([default[k]["local_limit"] for k in ("movie", "health")], [256, 256])
            install_probe(stage, self.report, wide_locals=True)
            policy = re.admit(self.signed(), self.public)[1]["linux_probe"]
            install_probe(stage, self.report, repeat_health=True)
            repeat = re.admit(self.signed(), self.public)[1]["linux_probe"]
            install_probe(stage, self.report, renderer_index=True)
            index = re.admit(self.signed(), self.public)[1]["linux_probe"]
            _, assets, files = self.install_assets()
            (stage / re.DATA / "renderer/assets").mkdir(parents=True)
            for name, body in files.items():
                (stage / re.DATA / "renderer" / name).write_bytes(body)
            install_probe(stage, self.report, renderer_assets=True)
            self.assertEqual(re.admit(self.signed(), self.public)[1]["linux_probe"], assets)
            install_probe(stage, self.report, renderer_session=True)
            session = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(session, dict(assets, schema="a2e.linux.probe.v15", session=session["session"]))
            check_session(stage / re.DATA / "renderer", session["session"], assets["asset"])
            self.assertFalse((stage / "libexec/probe_live.py").exists())
            with self.assertRaisesRegex(ValueError, "matching SDK WebView adapter"):
                install_probe(stage, self.report, live_renderer=True)
            (sdk / "nilcompiler/src/webview_runtime.cpp").touch()
            install_probe(stage, self.report, live_renderer=True)
            live = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(live["schema"], "a2e.linux.probe.v16")
            self.assertEqual(live["adapter_sha256"], re.digest(b"webview"))
            self.assertEqual(live["session"], session["session"])
            self.assertEqual(live["live"]["members"], session["session"]["members"])
            check_live(stage / re.DATA / "renderer", live["live"], session["session"])
            self.assertTrue((stage / "libexec/probe_live.py").is_file())
            install_probe(stage, self.report, first_run_profile=True)
            profile = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(profile, dict(live, schema="a2e.linux.probe.v17",
                                          live=dict(live["live"], bridge=["setup:get", "user:get"],
                                                    profile_function=re.PROFILE_FUNCTION)))
            check_live(stage / re.DATA / "renderer", profile["live"], session["session"], first_run_profile=True)
            install_probe(stage, self.report, lambda_desktop=True)
            surface = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(surface, self.lambda_policy(profile))
            check_live(stage / re.DATA / "renderer", surface["live"], session["session"], lambda_desktop=True)
            install_probe(stage, self.report, lambda_layout=True)
            layout = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(layout, self.layout_policy(surface))
            check_live(stage / re.DATA / "renderer", layout["live"], session["session"], lambda_layout=True)
            install_probe(stage, self.report, lambda_edit=True)
            edit = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(edit, self.edit_policy(layout))
            check_live(stage / re.DATA / "renderer", edit["live"], session["session"], lambda_edit=True)
            install_probe(stage, self.report, conversation_restart=True)
            history = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(history, self.history_policy(self.completion_policy(layout)))
            check_live(stage / re.DATA / "renderer", history["live"], session["session"], conversation_restart=True)
            install_probe(stage, self.report, conversation_edit=True)
            edited = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(edited, self.message_policy(history))
            self.assertEqual(edited["operations"], history["operations"])
            check_live(stage / re.DATA / "renderer", edited["live"], session["session"], conversation_edit=True)
            install_probe(stage, self.report, renderer_checkpoint=True)
            checkpoint = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(checkpoint, self.checkpoint_policy(edited))
            self.assertEqual(checkpoint["operations"], edited["operations"])
            check_live(stage / re.DATA / "renderer", checkpoint["live"], session["session"], renderer_checkpoint=True)
            install_probe(stage, self.report, conversation_draft=True)
            draft = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(draft, self.draft_policy(checkpoint))
            self.assertEqual(draft["operations"], checkpoint["operations"])
            check_live(stage / re.DATA / "renderer", draft["live"], session["session"], conversation_draft=True)
            install_probe(stage, self.report, clear_draft=True)
            cleared = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(cleared, self.clear_policy(draft))
            self.assertEqual(cleared["operations"], draft["operations"])
            check_live(stage / re.DATA / "renderer", cleared["live"], session["session"], clear_draft=True)
            install_probe(stage, self.report, stale_draft=True)
            stale = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(stale, self.stale_policy(cleared))
            self.assertEqual(stale["operations"], cleared["operations"])
            check_live(stage / re.DATA / "renderer", stale["live"], session["session"], stale_draft=True)
            install_probe(stage, self.report, preserve_clear=True)
            preserved = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(preserved, self.preserve_policy(cleared))
            self.assertEqual(preserved["operations"], cleared["operations"])
            check_live(stage / re.DATA / "renderer", preserved["live"], session["session"], preserve_clear=True)
            install_probe(stage, self.report, message_bookmark=True)
            bookmarked = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(bookmarked, self.bookmark_policy(draft))
            self.assertEqual(bookmarked["operations"], preserved["operations"])
            check_live(stage / re.DATA / "renderer", bookmarked["live"], session["session"], message_bookmark=True)
            with self.assertRaisesRegex(ValueError, "bookmark requires"):
                install_probe(stage, self.report, message_bookmark=True, preserve_clear=True)
            for invalid in (0, 1, None, ""):
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, draft_revisions=invalid, multiline_draft=True)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, multiline_draft=invalid)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, unicode_escapes=invalid)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, thread_rename=invalid)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, stale_rename=invalid)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, stale_selection=invalid)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, empty_selection=invalid)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, selection_fallback=invalid)
                with self.assertRaisesRegex(ValueError, "invalid draft revision flags"):
                    install_probe(stage, self.report, selection_switch=invalid)
            for options in (dict(empty_selection=True), dict(selection_fallback=True)):
                with self.assertRaisesRegex(ValueError, "selection switch"):
                    install_probe(stage, self.report, selection_switch=True, **options)
            with self.assertRaisesRegex(ValueError, "two populated chats"):
                install_probe(stage, self.report, selection_fallback=True, empty_selection=True)
            install_probe(stage, self.report, multiline_draft=True)
            multiline = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(multiline, self.multiline_policy(draft))
            self.assertEqual(multiline["operations"], draft["operations"])
            check_live(stage / re.DATA / "renderer", multiline["live"], session["session"], multiline_draft=True)
            install_probe(stage, self.report, unicode_escapes=True)
            escaped = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(escaped, self.escaped_policy(draft))
            check_live(stage / re.DATA / "renderer", escaped["live"], session["session"], unicode_escapes=True)
            install_probe(stage, self.report, thread_rename=True)
            renamed = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(renamed, self.renamed_policy(draft))
            self.assertEqual(renamed["operations"], escaped["operations"])
            check_live(stage / re.DATA / "renderer", renamed["live"], session["session"], thread_rename=True)
            install_probe(stage, self.report, stale_rename=True)
            replay = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(replay, self.stale_rename_policy(draft))
            self.assertEqual(replay["operations"], renamed["operations"])
            check_live(stage / re.DATA / "renderer", replay["live"], session["session"], stale_rename=True)
            install_probe(stage, self.report, stale_selection=True)
            selected = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(selected, self.stale_selection_policy(draft))
            self.assertEqual(selected["operations"], replay["operations"])
            check_live(stage / re.DATA / "renderer", selected["live"], session["session"], stale_selection=True)
            install_probe(stage, self.report, empty_selection=True)
            empty = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(empty, self.empty_selection_policy(draft))
            self.assertEqual(empty["operations"], selected["operations"])
            check_live(stage / re.DATA / "renderer", empty["live"], session["session"], empty_selection=True)
            install_probe(stage, self.report, selection_fallback=True)
            fallback = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(fallback, self.fallback_policy(draft))
            self.assertEqual(fallback["operations"], selected["operations"])
            check_live(stage / re.DATA / "renderer", fallback["live"], session["session"], selection_fallback=True)
            install_probe(stage, self.report, selection_switch=True)
            switched = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(switched, self.switch_policy(draft))
            self.assertEqual(switched["operations"], selected["operations"])
            check_live(stage / re.DATA / "renderer", switched["live"], session["session"], selection_switch=True)
            install_probe(stage, self.report, setup_completion=True)
            completion = re.admit(self.signed(), self.public)[1]["linux_probe"]
            self.assertEqual(completion, self.completion_policy(layout))
            check_live(stage / re.DATA / "renderer", completion["live"], session["session"], setup_completion=True)
            with self.assertRaisesRegex(ValueError, "setup completion requires"):
                install_probe(stage, self.report, setup_completion=True, lambda_edit=True)
        self.assertEqual(index["schema"], "a2e.linux.probe.v13")
        self.assertEqual(index["index"], re.INDEX_POLICY)
        self.assertEqual(repeat, dict(policy, schema="a2e.linux.probe.v12", repeat=re.REPEAT_POLICY))
        self.assertEqual(policy["schema"], "a2e.linux.probe.v11")
        self.assertEqual(policy["pattern_sha256"], re.digest(b"matcher"))
        self.assertEqual([policy[k]["local_limit"] for k in ("movie", "health")], [288, 288])

    def test_relay_engine_movie_and_health_recheck_the_signed_helper_before_launch(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True, renderer_index=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        options = dict(listener=server, startup=True, catalog=True, settings=True,
                       relay=True, pattern=re.digest(b"original helper"))
        root = self.path.parent
        (root / "libexec").mkdir()
        (root / "libexec/reliquary.pub").write_bytes(self.public)
        (root / "libexec/probe-pattern").write_bytes(b"changed helper")
        archive = root / "test.re"
        # Keep the real CLI, signed policy and adapter check. Stop before
        # creating a socket or running any host or guest code.
        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace"), \
                patch.object(re, "ROOT", root), patch.object(probe, "private_loopback"), \
                patch.object(probe.socket, "socket", side_effect=RuntimeError("listener")) as listen, \
                patch.object(re.subprocess, "Popen") as start:
            for version in range(7, 14):
                policy = self.report["linux_probe"] = re.probe_policy(
                    "", desktop, **options, engine=version >= 8, movie=version >= 9,
                    health=version >= 10, wide=version >= 11, repeat=version >= 12, renderer_index=version >= 13)
                archive.write_bytes(self.signed())
                scenarios = [s for family in ("relay", "engine", "movie", "health", "repeat", "index")
                             if family in policy
                             for s in policy[family]["fixtures"]]
                for scenario in scenarios:
                    with self.subTest(schema=policy["schema"], scenario=scenario), self.assertRaisesRegex(
                            ValueError, "pattern adapter identity"):
                        re.main(["probe", str(archive), "server", scenario])
                listen.assert_not_called()
                # An inherited fixture must never select the extra adapter.
                for scenario in ("settings", "settings-reopen"):
                    with self.subTest(schema=policy["schema"], scenario=scenario), self.assertRaisesRegex(
                            RuntimeError, "listener"):
                        re.main(["probe", str(archive), "server", scenario])
                listen.reset_mock()
            start.assert_not_called()

    def test_engine_movie_and_health_select_distinct_modes_with_the_original_listener_descriptor(self):
        self.install_editions(re.ROLES, loopback=True, startup=True, catalog=True, settings=True,
                              pattern=True, wait=True, health=True, renderer_index=True)
        server, desktop = [self.files[re.DATA + role + ".anpg"] for role in re.ROLES]
        options = dict(listener=server, startup=True, catalog=True, settings=True,
                       relay=True, pattern=re.digest(b"matcher"), engine=True)
        root = self.path.parent
        (root / "libexec").mkdir()
        (root / "libexec/probe-pattern").write_bytes(b"matcher")

        def check_command(command, *, pass_fds, **kwargs):
            self.assertEqual(command[1], switch)
            self.assertEqual(pass_fds, (int(command[2]),))
            self.assertEqual(command[4], "server")
            self.assertEqual(command[6].read_bytes(), bytes.fromhex(policy["listener_anpg"]))
            raise RuntimeError("checked launch")

        with patch.dict(re.sys.modules, {"a2e_probe": probe}), patch.object(re.sys, "path", list(re.sys.path)), \
                patch.object(re.sys, "dont_write_bytecode", True), patch.object(re, "trace"), \
                patch.object(re, "ROOT", root), patch.object(probe, "private_loopback") as isolate, \
                patch.object(probe.socket, "socket"), patch.object(probe, "Listener"), \
                patch.object(probe, "HealthListener"), \
                patch.object(probe, "guest_setup", return_value={"value": "{}"}), \
                patch.object(re.subprocess, "Popen", side_effect=check_command) as start:
            for version in range(8, 14):
                policy = self.report["linux_probe"] = re.probe_policy(
                    "", desktop, **options, movie=version >= 9, health=version >= 10,
                    wide=version >= 11, repeat=version >= 12, renderer_index=version >= 13)
                admitted = re.admit(self.signed(), self.public)
                prefix = "--wide-" if version >= 11 else "--"
                for family, switch in (("index", "--index-probe-fd"), ("repeat", "--repeat-probe-fd"),
                                       ("health", prefix + "health-probe-fd"), ("movie", prefix + "movie-probe-fd"),
                                       ("engine", "--engine-probe-fd"),
                                       ("relay", "--relay-pattern-probe-fd"), ("settings", "--settings-probe-fd")):
                    if family not in policy:
                        continue
                    for scenario in policy[family]["fixtures"]:
                        with self.subTest(schema=policy["schema"], scenario=scenario), \
                                self.assertRaisesRegex(RuntimeError, "checked launch"):
                            re.call(*admitted, ["server", "main"], scenario=scenario)
                        isolate.assert_called_once_with()
                        start.assert_called_once()
                        isolate.reset_mock()
                        start.reset_mock()

    def test_timed_probe_cannot_activate_loopback(self):
        self.install_editions(re.ROLES)
        self.report["linux_probe"] = re.probe_policy(re.digest(b"probe"), self.files[re.DATA + "desktop.anpg"])
        admitted = re.admit(self.signed(), self.public)
        with patch.object(re.subprocess, "Popen") as start:
            for role, scenario in (("server", "listener"), ("desktop", "smoke")):
                with self.assertRaisesRegex(ValueError, "no signed"):
                    re.call(*admitted, [role, "main"], scenario=scenario)
            start.assert_not_called()

    def test_inspection_rejects_malformed_runtime_fingerprints(self):
        for value in ("", "ab" * 31, "z" * 64, 0, None):
            self.report["runtime"][re.RUNTIME[0]] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)

    def test_development_key_reused_and_reproducible(self):
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        before = self.signed()
        self.key = signing_key(self.path, False)
        self.files = dict(reversed(list(self.files.items())))
        self.assertEqual(self.signed(), before)
        receipt, report, sections = re.admit(before, self.public)
        self.assertEqual(sections, self.files)
        self.assertEqual(report, self.report)
        self.assertEqual(receipt["sha256"], re.digest(before))
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            signing_key(self.path, True)

    def test_signed_traversal_extra_script_and_missing_assets(self):
        for name in ("../escape", "/absolute", "bin/launch", re.DATA + "renderer/../../../escape",
                     re.DATA + "renderer//nested", re.DATA + "renderer/."):
            self.files[name] = b"invalid"
            with self.subTest(name=name), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            del self.files[name]
        del self.files[re.DATA + "renderer/index.html"]
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)

    def test_signed_widened_grant_swaps_and_disagreement(self):
        original = deepcopy(self.files)
        for relative in ("server.anpg", "desktop.nil.lz4", "renderer/index.html"):
            name = re.DATA + relative
            data = bytearray(original[name])
            data[48 if name.endswith(".anpg") else 0] ^= 4
            self.files[name] = bytes(data)
            with self.subTest(name=name), self.assertRaises(ValueError):
                re.admit(self.signed(), self.public)
            self.files[name] = original[name]
        self.report["roles"]["desktop"]["sha256"] = "00" * 32
        with self.assertRaises(ValueError):
            re.admit(self.signed(), self.public)

    def test_signed_noncanonical_or_overprivileged_manifest(self):
        data = self.signed()
        _, _, _, _, pos, size, start, n, _, _ = re.HEADER.unpack_from(data)
        base = json.loads(data[pos:pos+size])
        for raw in (b' ' + re.canonical(base), re.canonical(dict(base, grants=["file_write"])),
                    re.canonical(dict(base, chunks=base["chunks"][::-1]))):
            body = re.HEADER.pack(*re.PROFILE, pos, len(raw), pos+len(raw), n,
                                  pos+len(raw)+n+64, 0) + raw + data[start:-64]
            with self.assertRaises(ValueError):
                re.admit(body + self.key.sign(body), self.public)
