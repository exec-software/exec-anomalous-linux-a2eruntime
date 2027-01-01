#!/bin/sh
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
# Stop the trusted Linux adapter just before switching to the guest stack.
# Check the actual launch page against the upstream codec, including argv.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 ANOMALOUS_ROOT BUNDLE_DIR" >&2
    exit 2
fi
kernel=$(CDPATH='' cd -- "$1" && pwd -P)
runtime=$(CDPATH='' cd -- "$2" && pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/a2e-descriptor.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cd "$tmp"
"$runtime/a2e" unpack "$runtime/antimatter-next.re" verified >/dev/null
python3 - "$runtime" <<'PY'
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import struct

runtime = Path(sys.argv[1])
data = Path("verified/share/antimatter")
env = {"PATH": os.environ["PATH"], "HOME": str(Path.cwd()), "ANTIMATTER_INSTANCE": "trace",
       "ANTIMATTER_PORT": "47156", "ANTIMATTER_RENDERER_DIR": "/test/renderer",
       "ANTIMATTER_STATE_DIR": "/test/state"}


def capture(role, descriptor, fd=None, mode="", *, default=None, phase=None):
    label = f"{phase or mode}-{role}" if mode else role
    function = "main"
    if default:
        label = f"{default}-{role}"
        function = policy["live"]["profile_function"] if default == "profile" else policy["smoke"]["setup_function"]
    command = [runtime / "bin/a2e-nil"]
    if fd is not None:
        command.extend([f"--{mode}-probe-fd", str(fd)])
    command.extend(["verified/antimatter-next.an", role, data / (role + ".nil.lz4"), descriptor, function])
    if role == "desktop":
        command.extend(["/test/provider", "http://127.0.0.1:47156/", "--smoke"])
    subprocess.run(["gdb", "--quiet", "-nx", "--batch", "-ex", "set disable-randomization off",
                    "-ex", "set startup-with-shell off", "-ex", "break enter_guest", "-ex", "run",
                    "-ex", f"dump binary memory {label}.wire 0x801000 0x801100",
                    "-ex", f"dump binary memory {label}.active 0x8000a0 0x8000ac",
                    "-ex", f"dump binary memory {label}.network 0x8000ac 0x8000bc",
                    "-ex", f"dump binary memory {label}.limits 0x8000c0 0x8000e0",
                    "--args", *command], env=env, pass_fds=() if fd is None else (fd,),
                   check=True, timeout=30, stdout=subprocess.DEVNULL)
    modes = {"": 0, "timed": 2, "loopback": 3, "startup": 4, "catalog": 5, "settings": 6,
             "relay": 7, "relay-pattern": 8, "engine": 9, "movie": 10, "health": 11, "repeat": 12,
             "index": 13, "asset": 14, "session": 15, "live": 15, "lambda": 15,
             "layout": 15, "layout-reopen": 15, "layout-edit": 15, "setup-save": 15, "setup-read": 15,
             "history-save": 15, "history-read": 15, "history-edit": 15, "checkpoint": 15, "fallback": 15, "history-replay": 15}
    active = modes[mode.removeprefix("wide-")]
    wide = mode.startswith("wide-") or active >= 12
    live = {"live": 1, "lambda": 2, "layout": 3, "layout-reopen": 4, "layout-edit": 5,
            "setup-save": 6, "setup-read": 7, "history-save": 8, "history-read": 9, "history-edit": 10,
            "checkpoint": 11, "fallback": 11, "history-replay": 12}.get(mode, 0)
    expected = active | (int(wide) << 32) | (live << 64)
    if int.from_bytes(Path(label + ".active").read_bytes(), "little") != expected:
        raise ValueError(f"wrong probe activation mode for {label}")
    # Clients, POST mask, maximum receive, mask of POSTs above 256 bytes.
    network = {"history-save": (4, 0b1100, 1024, 0b1000), "history-read": (3, 0b100, 256, 0),
               "history-edit": (4, 0b1100, 1024, 0b1100), "history-replay": (4, 0b1100, 1024, 0b0100)}
    if mode in ("checkpoint", "fallback"):
        gets = len(policy["live"]["members"]) + 1
        network[mode] = (gets + 3, 0b111 << gets, 1024, 0b100 << gets)
    if mode in network:
        clients, slot, reserved, posts, limit, long_posts = struct.unpack("<BBH3I", Path(label + ".network").read_bytes())
        # Older loaders used the entire first word for the client count.
        # Identify that layout once from history-save and require it throughout.
        legacy = revision < 38 and Path("history-save-server.network").read_bytes()[1] == 0
        replacement = 0 if legacy else clients - 1 if mode == "fallback" else 2 if mode == "history-edit" else 255
        if reserved or (clients, posts, limit, long_posts) != network[mode] or slot != replacement:
            raise ValueError(f"wrong conversation network limits or replacement slot for {label}")
    if revision >= 19:
        limits = (51200 if active == 15 else 10240 if active >= 12 else 8192 if active >= 10 else 4096,
                  3276800 if active == 15 else 327680 if active >= 12 else 250000,
                  288 if wide else 256 if active >= 10 else 192,
                  10240 if live >= 2 else 8192,
                  32768 if active == 15 else 10240 if active >= 13 else 8192,
                  (9 if active == 15 else 6 if active == 14 else 1) << 20,
                  1920 if active == 15 else 192 if active >= 12 else {0: 0, 10: 96, 11: 128}.get(active, 16),
                  1024 if active == 15 else 256 if active >= 3 else 32)
        if struct.unpack("<8I", Path(label + ".limits").read_bytes()) != limits:
            raise ValueError(f"wrong private execution limits for {label}")


@contextmanager
def channel(asset=None, *, session=None):
    fd = os.memfd_create("a2e-descriptor", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        os.ftruncate(fd, 4096 + (2097152 + 4096 if asset or session else 0))
        if session:
            table = b"".join(name.encode("ascii").ljust(69, b"\0") for name in ("index.html", *session))
            table = table.ljust(20 * 69, b"\0") + bytes([1 + len(session)])
            if os.pwrite(fd, table, 1208) != len(table):
                raise ValueError("incomplete renderer session names")
        elif asset:
            name = asset.encode("ascii") + b"\0"
            if os.pwrite(fd, name, 1208) != len(name):
                raise ValueError("incomplete renderer asset name")
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
        yield fd
    finally:
        os.close(fd)


policy = json.loads(Path("verified/a2e.json").read_bytes()).get("linux_probe", {})
revision = {f"a2e.linux.probe.v{i}": i for i in range(1, 40)}.get(policy.get("schema"), 0)
if policy and not revision:
    raise ValueError("unrecognized probe schema for entry checks")
for role in ("server", "desktop"):
    base = data / (role + ".anpg")
    capture(role, base)
    if revision >= 17 and role == "server":
        for default in ("setup", "profile"):
            capture(role, base, default=default)
    if revision < 2 or not policy["operations"][role]:
        continue
    if role == "desktop":
        base = Path("timed-desktop.anpg")
        base.write_bytes(bytes.fromhex(policy["desktop_anpg"]))
    with channel() as fd:
        capture(role, base, fd, "timed")
        if revision >= 3:
            if role == "server":
                base = Path("listener.anpg")
                base.write_bytes(bytes.fromhex(policy["listener_anpg"]))
            capture(role, base, fd, "loopback")
            if role == "server" and "startup" in policy:
                capture(role, base, fd, "startup")
                if "catalog" in policy:
                    capture(role, base, fd, "catalog")
                if "settings" in policy:
                    capture(role, base, fd, "settings")
                if revision >= 7:
                    if "relay" not in policy:
                        raise ValueError("missing relay policy")
                    capture(role, base, fd, "relay")
                    if "pattern_sha256" in policy:
                        capture(role, base, fd, "relay-pattern")
                if revision >= 8:
                    if "engine" not in policy or "pattern_sha256" not in policy:
                        raise ValueError("missing engine policy or pattern adapter")
                    capture(role, base, fd, "engine")
                if revision >= 9:
                    suffix = ["regex.search", "net.wait", "net.next_ready"]
                    if revision >= 10:
                        suffix += ["net.accept", "net.set_no_delay", "net.peer_address", "net.receive",
                                   "net.received", "net.send_some", "net.unwatch", "net.close"]
                    if revision >= 13:
                        suffix.append("file.read_rooted_snapshot")
                    if revision >= 19:
                        suffix += ["file.create_verified_rooted_file",
                                   "file.read_verified_rooted_snapshot_with_permissions"]
                    if revision == 20:
                        suffix += ["file.rooted_stage_removal_open", "file.rooted_stage_unlink_file"]
                    if revision >= 21:
                        suffix += ["file.read_versioned_rooted_snapshot", "file.replace_versioned_owned_rooted_file"]
                    if "movie" not in policy or policy["operations"][role][-len(suffix):] != suffix:
                        raise ValueError("missing movie policy or unexpected server operations")
                    capture(role, base, fd, "movie")
                    if revision >= 10:
                        if "health" not in policy:
                            raise ValueError("missing health policy")
                        capture(role, base, fd, "health")
                    if revision >= 11:
                        capture(role, base, fd, "wide-movie")
                        capture(role, base, fd, "wide-health")
                    if revision >= 12:
                        if "repeat" not in policy:
                            raise ValueError("missing repeat policy")
                        capture(role, base, fd, "repeat")
                    if revision >= 13:
                        if "index" not in policy:
                            raise ValueError("missing renderer index policy")
                        capture(role, base, fd, "index")
                    if revision >= 14:
                        members = policy.get("asset", {}).get("members")
                        if not members:
                            raise ValueError("missing renderer asset policy")
                        with channel(members[0]) as asset_fd:
                            capture(role, base, asset_fd, "asset")
                    if revision >= 15:
                        if policy.get("session", {}).get("members") != members:
                            raise ValueError("wrong renderer session members")
                        with channel(session=members) as session_fd:
                            capture(role, base, session_fd, "session")
                    if revision >= 16:
                        live = policy.get("live", {}).get("members")
                        posts = policy["live"].get("guest_bridge", {}).get("channels", [])
                        expected = ["surface:get", "surface:open-layout"] if revision >= 18 else []
                        if revision >= 19:
                            expected.append("surface:commit-layout")
                        if posts != expected:
                            raise ValueError("wrong live guest bridge operations")
                        if (not live or live != sorted(set(live)) or not set(members).issubset(live)
                                or policy["live"].get("clients") != len(live) + 1 + len(posts)):
                            raise ValueError("wrong live renderer members")
                        with channel(session=live) as live_fd:
                            capture(role, base, live_fd, "live")
                        if posts:
                            with channel(session=live) as lambda_fd:
                                capture(role, base, lambda_fd, "lambda")
                        if revision >= 19:
                            with channel(session=live) as layout_fd:
                                capture(role, base, layout_fd, "layout")
                            with channel(session=live) as reopen_fd:
                                capture(role, base, reopen_fd, "layout-reopen")
                        if revision == 20:
                            edit = policy["live"]["edit"]
                            if edit["member"] != live[0] or edit["clients"] != 6 or edit["waits"] != 12:
                                raise ValueError("wrong layout edit session")
                            with channel(session=[edit["member"]]) as edit_fd:
                                capture(role, base, edit_fd, "layout-edit")
                        if revision >= 21:
                            completion = policy["live"]["completion"]
                            if (completion["member"] != live[0] or completion["clients"] != 4 or
                                    completion["waits"] != 8 or completion["save"] != ["user:set", "setup:complete"] or
                                    completion["read"] != ["user:get", "setup:get"]):
                                raise ValueError("wrong setup completion session")
                            for mode in ("setup-save", "setup-read"):
                                with channel(session=[completion["member"]]) as setup_fd:
                                    capture(role, base, setup_fd, mode)
                        if revision >= 22:
                            history = policy["live"]["history"]
                            if (history["member"] != live[0] or history["save_clients"] != 4 or
                                    history["save_waits"] != 8 or history["read_clients"] != 3 or
                                    history["read_waits"] != 6 or history["max_bytes"] != 768 or
                                    history["request_limit"] != 1024 or history["response_limit"] != 1024 or
                                    history["read_limit"] != 32505856 or
                                    history["save"] != ["conversations:load", "conversations:save"] or
                                    history["read"] != ["conversations:load"]):
                                raise ValueError("wrong conversation history session")
                            for mode in ("history-save", "history-read"):
                                with channel(session=[history["member"]]) as history_fd:
                                    capture(role, base, history_fd, mode)
                        if revision >= 23:
                            edit = policy["live"]["history_edit"]
                            if (edit["member"] != live[0] or edit["clients"] != 4 or edit["waits"] != 8 or
                                    edit["request_limit"] != 1024 or edit["response_limit"] != 1024 or
                                    edit["base_revision"] != 1 or edit["save"] != ["conversations:save"] * 2):
                                raise ValueError("wrong conversation edit session")
                            with channel(session=[edit["member"]]) as edit_fd:
                                capture(role, base, edit_fd, "history-edit")
                        change = "newer" if revision >= 31 else "bookmark" if revision in (29, 30) else "clear"
                        replay_base = 4 if revision == 30 else 3
                        confirm = "conversations:load" if revision == 30 else "conversations:save"
                        for minimum, name, prior, second in ((25, "draft", 2, "conversations:load"),
                                                             (26, change, 3, confirm),
                                                             (30, "unpin", 4, "conversations:save"),
                                                             (27, "stale", replay_base, "conversations:load"),
                                                             (31, "fresh", 4, "conversations:load"),
                                                             (34, "rename", 5, "conversations:load"),
                                                             (35, "rename_replay", 5, "conversations:load")):
                            if revision < minimum or (name == "unpin" and revision != 30):
                                continue
                            turn = policy["live"]["history_" + name]
                            if (turn["member"] != live[0] or turn["clients"] != 4 or turn["waits"] != 8 or
                                    turn["request_limit"] != 1024 or turn["response_limit"] != 1024 or
                                    turn["base_revision"] != prior or turn["thread_revision"] != 2 or
                                    turn["mode"] != "receipt" or turn["save"] != ["conversations:save", second] or
                                    (name == "clear" and turn["drafts"] != {}) or
                                    (name == "unpin" and turn["pinned"] != []) or
                                    (name == "stale" and turn["current_revision"] != prior + 1)):
                                raise ValueError(f"wrong conversation {name} session")
                            if name == "bookmark" and (
                                    turn["bookmark"]["messageId"] != edit["message"]["id"] or
                                    turn["bookmark"]["threadId"] != history["thread"]["id"] or
                                    (revision == 30 and "delayed_sha256" in turn)):
                                raise ValueError("wrong message bookmark target or sequence")
                            if name in ("newer", "fresh"):
                                text = "This is a newer unsent message." if name == "newer" else "Fresh edit after restart."
                                if name == "fresh" and revision >= 32:
                                    text = "Café 東京 📝\nSave \"cafe\u0301\" in C:\\notes"
                                    digest = ("0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192"
                                              if revision >= 33 else
                                              "53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930")
                                    if turn["body_sha256"] != digest:
                                        raise ValueError("wrong fresh draft encoding")
                                if turn["draft"] != {"text": text, "attachments": []}:
                                    raise ValueError("wrong draft contents")
                            if name == "rename" and (
                                    turn["title"] != "Café 東京 📝" or "draft" in turn or
                                    turn["body_sha256"] !=
                                    "5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212"):
                                raise ValueError("wrong thread rename")
                            if name in ("unpin", "newer") or (name == "bookmark" and revision == 29):
                                if turn["delayed_sha256"] != policy["live"]["history_stale"]["body_sha256"]:
                                    raise ValueError("wrong delayed save")
                            if name == "rename_replay" and (
                                    turn["current_revision"] != 6 or turn["current_thread_revision"] != 3 or
                                    turn["body_sha256"] !=
                                    "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"):
                                raise ValueError("wrong delayed thread rename")
                            read_only = revision >= 28 and name in ("stale", "rename_replay")
                            if (read_only and turn.get("allow_replace") is not False or
                                    not read_only and "allow_replace" in turn):
                                raise ValueError("wrong delayed save write permission")
                            mode = "history-replay" if read_only else "history-edit"
                            label = "history-" + name.replace("_", "-")
                            with channel(session=[turn["member"]]) as turn_fd:
                                capture(role, base, turn_fd, mode, phase=label)
                            # Both read-only replays must have identical activation and POST masks.
                            reference = "history-stale" if name == "rename_replay" else "history-edit"
                            fields = ("wire", "active", "network", "limits")
                            if read_only and name == "stale":
                                fields = ("wire", "limits")
                            for field in fields:
                                if (Path(f"{label}-server.{field}").read_bytes() !=
                                        Path(f"{reference}-server.{field}").read_bytes()):
                                    raise ValueError(f"changed launch contract for conversation {name}: {field}")
                        if revision >= 36:
                            selection = dict(policy["live"]["history_rename_replay"],
                                             active_thread_id=None if revision == 38 else "desk-2")
                            del selection["thread_revision"], selection["current_thread_revision"]
                            turns = {
                                "history_select":
                                    ("3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc"
                                     if revision == 37 else
                                     "995f94a7af4ec2368089698e182c2cf3d97afb178c82d497fd5c47b766d2dd8b"
                                     if revision == 38 else
                                     "c61b939f797839a9df91d5dcc3960307b187231a9d7ccdded5e6337b79dd435a"),
                                "history_selection_replay":
                                    "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354",
                                "history_selection_omitted":
                                    "c866731d5674006d27b658db573083fd4dabe54476b68e2c29c81d4e816ec00e",
                                "history_selection_only":
                                    "b3b6b24dc7fadefb3d8564b641e5de6bae2ef0893eee79faee665077c794e925",
                                "history_selection_ordered":
                                    ("bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b"
                                     if revision == 37 else
                                     "00913cc904daeb824676677ca7592f99422661e90d8d82aa9badff87bb0f8afb"),
                            }
                            if revision == 39:
                                turns.update(
                                    history_switch="2613071c73ecdc16bd66dcf7b65e187908017f8e9154bb9ac6b30e6a81786f6d",
                                    history_switch_replay="b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d",
                                )
                            for name, digest in turns.items():
                                publish = name in ("history_select", "history_switch")
                                expected = dict(selection, base_revision=6 if publish else 5,
                                                current_revision=6 if publish else 7,
                                                allow_replace=publish, body_sha256=digest)
                                if name in ("history_switch", "history_switch_replay"):
                                    expected.update(base_revision=7, current_revision=7 if publish else 8,
                                                    active_thread_id="desk-1")
                                turn = policy["live"][name]
                                if json.dumps(turn, sort_keys=True) != json.dumps(expected, sort_keys=True):
                                    raise ValueError(f"wrong selection policy for {name}")
                                mode = "history-edit" if publish else "history-replay"
                                reference = "history-edit" if publish else "history-stale"
                                label = name.replace("_", "-")
                                with channel(session=[turn["member"]]) as turn_fd:
                                    capture(role, base, turn_fd, mode, phase=label)
                                for field in ("wire", "active", "network", "limits"):
                                    if (Path(f"{label}-server.{field}").read_bytes() !=
                                            Path(f"{reference}-server.{field}").read_bytes()):
                                        raise ValueError(f"changed launch contract for {name}: {field}")
                        if revision >= 24:
                            checkpoint = policy["live"]["checkpoint"]
                            reopen = policy["live"]["layout"]["reopen"]
                            clients = 1 + len(live) + 3
                            if revision >= 36 and (
                                    checkpoint["body_sha256"] !=
                                    ("3ea99ea4b12ab02e5fd63c89dd22e3944ab384c63132307b4e6dfc5c4f51baaa"
                                     if revision == 39 else
                                     "a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032"
                                     if revision == 37 else
                                     "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d") or
                                    checkpoint["reply_sha256"] !=
                                    ("1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1"
                                     if revision in (38, 39) else
                                     "514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4")):
                                raise ValueError("wrong selection checkpoint")
                            if revision in (34, 35) and (
                                    checkpoint["body_sha256"] !=
                                    "e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f" or
                                    checkpoint["reply_sha256"] !=
                                    "782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1"):
                                raise ValueError("wrong renamed checkpoint")
                            if (revision in (32, 33) and checkpoint["body_sha256"] !=
                                    "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"):
                                raise ValueError("wrong multiline checkpoint encoding")
                            if (reopen["clients"] != clients or reopen["waits"] != 2 * clients or
                                    checkpoint["channel"] != "conversations:save" or checkpoint["mode"] != "receipt" or
                                    checkpoint["revision"] != {24: 2, 25: 3, 26: 4, 27: 5, 28: 4, 29: 4,
                                                               30: 5, 31: 5, 32: 5, 33: 5, 34: 6, 35: 6,
                                                               36: 7, 37: 7, 38: 7, 39: 8}[revision] or
                                    checkpoint["requests"] != 1 or
                                    checkpoint["request_limit"] != 1024 or checkpoint["response_limit"] != 1024):
                                raise ValueError("wrong conversation checkpoint session")
                            extras = {k: checkpoint[k] for k in ("result_revision", "allow_replace", "active_thread_id")
                                      if k in checkpoint}
                            expected = (dict(result_revision=8, active_thread_id="desk-2", allow_replace=True)
                                        if revision == 38 else {})
                            if json.dumps(extras, sort_keys=True) != json.dumps(expected, sort_keys=True):
                                raise ValueError("wrong WebView replacement permission")
                            with channel(session=live) as checkpoint_fd:
                                capture(role, base, checkpoint_fd, "checkpoint")
                            if revision == 38:
                                with channel(session=live) as fallback_fd:
                                    capture(role, base, fallback_fd, "fallback")
                                for field in ("wire", "active", "limits"):
                                    if (Path(f"fallback-server.{field}").read_bytes() !=
                                            Path(f"checkpoint-server.{field}").read_bytes()):
                                        raise ValueError(f"changed fallback launch contract: {field}")
PY
src="$kernel/crates/native-runtime/src/lib.rs"
if [ ! -f "$src" ]; then
    src="$kernel/crates/anomalous-native-runtime/src/lib.rs"
fi
rustc --edition 2024 --crate-name anomalous_native_runtime --crate-type rlib \
    "$src" -o libanomalous_native_runtime.rlib
rustc --edition 2024 --extern anomalous_native_runtime=libanomalous_native_runtime.rlib -o check - <<'RS'
use anomalous_native_runtime::{program_descriptor, service};

fn main() {
    for label in ["server", "desktop", "timed-server", "timed-desktop", "loopback-server", "loopback-desktop",
                  "startup-server", "catalog-server", "settings-server", "relay-server", "relay-pattern-server",
                  "engine-server", "movie-server", "health-server", "wide-movie-server", "wide-health-server",
                  "repeat-server", "index-server", "asset-server", "session-server", "live-server",
                  "setup-server", "profile-server", "lambda-server", "layout-server", "layout-reopen-server",
                  "layout-edit-server", "setup-save-server", "setup-read-server",
                  "history-save-server", "history-read-server", "history-edit-server", "history-draft-server",
                  "history-clear-server", "history-bookmark-server", "history-unpin-server",
                  "history-newer-server", "history-stale-server", "history-fresh-server",
                  "history-rename-server", "history-rename-replay-server", "history-select-server",
                  "history-selection-replay-server", "history-selection-omitted-server",
                  "history-selection-only-server", "history-selection-ordered-server",
                  "history-switch-server", "history-switch-replay-server", "checkpoint-server",
                  "fallback-server"] {
        let role = label.rsplit_once('-').map_or(label, |(_, role)| role);
        let path = format!("{label}.wire");
        if label != role && !std::path::Path::new(&path).exists() { continue; }
        let bytes = std::fs::read(&path).unwrap();
        let desc = program_descriptor::decode(&bytes).unwrap();
        let packed = std::fs::metadata(format!("verified/share/antimatter/{role}.nil.lz4")).unwrap().len();
        let mut args = match label {
            "setup-server" => b"server\0trace\0antimatter__setup__default_setup\0".to_vec(),
            "profile-server" => b"server\0trace\0antimatter__preferences__default_profile\0".to_vec(),
            _ => format!("{role}\0trace\0main\0{}\0/test/renderer\0/test/state\0\0", 47156).into_bytes(),
        };
        if role == "desktop" {
            args.extend_from_slice(b"/test/provider\0http://127.0.0.1:47156/\0--smoke\0");
        }
        let grants = if matches!(label, "timed-desktop" | "loopback-desktop" | "loopback-server" |
                                  "startup-server" | "catalog-server" | "settings-server" | "relay-server" |
                                  "relay-pattern-server" | "engine-server" | "movie-server" | "health-server" |
                                  "wide-movie-server" | "wide-health-server" | "repeat-server" | "index-server" |
                                  "asset-server" | "session-server" | "live-server" | "lambda-server" |
                                  "layout-server" | "layout-reopen-server" | "layout-edit-server" |
                                  "setup-save-server" | "setup-read-server" | "history-save-server" |
                                  "history-read-server" | "history-edit-server" | "history-draft-server" |
                                  "history-clear-server" | "history-bookmark-server" | "history-unpin-server" |
                                  "history-newer-server" | "history-stale-server" | "history-fresh-server" |
                                  "history-rename-server" | "history-rename-replay-server" | "history-select-server" |
                                  "history-selection-replay-server" | "history-selection-omitted-server" |
                                  "history-selection-only-server" | "history-selection-ordered-server" |
                                  "history-switch-server" | "history-switch-replay-server" |
                                  "checkpoint-server" | "fallback-server") {
            service::file_read | service::clock_read
        } else {
            service::file_read
        };
        let expected = program_descriptor::try_new(
            0x804000, 64 << 20, 0x41, packed, 0, grants, &args
        ).unwrap();
        assert_eq!(desc, expected);
        assert_eq!(desc.encode().as_slice(), bytes);
        println!("{label} live ANPG round trip passed, {} argument bytes, service mask {grants}", args.len());
    }
}
RS
./check
