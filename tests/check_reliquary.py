#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Black-box admission tests for a signed Antimatter Next Reliquary bundle."""

import argparse
from hashlib import sha256
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import tempfile


HEADER = struct.Struct("<8sHHI6Q")
SIGNATURE_SIZE = 64
APP = "antimatter-next.re"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def file_digest(path):
    return sha256(path.read_bytes()).hexdigest()


def check_assets(renderer, policy, index):
    """Derive the allowlist from the projected HTML independently of the launcher."""
    names = set()

    class References(HTMLParser):
        def handle_starttag(self, tag, attrs):
            fields = dict(attrs)
            if tag == "script" and (fields.get("type") or "").lower() == "module" and "src" in fields:
                path, ext = fields["src"], ".js"
            elif tag == "link" and (fields.get("rel") or "").lower() in ("modulepreload", "stylesheet"):
                path = fields.get("href")
                ext = ".js" if fields["rel"].lower() == "modulepreload" else ".css"
            else:
                return
            require(len(fields) == len(attrs) and path and len(path) <= 69 and path.endswith(ext)
                    and re.fullmatch(r"/assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8}\.(js|css)", path),
                    "unexpected renderer URL")
            names.add(path[1:])

    parser = References()
    parser.feed((renderer / "index.html").read_text(encoding="utf-8"))
    parser.close()
    require(1 <= len(names) <= 32, "invalid renderer asset count")
    for name in names:
        path = renderer / name
        require(path.is_file() and 0 < path.stat().st_size <= 2097152, f"invalid renderer asset: {name}")
    expected = dict(index, fixtures=["asset", "asset-reopen"], members=sorted(names),
                    text_limit=6291456, request={"method": "GET", "max_bytes": 128},
                    snapshot={"max_bytes": 2097152, "read_limit": 2097152, "modified_ms": 1700000000000},
                    response={"status": 200, "max_bytes": 2098176})
    require(json.dumps(policy, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "wrong renderer asset policy")


def check_session(renderer, policy, asset):
    """Apply the session bounds to the independently checked asset inventory."""
    paths = ["index.html", *asset["members"]]
    require(2 <= len(paths) <= 20, "invalid renderer session client count")
    require(sum((renderer / name).stat().st_size for name in paths) <= 4194304,
            "renderer session exceeds total byte limit")
    expected = dict(asset, fixtures=["session", "session-reopen"], clients=len(paths),
                    wait={"timeout_ms": 100, "count": 2 * len(paths), "ready": 1},
                    step_limit=3276800, call_limit=51200, clock_limit=1920, service_limit=1024,
                    total_bytes=4194304, text_limit=9437184, cell_limit=32768)
    require(json.dumps(policy, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "wrong renderer session policy")


def check_live(renderer, policy, session, *, first_run_profile=False, lambda_desktop=False, lambda_layout=False,
               lambda_edit=False, setup_completion=False, conversation_restart=False, conversation_edit=False,
               renderer_checkpoint=False, conversation_draft=False, clear_draft=False, stale_draft=False,
               preserve_clear=False, message_bookmark=False, remove_bookmark=False, draft_revisions=False,
               multiline_draft=False, unicode_escapes=False, thread_rename=False, stale_rename=False,
               stale_selection=False, empty_selection=False, selection_fallback=False, selection_switch=False):
    """Discover literal TTF URLs in direct stylesheets, independent of the launcher."""
    members = set(session["members"])
    for name in session["members"]:
        if not name.endswith(".css"):
            continue
        css = (renderer / name).read_text(encoding="utf-8")
        # Skip quoted content and comments, keeping the url(...) tokens intact.
        tokens = re.finditer(r'''(?<![\w-])url\([^)]*(?:\)|\Z)|/\*.*?(?:\*/|\Z)|\\.|'''
                             r'''"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*' ''', css,
                             re.IGNORECASE | re.DOTALL | re.VERBOSE)
        for token in tokens:
            text = token[0]
            if text[:4].lower() != "url(" or ".ttf" not in text.lower():
                continue
            match = re.fullmatch(r'''(?i:url)\(\s*(["']?)/(assets/[a-zA-Z0-9_-]+-[a-zA-Z0-9_-]{8}\.ttf)\1\s*\)''',
                                 text)
            require(match and len(match[2]) <= 68, "invalid renderer font URL")
            path = renderer / match[2]
            require(path.is_file() and 0 < path.stat().st_size <= 2097152, "invalid renderer font")
            members.add(match[2])
    clients = len(members) + 1
    require(2 <= clients <= 20, "invalid live renderer client count")
    require(sum((renderer / name).stat().st_size for name in ("index.html", *members)) <= 4194304,
            "live renderer exceeds total byte limit")
    stale_draft = stale_draft or preserve_clear
    clear_draft = clear_draft or stale_draft
    message_bookmark = message_bookmark or remove_bookmark
    require(sum((selection_fallback, empty_selection, selection_switch)) <= 1, "mixed selection tests")
    stale_selection = stale_selection or empty_selection or selection_fallback or selection_switch
    stale_rename = stale_rename or stale_selection
    thread_rename = thread_rename or stale_rename
    unicode_escapes = unicode_escapes or thread_rename
    multiline_draft = multiline_draft or unicode_escapes
    draft_revisions = draft_revisions or multiline_draft
    require(sum((message_bookmark, clear_draft, draft_revisions)) <= 1, "mixed conversation profiles")
    conversation_draft = conversation_draft or clear_draft or message_bookmark or draft_revisions
    renderer_checkpoint = renderer_checkpoint or conversation_draft
    conversation_edit = conversation_edit or renderer_checkpoint
    conversation_restart = conversation_restart or conversation_edit
    setup_completion = setup_completion or conversation_restart
    lambda_layout = lambda_layout or lambda_edit or setup_completion
    lambda_desktop = lambda_desktop or lambda_layout
    if lambda_desktop:
        clients += 3 if lambda_layout else 2
    expected = dict(session, fixtures=["live"], members=sorted(members), clients=clients,
                    wait={"timeout_ms": 100, "count": 2 * clients, "ready": 1},
                    order="index-then-browser", bridge=["setup:get"], ready="ready")
    if first_run_profile or lambda_desktop:
        expected.update(bridge=["setup:get", "user:get"],
                        profile_function="antimatter__preferences__default_profile")
    if lambda_desktop:
        expected["guest_bridge"] = {
            "method": "POST", "path": "/api/bridge", "max_bytes": 256, "response_limit": 1024,
            "channels": ["surface:get", "surface:open-layout"],
            "missing": ["/state/desktop-surface.json", "/state/lambda-layout.json"],
        }
    if lambda_layout:
        expected["guest_bridge"]["channels"].append("surface:commit-layout")
        expected["guest_bridge"]["max_bytes"] = 4096
        reopened = clients if renderer_checkpoint else clients - 1
        expected["layout"] = {
            "expected_version": 0, "max_bytes": 3072, "commits": 1,
            "reopen": {"clients": reopened, "waits": 2 * reopened,
                       "response_limit": 4096, "read_limit": 921600},
        }
    if lambda_edit:
        expected["edit"] = {"clients": 6, "waits": 12, "member": min(members), "expected_version": 1,
                            "commits": 2, "name": "Plan", "stale_name": "Old!"}
    if setup_completion:
        expected["completion"] = {
            "clients": 4, "waits": 8, "member": min(members),
            "save": ["user:set", "setup:complete"], "read": ["user:get", "setup:get"],
            "name": "Ada", "read_limit": 32768, "max_bytes": 768,
            "request_limit": 256, "response_limit": 1024,
        }
    if conversation_restart:
        expected["history"] = {
            "member": min(members), "save": ["conversations:load", "conversations:save"],
            "read": ["conversations:load"], "save_clients": 4, "read_clients": 3,
            "save_waits": 8, "read_waits": 6, "request_limit": 1024, "response_limit": 1024,
            "max_bytes": 768, "read_limit": 32505856, "drain_ms": 10000,
            "thread": {"id": "desk-1", "title": "A2E notebook", "messages": [],
                       "createdAt": 1700000000000, "pinnedAt": 1700000000001},
        }
    if conversation_edit:
        expected["history_edit"] = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": min(members), "base_revision": 1, "request_limit": 1024, "response_limit": 1024,
            "message": {"id": "note-1", "role": "user", "content": "Keep this note after restart."},
            "stale_content": "Replace this with a stale note.",
        }
    if renderer_checkpoint:
        expected["checkpoint"] = {
            "channel": "conversations:save", "mode": "receipt", "revision": 2, "requests": 1,
            "request_limit": 1024, "response_limit": 1024,
            "body_sha256": "912fc2e069e007523be7ad263010ba04f13c15e4ca69ec4eff53171d517eb231",
            "reply_sha256": "5def99c07e990a054c68bd2da389a3c0beea65c443bdf20a0385d1c9919afdda",
        }
    if conversation_draft:
        expected["history_draft"] = {
            "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
            "member": min(members), "base_revision": 2, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024,
            "draft": {"text": "Keep this draft.", "attachments": []},
            "body_sha256": "0a21facf16f14157f0fc369bb95ee5e0384792fb8750740f0bcb6bc4abfb517c",
        }
        expected["checkpoint"].update(
            revision=3,
            body_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
            reply_sha256="d4bda96f2055da1109941c01926d9821b5fc738c99245e4bff4fb02547320858",
        )
    if clear_draft:
        expected["history_clear"] = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": min(members), "base_revision": 3, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024, "drafts": {},
            "body_sha256": "433af46d5b81463779464de9d4c9f82762a1d347ff3089b9e2c831ba04336a9f",
        }
        expected["checkpoint"].update(
            revision=4,
            body_sha256="b0ad2fea077d6c3167a859e617bab92048e63ff1cca96027768815874232a665",
            reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f",
        )
    if message_bookmark:
        expected["history_bookmark"] = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": min(members), "base_revision": 3, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024,
            "bookmark": {"id": "pin-note-1", "threadId": "desk-1", "messageId": "note-1",
                         "createdAt": 1700000000002, "snippet": "Keep this note after restart.", "sourceName": "Ada"},
            "body_sha256": "9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6",
            "delayed_sha256": "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
        }
        expected["checkpoint"].update(
            revision=4,
            body_sha256="dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191",
            reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f",
        )
    if draft_revisions:
        expected["history_newer"] = dict(
            expected["history_draft"], base_revision=3, save=["conversations:save"] * 2,
            draft={"text": "This is a newer unsent message.", "attachments": []},
            body_sha256="cf849d576929d09309b22b10a4efe81ccfabddf1e8bc4bb16bab978374e21047",
            delayed_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
        )
        expected["history_fresh"] = dict(
            expected["history_draft"], base_revision=4,
            draft={"text": "Fresh edit after restart.", "attachments": []},
            body_sha256="f43646c792466eadf0976ac76a37be9091497fbccb276d5426d0f7b024b729ea",
        )
        expected["checkpoint"].update(
            revision=5,
            body_sha256="a23bdf98a853dacd06988356e5a7cba6e2e9458f6a11034f50a381b369b3b55f",
            reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c",
        )
        if multiline_draft:
            expected["history_fresh"].update(
                draft={"text": "Café 東京 📝\nSave \"cafe\u0301\" in C:\\notes", "attachments": []},
                body_sha256=("0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192" if unicode_escapes else
                             "53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930"),
            )
            expected["checkpoint"]["body_sha256"] = "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354"
    if thread_rename:
        expected["history_rename"] = dict(
            expected["history_fresh"], base_revision=5, title="Café 東京 📝",
            body_sha256="5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212",
        )
        del expected["history_rename"]["draft"]
        expected["checkpoint"].update(
            revision=6,
            body_sha256="e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f",
            reply_sha256="782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1",
        )
    if stale_draft or message_bookmark or draft_revisions:
        expected["history_stale"] = {
            "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
            "member": min(members), "base_revision": 3, "current_revision": 4, "thread_revision": 2,
            "mode": "receipt", "request_limit": 1024, "response_limit": 1024,
            "body_sha256": "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
        }
        if preserve_clear or message_bookmark or draft_revisions:
            expected["history_stale"]["allow_replace"] = False
    if stale_rename:
        expected["history_rename_replay"] = dict(
            expected["history_stale"], base_revision=5, current_revision=6, current_thread_revision=3,
            body_sha256="115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354",
        )
    if stale_selection:
        selection = dict(expected["history_rename_replay"], active_thread_id=None if selection_fallback else "desk-2")
        del selection["thread_revision"], selection["current_thread_revision"]
        for phase, digest in {
            "history_select": ("3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc"
                               if empty_selection else
                               "995f94a7af4ec2368089698e182c2cf3d97afb178c82d497fd5c47b766d2dd8b"
                               if selection_fallback else
                               "c61b939f797839a9df91d5dcc3960307b187231a9d7ccdded5e6337b79dd435a"),
            "history_selection_replay": "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354",
            "history_selection_omitted": "c866731d5674006d27b658db573083fd4dabe54476b68e2c29c81d4e816ec00e",
            "history_selection_only": "b3b6b24dc7fadefb3d8564b641e5de6bae2ef0893eee79faee665077c794e925",
            "history_selection_ordered": ("bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b"
                                          if empty_selection else
                                          "00913cc904daeb824676677ca7592f99422661e90d8d82aa9badff87bb0f8afb"),
        }.items():
            publish = phase == "history_select"
            expected[phase] = dict(selection, base_revision=6 if publish else 5, current_revision=6 if publish else 7,
                                   allow_replace=publish, body_sha256=digest)
        expected["checkpoint"].update(
            revision=7,
            body_sha256=("a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032"
                         if empty_selection else
                         "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d"),
            reply_sha256="514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4",
        )
        if selection_fallback:
            expected["checkpoint"].update(
                allow_replace=True, active_thread_id="desk-2", result_revision=8,
                reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1",
            )
        if selection_switch:
            expected["history_switch"] = dict(
                selection, base_revision=7, current_revision=7, active_thread_id="desk-1", allow_replace=True,
                body_sha256="2613071c73ecdc16bd66dcf7b65e187908017f8e9154bb9ac6b30e6a81786f6d",
            )
            expected["history_switch_replay"] = dict(
                selection, base_revision=7, current_revision=8, active_thread_id="desk-1", allow_replace=False,
                body_sha256="b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d",
            )
            expected["checkpoint"].update(
                revision=8,
                body_sha256="3ea99ea4b12ab02e5fd63c89dd22e3944ab384c63132307b4e6dfc5c4f51baaa",
                reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1",
            )
    if remove_bookmark:
        expected["history_bookmark"]["save"] = ["conversations:save", "conversations:load"]
        del expected["history_bookmark"]["delayed_sha256"]
        expected["history_unpin"] = {
            "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
            "member": min(members), "base_revision": 4, "thread_revision": 2, "mode": "receipt",
            "request_limit": 1024, "response_limit": 1024, "pinned": [],
            "body_sha256": "0f6380f18550dfe150631d9fa81bbbef3503bc2b35b8a7b576b2c9a809cd5b57",
            "delayed_sha256": "dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191",
        }
        expected["history_stale"].update(
            base_revision=4, current_revision=5,
            body_sha256="dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191",
        )
    if remove_bookmark or (stale_draft and not preserve_clear):
        expected["checkpoint"].update(
            revision=5,
            body_sha256="5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e",
            reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c",
        )
    require(json.dumps(policy, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "wrong live renderer policy")


def check_profile(reply, receipt):
    """Check the direct guest result without the live bridge or a host provider."""
    require(reply["event"] == "nil.executed" and reply["execution"] == "anpg-native-nil"
            and reply["role"] == "server" and reply["function"] == "antimatter__preferences__default_profile"
            and reply["reliquary_sha256"] == receipt["sha256"] and reply["sha256"] == receipt["roles"]["server"]
            and isinstance(reply["value"], str), "wrong first-run profile call")

    def fields(pairs):
        require(len(pairs) == 4 and len(dict(pairs)) == 4, "wrong first-run profile fields")
        return dict(pairs)

    profile = json.loads(reply["value"], object_pairs_hook=fields)
    require(json.dumps(profile, sort_keys=True) == '{"about": "", "name": "", "pronouns": "", "updatedAt": 0}',
            "wrong first-run profile defaults")


def check_resources(root):
    """Check the entire published tree, independently of the CLI's inventory."""
    data = root / "share/antimatter"
    report = json.loads((root / "a2e.json").read_text(encoding="utf-8"))
    guest = root / "antimatter-next.an"
    require(guest.read_bytes().startswith(b"\x7fELF"), "missing embedded guest ELF")
    require(file_digest(guest) == report["image_sha256"], "embedded guest identity mismatch")
    require((data / "icon.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"), "invalid icon")
    require((data / "release-version").read_text(encoding="utf-8").strip(), "empty release version")
    expected = {root / "a2e.json", guest, data / "icon.png", data / "release-version"}
    require(set(report["roles"]) == {"server", "desktop"}, "unexpected application roles")
    for role, info in report["roles"].items():
        packed = data / f"{role}.nil.lz4"
        descriptor = data / f"{role}.anpg"
        expected.update((packed, descriptor))
        require(packed.stat().st_size == info["packed_bytes"]
                and file_digest(packed) == info["packed_sha256"], f"{role}: packed identity")
        body = descriptor.read_bytes()
        require(len(body) == 256 and body[:8] == b"ANPG\x01\x00\x00\x01"
                and struct.unpack_from("<Q", body, 32)[0] == packed.stat().st_size
                and struct.unpack_from("<Q", body, 48)[0] == 2
                and body[64] == len(role) and body[65:65 + len(role)] == role.encode(),
                f"{role}: descriptor does not describe this edition")
    renderer = data / "renderer"
    require("index.html" in report["renderer"], "missing renderer entry")
    expected.update(renderer / name for name in report["renderer"])
    entries = list(root.rglob("*"))
    require(all(not p.is_symlink() and (p.is_dir() or p.is_file()) for p in entries),
            "extracted a link or a special file")
    actual = {p for p in entries if p.is_file()}
    require(actual == expected, f"unexpected or missing resources: {actual ^ expected}")
    hashes = {p.relative_to(root).as_posix(): file_digest(p) for p in actual}
    for name, digest in report["renderer"].items():
        require(hashes[f"share/antimatter/renderer/{name}"] == digest, f"renderer mismatch: {name}")
    return hashes


def check(bundle, scratch):
    image = bundle / APP
    cli = bundle / "a2e"
    public = bundle / "libexec/reliquary.pub"
    require(public.is_file() and not public.is_symlink() and public.stat().st_size == 32,
            "expected an external 32-byte Ed25519 public key")
    original = image.read_bytes()
    key = public.read_bytes()
    magic, version, size, profile, start, length, payload, count, total, reserved = HEADER.unpack_from(original)
    require((magic, version, size, profile) == (b"ANPROG\r\n", 2, HEADER.size,
                                               int.from_bytes(b"A2E1", "little")),
            "unexpected Reliquary framing")
    require(start == size and length > 0 and payload == start + length and count > 0
            and payload + count + SIGNATURE_SIZE == total == len(original) and reserved == 0,
            "inconsistent signed section bounds")
    manifest = original[start:payload]
    metadata = json.loads(manifest.decode("utf-8"))
    require(metadata["key_sha256"] == sha256(key).hexdigest(), "wrong manifest key identity")
    require(metadata["grants"] == ["edition_read"], "unexpected application authority")
    support_files = {"launch", "reliquary.pub"}
    policy = metadata["report"].get("linux_probe")
    if policy is not None:
        support_files.update(("a2e_probe.py", "probe_state.py"))
        adapter = policy["adapter_sha256"]
        if adapter:
            support_files.add("probe-webview")
            require(file_digest(public.parent / "probe-webview") == adapter, "wrong probe adapter")
        expected = {"server": ["file.exists", "file.create_private_directory", "file.is_private_directory",
                               "file.acquire_file_lock"],
                    "desktop": ["webview.v1.configure", "webview.v1.window", "webview.v1.show",
                                "webview.v1.close"] if adapter else []}
        revision = {f"a2e.linux.probe.v{i}": i for i in range(1, 40)}.get(policy["schema"])
        require(revision is not None, "unknown probe schema")
        require(("settings" in policy) == (revision >= 6), "wrong settings scope")
        require(("relay" in policy) == (revision >= 7), "wrong relay scope")
        require(("engine" in policy) == (revision >= 8), "wrong engine scope")
        require(("movie" in policy) == (revision >= 9), "wrong movie scope")
        require(("health" in policy) == (revision >= 10), "wrong health scope")
        require(("repeat" in policy) == (revision >= 12), "wrong repeat scope")
        require(("index" in policy) == (revision >= 13), "wrong renderer index scope")
        require(("asset" in policy) == (revision >= 14), "wrong renderer asset scope")
        require(("session" in policy) == (revision >= 15), "wrong renderer session scope")
        require(("live" in policy) == (revision >= 16), "wrong live renderer scope")
        if revision >= 16:
            require(adapter, "live renderer requires a WebView adapter")
            support_files.add("probe_live.py")
        require("pattern_sha256" not in policy or revision >= 7, "pattern helper outside relay scope")
        require(revision < 8 or "pattern_sha256" in policy, "engine requires a pattern helper")
        if revision >= 2:
            expected["server"] += ["std_time.now", "net.listen"]
            if adapter:
                expected["desktop"] += ["std_time.monotonic_milliseconds", "webview.v1.poll",
                                        "webview.v1.event_number", "webview.v1.event_text",
                                        "webview.v1.release_event", "webview.v1.set_minimum_window_size"]
            else:
                require(policy["desktop_anpg"] == "", "desktop clock without a provider")
            if revision >= 3:
                support_files.update(("probe_listener.py", "probe_renderer.py"))
                expected["server"] += ["net.set_blocking", "net.watch", "std_time.monotonic_milliseconds"]
                if adapter:
                    expected["desktop"] += ["webview.v1.navigate", "webview.v1.evaluate_function"]
                require(("smoke" in policy) == bool(adapter), "wrong smoke policy scope")
            if revision >= 4:
                support_files.add("probe_hosted.py")
                expected["server"] += ["random.hex", "file.is_executable", "file.inspect_rooted_directory",
                                       "file.probe_verified_rooted_path",
                                       "file.create_verified_rooted_private_directory"]
                require(("paired_server" in policy) == bool(adapter), "wrong paired server policy scope")
                require(policy["startup"] == {"random_bytes": 24, "draws": 1, "root": "/state",
                                               "git_candidates": ["/usr/bin/git", "/bin/git"],
                                               "child": "model-downloads"}, "wrong startup policy")
            if revision >= 5:
                expected["server"] += ["file.list_verified_rooted_directory",
                                       "file.inspect_verified_rooted_directory", "file.read_owned_rooted_snapshot",
                                       "random.bytes", "checksum.sha256_hex"]
                require(policy["catalog"] == {
                    "path": "/state/model-downloads", "limit": 4096, "reply_bytes": 1024,
                    "fixtures": ["catalog", "catalog-seeded"],
                    "missing": ["pensieve", "ny-tools.json", "tasks.json", "idle-compaction.json",
                                "impulse-schedule.json", "/share/antimatter/vendor/pensieve"],
                    "snapshot_bytes": 4096, "journal_bytes": 16, "draws": 1,
                    "settings": "/state/dimension-settings", "lock": "settings.lock", "checksum": "ADKS1-empty"
                }, "wrong catalog policy")
            if revision >= 6:
                expected["server"] += ["file.write_bytes_durable", "file.is_private_regular_file",
                                       "file.read_regular_bytes", "file.file_lock_is_held"]
                require(policy["settings"] == {
                    "fixtures": ["settings", "settings-reopen"], "path": "/state/dimension-settings/settings.bin",
                    "read_limit": 262144, "reopen": "same-inode-read-only",
                    "create_sha256": "77952b500a71470e2a22ad909df889680ddc3edd4323a74f3694d13b55d932de",
                    "replace_sha256": "b55fb544df4339410482a5c21160fa86da903052e3e28c0281e0c9d066fbf9af"
                }, "wrong settings policy")
            if revision >= 7:
                relay = {
                    "fixtures": ["relay", "relay-reopen"], "random_bytes": 8, "draws": 1,
                    "runtime": "/runtime", "home": "/home",
                    "sdk_candidates": ["/home/Desktop/exec-nil-framework/sdk/nilcompiler",
                                       "/home/exec-nil-framework/sdk/nilcompiler"],
                    "missing": ["model-download-location", "goetic-preferences.json"],
                }
                # Python equality alone accepts true as 1 and 8.0 as 8.
                require(json.dumps(policy["relay"], sort_keys=True) == json.dumps(relay, sort_keys=True),
                        "wrong relay policy")
                if "pattern_sha256" in policy:
                    helper = public.parent / "probe-pattern"
                    require(helper.is_file() and not helper.is_symlink()
                            and file_digest(helper) == policy["pattern_sha256"], "wrong pattern helper")
                    support_files.add(helper.name)
                    expected["server"].append("regex.search")
            if revision >= 8:
                # The server reuses the signed relay operations. Only these
                # fixtures may see the additional paths and fixed environment.
                engine = {
                    "fixtures": ["engine", "engine-reopen"], "keyring": "off", "search_path": "/usr/bin:/bin",
                    "beholdd": ["/state/vendor/beholdd/bin/beholdd", "/usr/bin/beholdd", "/bin/beholdd"],
                    "manifest": "/state/vendor/beholdd/manifest.json", "read_limit": 65536,
                    "missing": ["/home/.beholdd/config.v2.yaml", "/state/vendor/beholdd/share/config.example.yaml",
                                "/state/vulkan-workload-selection.json", "/state/image-generation.json",
                                "/state/audio-generation.json"],
                    "tools": ["git", "gh"],
                }
                require(json.dumps(policy["engine"], sort_keys=True) == json.dumps(engine, sort_keys=True),
                        "wrong engine policy")
            if revision >= 9:
                expected["server"] += ["net.wait", "net.next_ready"]
                movie = {
                    "fixtures": ["movie", "movie-reopen"], "call_limit": 8192,
                    "clock_limit": 96, "local_limit": 288 if revision >= 11 else 256,
                    "missing": ["/state/movie-generator-binding.json", "/state/movie-comfy-binding.json",
                                "/state/movie-video-endpoint-binding.json"],
                    "rooted_missing": ["/state/universes", "/state/node-agent"],
                    "profile_missing": ["/state/desktop-avatar.json", "/state/features.json",
                                        "/state/local-providers.json"],
                    "wait": {"timeout_ms": 100, "count": 1, "ready": 0},
                }
                require(json.dumps(policy["movie"], sort_keys=True) == json.dumps(movie, sort_keys=True),
                        "wrong movie policy")
            if revision >= 10:
                expected["server"] += ["net.accept", "net.set_no_delay", "net.peer_address", "net.receive",
                                       "net.received", "net.send_some", "net.unwatch", "net.close"]
                health = {
                    "fixtures": ["health", "health-reopen"], "call_limit": 8192,
                    "clock_limit": 128, "local_limit": 288 if revision >= 11 else 256, "clients": 1,
                    "wait": {"timeout_ms": 100, "count": 2, "ready": 1},
                    "request": {"method": "GET", "path": "/healthz", "max_bytes": 128},
                    "response": {"status": 200, "max_bytes": 1024},
                }
                require(json.dumps(policy["health"], sort_keys=True) == json.dumps(health, sort_keys=True),
                        "wrong health policy")
            if revision >= 12:
                repeat = dict(health, fixtures=["repeat", "repeat-reopen"], clients=2,
                              step_limit=327680, call_limit=10240, clock_limit=192,
                              wait={"timeout_ms": 100, "count": 4, "ready": 1})
                require(json.dumps(policy["repeat"], sort_keys=True) == json.dumps(repeat, sort_keys=True),
                        "wrong repeat policy")
            if revision >= 13:
                expected["server"].append("file.read_rooted_snapshot")
                index = dict(health, fixtures=["index", "index-reopen"], step_limit=327680, cell_limit=10240,
                             call_limit=10240, clock_limit=192,
                             request={"method": "GET", "path": "/", "max_bytes": 128},
                             setup={"path": "/state/setup.json", "function": "antimatter__setup__default_setup"},
                             snapshot={"path": "/renderer/index.html", "max_bytes": 2048,
                                       "read_limit": 2097152, "modified_ms": 1700000000000},
                             response={"status": 200, "max_bytes": 2816})
                require(json.dumps(policy["index"], sort_keys=True) == json.dumps(index, sort_keys=True),
                        "wrong renderer index policy")
            if revision >= 19:
                expected["server"] += ["file.create_verified_rooted_file",
                                       "file.read_verified_rooted_snapshot_with_permissions"]
            if revision >= 21:
                expected["server"] += ["file.read_versioned_rooted_snapshot", "file.replace_versioned_owned_rooted_file"]
            if revision == 20:
                expected["server"] += ["file.rooted_stage_removal_open", "file.rooted_stage_unlink_file"]
        require(policy["operations"] == expected, "unexpected probe authority")
        for role, operations in expected.items():
            inventory = metadata["report"]["roles"][role]["interop_targets"]
            declared = {(site["namespace"], site["target"]) for site in inventory
                        if type(site["sites"]) is int and site["sites"] > 0}
            for operation in operations:
                site = (("std_time", operation.removeprefix("std_time.")) if operation.startswith("std_time.")
                        else ("intrinsic", operation))
                if role == "server" and operation == "std_time.now" and site not in declared:
                    count = metadata["report"]["roles"][role]["opcodes"].get("TIME_NOW")
                    require(type(count) is int and 0 < count <= 1_000_000, "missing server wall-clock opcode")
                else:
                    require(site in declared, f"{role}: missing signed call site for {operation}")
    require({p.name for p in public.parent.iterdir()} == support_files
            and not any(bundle.rglob("*.key")), "unexpected signing material or launcher files")

    trace = scratch / "trace.jsonl"
    reached = scratch / "entered-launcher"
    temporary = scratch / "runtime"
    temporary.mkdir()
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(scratch),
           "TMPDIR": str(temporary), "PYTHONDONTWRITEBYTECODE": "1",
           "PYTHONNOUSERSITE": "1", "A2E_TRACE": str(trace)}

    def invoke(*args, reject=False, expected=0):
        result = subprocess.run(args, cwd=scratch, env=env, capture_output=True, timeout=30)
        accepted = result.returncode == expected
        require(result.returncode >= 0 and accepted != reject and b"Traceback (" not in result.stderr,
                f"{args!r}: exit {result.returncode}, stderr {result.stderr[:400]!r}")
        if reject:
            require(not result.stdout and result.stderr.startswith(b"a2e: "),
                    f"{args!r}: expected a clean rejection without an admission receipt")
            require(not os.path.lexists(trace), "rejected image wrote a delivery trace")
            require(not os.path.lexists(reached), "rejected image reached the application launcher")
            require(not any(temporary.iterdir()), "rejection leaked a temporary projection")
        return result.stdout

    renamed = scratch / "authentic renamed app.re"
    renamed.write_bytes(original)
    receipt = json.loads(invoke(cli, "inspect", image))
    require(receipt["event"] == "reliquary.admitted" and receipt["signature"] == "Ed25519"
            and receipt["profile"] == "A2E1" and receipt["sha256"] == sha256(original).hexdigest()
            and receipt["bytes"] == len(original) and receipt["key_sha256"] == sha256(key).hexdigest()
            and receipt["executed"] is False and receipt["native_anomalous_execution"] is False,
            "incorrect inspection receipt")
    require(all(receipt[name] == metadata[name] for name in
                ("application", "entry", "architecture", "abi", "grants"))
            and receipt["image_sha256"] == metadata["report"]["image_sha256"]
            and receipt["runtime"] == metadata["report"]["runtime"]
            and receipt["roles"] == {role: row["sha256"] for role, row in metadata["report"]["roles"].items()},
            "verified entry, role or runtime identity missing from inspection")
    require(json.loads(invoke(cli, "inspect", renamed)) == receipt, "inspection depends on filename")
    extracted = scratch / "verified"
    second = scratch / "verified renamed"
    for source, dest in ((image, extracted), (renamed, second)):
        require(json.loads(invoke(cli, "unpack", source, dest)) == receipt, "unpack receipt differs")
    first = check_resources(extracted)
    if policy and revision >= 13:
        require(0 < (extracted / "share/antimatter/renderer/index.html").stat().st_size <= 2048,
                "renderer index outside signed probe limit")
    if policy and revision >= 14:
        check_assets(extracted / "share/antimatter/renderer", policy["asset"], index)
        member = policy["asset"]["members"][0]
        for args in (("server", "asset"), ("desktop", "asset", member),
                     ("server", "asset-reopen", "index.html"), ("server", "index", member),
                     ("server", "asset", member, member)):
            invoke(cli, "probe", renamed, *args, reject=True)
    if policy and revision >= 15:
        check_session(extracted / "share/antimatter/renderer", policy["session"], policy["asset"])
        for scenario in ("session", "session-reopen"):
            invoke(cli, "probe", renamed, "desktop", scenario, reject=True)
            invoke(cli, "probe", renamed, "server", scenario, member, reject=True)
    if policy and revision >= 16:
        check_live(extracted / "share/antimatter/renderer", policy["live"], policy["session"],
                   first_run_profile=revision >= 17, lambda_desktop=revision >= 18,
                   lambda_layout=revision >= 19, lambda_edit=revision == 20, setup_completion=revision >= 21,
                   conversation_restart=revision >= 22, conversation_edit=revision >= 23,
                   renderer_checkpoint=revision >= 24, conversation_draft=revision >= 25,
                   clear_draft=26 <= revision <= 28, stale_draft=revision in (27, 28),
                   preserve_clear=revision == 28, message_bookmark=revision == 29, remove_bookmark=revision == 30,
                   draft_revisions=revision == 31, multiline_draft=revision == 32, unicode_escapes=revision == 33,
                   thread_rename=revision == 34, stale_rename=revision == 35, stale_selection=revision == 36,
                   empty_selection=revision == 37, selection_fallback=revision == 38, selection_switch=revision == 39)
        invoke(cli, "probe", renamed, "server", "live", reject=True)
        invoke(cli, "probe", renamed, "desktop", "live", member, reject=True)
    require(check_resources(second) == first, "renaming changed the extracted application")
    expected_chunks = [{"path": name, "length": (extracted / name).stat().st_size, "sha256": digest}
                       for name, digest in sorted(first.items()) if name != "a2e.json"]
    require(receipt["chunks"] == len(expected_chunks) and metadata["chunks"] == expected_chunks,
            "published resources differ from the signed inventory")
    require(json.loads((extracted / "a2e.json").read_bytes()) == metadata["report"],
            "the published report differs from the signed manifest")
    if policy:
        for role, field, active in (("desktop", "desktop_anpg", revision >= 2 and bool(adapter)),
                                    ("server", "listener_anpg", revision >= 3)):
            expected_descriptor = ""
            if active:
                descriptor = bytearray((extracted / "share/antimatter" / f"{role}.anpg").read_bytes())
                struct.pack_into("<Q", descriptor, 48, 6)
                expected_descriptor = descriptor.hex()
            require(policy.get(field, "") == expected_descriptor, f"invalid extra {role} clock descriptor")
    require(not os.path.lexists(trace), "inspect or unpack started execution")
    invoke(cli, "run", renamed, "--help")
    invoke(bundle / "antimatter", "--help")
    events = [json.loads(line) for line in trace.read_bytes().splitlines()]
    require(len(events) == 2 and all(event["event"] == "reliquary.admitted"
            and event["sha256"] == receipt["sha256"] for event in events),
            "each help route must admit the image without delivering an edition")
    trace.unlink()
    print(f"Verified original and renamed image, {len(first)} resources and both help routes")

    # Exercise the actual CLI with an isolated trust anchor and a harmless
    # launch boundary. The positive control proves a missing runtime cannot
    # explain the negative cases. Direct entry runs in the guest only.
    host = scratch / "probe"
    support = host / "libexec"
    support.mkdir(parents=True)
    probe = host / "a2e"
    shutil.copy2(cli, probe)
    probe_key = support / public.name
    probe_key.write_bytes(key)
    for name in ("bin/nilinterpreter", "bin/nilbuild", "lib/libnilwebview.so"):
        (host / name).parent.mkdir(exist_ok=True)
        shutil.copy2(bundle / name, host / name)
    launcher = support / "launch"
    launcher.write_text("#!/bin/sh\nprintf '%s' \"$1\" > " + shlex.quote(str(reached)) + "\n")
    launcher.chmod(0o700)
    invoke(probe, "run", renamed, "--smoke")
    require(reached.read_bytes() == b"--smoke", "positive control did not reach launch")
    reached.unlink()
    require(json.loads(trace.read_bytes())["sha256"] == receipt["sha256"],
            "positive control did not produce one matching admission event")
    trace.unlink()

    shutil.copy2(bundle / "bin/a2e-nil", host / "bin/a2e-nil")
    direct = json.loads(invoke(probe, "call", renamed, "desktop", "main"))
    require(direct["reliquary_sha256"] == receipt["sha256"] and direct["value"] == 2
            and direct["execution"] == "anpg-native-nil", "direct call did not reach guest main")
    output = invoke(probe, "exec", renamed, "desktop", expected=2)
    require(output == direct["stdout"].encode() and output.startswith(b"Usage: antimatter-desktop "),
            "direct entry did not return program output")
    events = [json.loads(line)["event"] for line in trace.read_bytes().splitlines()]
    require(events == ["reliquary.admitted", "nil.executed"] * 2, "wrong direct admission order")
    trace.unlink()

    if policy and revision >= 17:
        require(receipt["grants"] == ["edition_read"], "profile requires the ordinary edition-only grant")
        profile = json.loads(invoke(probe, "call", renamed, "server", policy["live"]["profile_function"]))
        check_profile(profile, receipt)
        events = [json.loads(line)["event"] for line in trace.read_bytes().splitlines()]
        require(events == ["reliquary.admitted", "nil.executed"], "wrong profile admission order")
        trace.unlink()

    if policy is not None:
        for name in sorted(f for f in support_files if f.endswith(".py")):
            shutil.copy2(public.parent / name, support / name)
        state = json.loads(invoke(probe, "probe", renamed, "server", "shared"))
        require(state["event"] == "linux.probe" and state["role"] == "server"
                and state["reliquary_sha256"] == receipt["sha256"] and state["locked"] is False
                and state["status"] == "returned" and state["value"] == 3
                and [s["operation"] for s in state["services"]] == policy["operations"]["server"][:3],
                "server probe failed to exercise the shared-state refusal")
        trace.unlink()

        # This image is authentic. Only the isolated host's helper is changed.
        # Without an SDK the signed desktop operation list must be empty instead.
        if adapter:
            (support / "probe-webview").write_bytes(b"wrong adapter")
        refusal = subprocess.run([probe, "probe", renamed, "desktop", "window"], cwd=scratch,
                                 env=env, capture_output=True, timeout=30)
        reason = b"identity mismatch" if adapter else b"no Linux probe authorized"
        require(refusal.returncode == 1 and not refusal.stdout and reason in refusal.stderr
                and refusal.stderr.startswith(b"a2e: "), "desktop probe did not refuse before startup")
        require([json.loads(line)["event"] for line in trace.read_bytes().splitlines()]
                == ["reliquary.admitted"], "desktop refusal reached guest execution")
        trace.unlink()
        require(not reached.exists() and not any(temporary.iterdir()), "probe leaked a launch or projection")

    member = policy["asset"]["members"][0] if policy and revision >= 14 else "assets/main-abcdefgh.js"
    candidate = scratch / "candidate.re"
    destination = scratch / "must not be published"

    def refuse(case, content):
        candidate.write_bytes(content)
        for args in (("inspect", candidate), ("unpack", candidate, destination),
                     ("run", candidate, "--help"), ("run", candidate, "--smoke"),
                     ("run", candidate, "--serve"), ("exec", candidate, "desktop"),
                     ("call", candidate, "server", "main"), ("probe", candidate, "server", "fresh"),
                     ("probe", candidate, "desktop", "window"), ("probe", candidate, "server", "listener"),
                     ("probe", candidate, "desktop", "smoke"), ("probe", candidate, "server", "startup"),
                     ("probe", candidate, "server", "catalog"), ("probe", candidate, "server", "catalog-seeded"),
                     ("probe", candidate, "server", "settings"), ("probe", candidate, "server", "settings-reopen"),
                     ("probe", candidate, "server", "relay"), ("probe", candidate, "server", "relay-reopen"),
                     ("probe", candidate, "server", "engine"), ("probe", candidate, "server", "engine-reopen"),
                     ("probe", candidate, "server", "movie"), ("probe", candidate, "server", "movie-reopen"),
                     ("probe", candidate, "server", "health"), ("probe", candidate, "server", "health-reopen"),
                     ("probe", candidate, "server", "repeat"), ("probe", candidate, "server", "repeat-reopen"),
                     ("probe", candidate, "server", "index"), ("probe", candidate, "server", "index-reopen"),
                     ("probe", candidate, "server", "asset", member),
                     ("probe", candidate, "server", "asset-reopen", member),
                     ("probe", candidate, "server", "session"), ("probe", candidate, "server", "session-reopen"),
                     ("probe", candidate, "desktop", "paired"), ("probe", candidate, "desktop", "live")):
            invoke(probe, *args, reject=True)
            require(not os.path.lexists(destination), f"{case}: published an output directory")
        print(f"Rejected {case} before publication, trace or launch")

    def changed(offset):
        modified = bytearray(original)
        modified[offset] ^= 1
        return modified

    refuse("header mutation", changed(0))
    # Change an ASCII path character while keeping the JSON valid.
    offset = start + manifest.index(b"antimatter-next.an")
    modified = changed(offset)
    json.loads(modified[start:payload])
    refuse("manifest mutation", modified)
    refuse("last payload byte mutation", changed(total - SIGNATURE_SIZE - 1))
    refuse("signature mutation", changed(total - 1))
    refuse("truncation", original[:-1])
    refuse("appended bytes", original + b"trailing data")
    refuse("unsigned guest ELF with .re suffix", (extracted / "antimatter-next.an").read_bytes())
    # The encoded Ed25519 base point is a well-formed, unrelated public key.
    probe_key.write_bytes(b"\x58" + b"\x66" * 31)
    require(probe_key.read_bytes() != key, "wrong-key fixture equals trust anchor")
    refuse("wrong public key", original)
    probe_key.write_bytes(key)

    existing = scratch / "already exists"
    existing.mkdir()
    invoke(probe, "unpack", renamed, existing, reject=True)
    require(existing.is_dir() and not any(existing.iterdir()), "modified an existing empty directory")
    sentinel = existing / "keep"
    sentinel.write_bytes(b"unchanged")
    link = scratch / "linked destination"
    link.symlink_to(existing, target_is_directory=True)
    dangling = scratch / "dangling destination"
    dangling.symlink_to(destination, target_is_directory=True)
    for target in (existing, sentinel, link, dangling):
        invoke(probe, "unpack", renamed, target, reject=True)
        require(list(existing.iterdir()) == [sentinel] and sentinel.read_bytes() == b"unchanged",
                "overwrote the existing directory")
        require(link.readlink() == existing and dangling.readlink() == destination
                and not os.path.lexists(destination), "followed or replaced a destination link")
    require(image.read_bytes() == original and public.read_bytes() == key, "input bundle changed")
    print("Preserved existing directories, a file and both live and dangling symlinks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, metavar="BUNDLE_DIR")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="a2e-reliquary-") as folder:
        check(args.bundle.resolve(strict=True), Path(folder).resolve())
