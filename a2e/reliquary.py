#!/usr/bin/env python3
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""A2E's experimental signed Antimatter Reliquary reader and Linux launcher."""

import json
import os
import re
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HEADER = struct.Struct("<8sHH4s6Q")
PROFILE = (b"ANPROG\r\n", 2, 64, b"A2E1")
LIMIT = 128 << 20
MANIFEST_LIMIT = 2 << 20
SIGNATURE = 64
DATA = "share/antimatter/"
ENTRY = "antimatter-next.an"
ROLES = ("server", "desktop")
FIXED = {ENTRY, DATA + "icon.png", DATA + "release-version"} | {
    DATA + role + ext for role in ROLES for ext in (".anpg", ".nil.lz4")
}
RUNTIME = ("bin/nilinterpreter", "bin/nilbuild", "lib/libnilwebview.so")
POLICY = {"schema": "reliquary.a2e.antimatter.v1", "application": "antimatter-next",
          "entry": ENTRY, "architecture": "x86_64", "abi": "ANPG-v1",
          "grants": ["edition_read"], "arena_bytes": 64 << 20}
ROOT = Path(__file__).resolve().parent


# Optional requests to the Linux test supervisor. The ANPG ceiling above is
# unchanged. Neither ordinary execution nor old images activate this policy.
PROBE_OPS = {
    "server": ["file.exists", "file.create_private_directory", "file.is_private_directory",
               "file.acquire_file_lock"],
    "desktop": ["webview.v1.configure", "webview.v1.window", "webview.v1.show", "webview.v1.close"],
}
TIMED_OPS = {
    "server": [*PROBE_OPS["server"], "std_time.now", "net.listen"],
    "desktop": [*PROBE_OPS["desktop"], "std_time.monotonic_milliseconds",
                "webview.v1.poll", "webview.v1.event_number", "webview.v1.event_text",
                "webview.v1.release_event", "webview.v1.set_minimum_window_size"],
}


LOOPBACK_OPS = {
    "server": [*TIMED_OPS["server"], "net.set_blocking", "net.watch", "std_time.monotonic_milliseconds"],
    "desktop": [*TIMED_OPS["desktop"], "webview.v1.navigate", "webview.v1.evaluate_function"],
}
STARTUP_OPS = {**LOOPBACK_OPS, "server": [*LOOPBACK_OPS["server"], "random.hex",
                                        "file.is_executable", "file.inspect_rooted_directory",
                                        "file.probe_verified_rooted_path",
                                        "file.create_verified_rooted_private_directory"]}
CATALOG_OPS = {**STARTUP_OPS, "server": [*STARTUP_OPS["server"], "file.list_verified_rooted_directory",
                                        "file.inspect_verified_rooted_directory", "file.read_owned_rooted_snapshot",
                                        "random.bytes", "checksum.sha256_hex"]}
CATALOG_POLICY = {"path": "/state/model-downloads", "limit": 4096, "reply_bytes": 1024,
                  "fixtures": ["catalog", "catalog-seeded"],
                  "missing": ["pensieve", "ny-tools.json", "tasks.json", "idle-compaction.json",
                              "impulse-schedule.json", "/share/antimatter/vendor/pensieve"],
                  "snapshot_bytes": 4096, "journal_bytes": 16, "draws": 1,
                  "settings": "/state/dimension-settings", "lock": "settings.lock", "checksum": "ADKS1-empty"}
SETTINGS_OPS = {**CATALOG_OPS, "server": [*CATALOG_OPS["server"], "file.write_bytes_durable",
                                          "file.is_private_regular_file", "file.read_regular_bytes",
                                          "file.file_lock_is_held"]}
SETTINGS_POLICY = {
    "fixtures": ["settings", "settings-reopen"], "path": "/state/dimension-settings/settings.bin",
    "read_limit": 262144, "reopen": "same-inode-read-only",
    "create_sha256": "77952b500a71470e2a22ad909df889680ddc3edd4323a74f3694d13b55d932de",
    "replace_sha256": "b55fb544df4339410482a5c21160fa86da903052e3e28c0281e0c9d066fbf9af",
}
RELAY_POLICY = {
    "fixtures": ["relay", "relay-reopen"], "random_bytes": 8, "draws": 1,
    "runtime": "/runtime", "home": "/home",
    "sdk_candidates": ["/home/Desktop/exec-nil-framework/sdk/nilcompiler",
                       "/home/exec-nil-framework/sdk/nilcompiler"],
    "missing": ["model-download-location", "goetic-preferences.json"],
}
ENGINE_POLICY = {
    "fixtures": ["engine", "engine-reopen"], "keyring": "off", "search_path": "/usr/bin:/bin",
    "beholdd": ["/state/vendor/beholdd/bin/beholdd", "/usr/bin/beholdd", "/bin/beholdd"],
    "manifest": "/state/vendor/beholdd/manifest.json", "read_limit": 65536,
    "missing": ["/home/.beholdd/config.v2.yaml", "/state/vendor/beholdd/share/config.example.yaml",
                "/state/vulkan-workload-selection.json", "/state/image-generation.json",
                "/state/audio-generation.json"],
    "tools": ["git", "gh"],
}
MOVIE_POLICY = {
    "fixtures": ["movie", "movie-reopen"], "call_limit": 8192,
    "clock_limit": 96, "local_limit": 256,
    "missing": ["/state/movie-generator-binding.json", "/state/movie-comfy-binding.json",
                "/state/movie-video-endpoint-binding.json"],
    "rooted_missing": ["/state/universes", "/state/node-agent"],
    "profile_missing": ["/state/desktop-avatar.json", "/state/features.json", "/state/local-providers.json"],
    "wait": {"timeout_ms": 100, "count": 1, "ready": 0},
}
HEALTH_OPS = ("net.accept", "net.set_no_delay", "net.peer_address", "net.receive",
              "net.received", "net.send_some", "net.unwatch", "net.close")
HEALTH_POLICY = {
    "fixtures": ["health", "health-reopen"], "call_limit": 8192, "clock_limit": 128, "local_limit": 256,
    "wait": {"timeout_ms": 100, "count": 2, "ready": 1},
    "request": {"method": "GET", "path": "/healthz", "max_bytes": 128},
    "response": {"status": 200, "max_bytes": 1024}, "clients": 1,
}
REPEAT_POLICY = {
    "fixtures": ["repeat", "repeat-reopen"], "clients": 2,
    "step_limit": 327680, "call_limit": 10240, "clock_limit": 192, "local_limit": 288,
    "wait": {"timeout_ms": 100, "count": 4, "ready": 1},
    "request": {"method": "GET", "path": "/healthz", "max_bytes": 128},
    "response": {"status": 200, "max_bytes": 1024},
}
INDEX_POLICY = {
    "fixtures": ["index", "index-reopen"], "clients": 1, "cell_limit": 10240,
    "step_limit": 327680, "call_limit": 10240, "clock_limit": 192, "local_limit": 288,
    "wait": {"timeout_ms": 100, "count": 2, "ready": 1},
    "request": {"method": "GET", "path": "/", "max_bytes": 128},
    "setup": {"path": "/state/setup.json", "function": "antimatter__setup__default_setup"},
    "snapshot": {"path": "/renderer/index.html", "max_bytes": 2048,
                 "read_limit": 2097152, "modified_ms": 1700000000000},
    "response": {"status": 200, "max_bytes": 2816},
}
ASSET_POLICY = dict(
    INDEX_POLICY, fixtures=["asset", "asset-reopen"], text_limit=6291456,
    request={"method": "GET", "max_bytes": 128},
    snapshot={"max_bytes": 2097152, "read_limit": 2097152, "modified_ms": 1700000000000},
    response={"status": 200, "max_bytes": 2098176},
)
SESSION_POLICY = dict(
    ASSET_POLICY, fixtures=["session", "session-reopen"], total_bytes=4194304,
    step_limit=3276800, call_limit=51200, clock_limit=1920, service_limit=1024,
    text_limit=9437184, cell_limit=32768,
)
PAIRED_SERVER = {"execution": "linux-hosted-nil", "role": "server",
                 "network": "private-loopback", "profile": "disposable"}
PROFILE_FUNCTION = "antimatter__preferences__default_profile"
# Pin the actual desktop/main.matrix page-check, including line breaks.
# A new script needs a reviewed policy change even in a signed image.
SMOKE = {"script_sha256": "41798892166e2153a710b47882e95d6aafe75a220a681a2ec3b96a370772c192",
         "setup_function": "antimatter__setup__default_setup", "sleep_ms": 25}


class _IndexLinks(HTMLParser):
    """Read only the module and stylesheet references in the signed entry page."""

    def __init__(self):
        super().__init__()
        self.members = set()

    def handle_starttag(self, tag, attrs):
        if tag not in ("script", "link"):
            return
        fields = dict(attrs)
        require(len(fields) == len(attrs), "duplicate renderer link attribute")
        if tag == "script" and (fields.get("type") or "").lower() == "module" and "src" in fields:
            target, suffix = fields["src"], ".js"
        elif tag == "link" and (fields.get("rel") or "").lower() in ("modulepreload", "stylesheet"):
            target = fields.get("href")
            suffix = ".css" if fields["rel"].lower() == "stylesheet" else ".js"
        else:
            return
        require(target and target.startswith("/") and target.endswith(suffix), "invalid renderer asset URL")
        name = target[1:]
        require(len(name) <= 68 and re.fullmatch(r"assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8}\.(?:js|css)", name),
                "invalid renderer asset name")
        self.members.add(name)


def asset_members(index):
    require(0 < len(index) <= INDEX_POLICY["snapshot"]["max_bytes"], "invalid signed renderer index size")
    links = _IndexLinks()
    links.feed(bytes(index).decode("utf-8"))
    links.close()
    require(0 < len(links.members) <= 32, "invalid renderer asset count")
    return sorted(links.members)


# The generated sheets use literal url() values. Skip comments and quoted
# strings, and never resolve aliases, escapes, imports or relative paths.
_CSS_TOKENS = re.compile(
    r'''/\*.*?(?:\*/|\Z)|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\\.|(?<![\w-])url\(([^)]*)(?:\)|\Z)''',
    re.IGNORECASE | re.DOTALL)


def linked_fonts(sheets):
    names = set()
    for sheet in sheets:
        for token in _CSS_TOKENS.finditer(bytes(sheet).decode("utf-8")):
            if token[1] is None or ".ttf" not in token[1].lower():
                continue
            target = token[1].strip()
            if target.startswith(("'", '"')) and target.endswith(target[0]):
                target = target[1:-1]
            require(token[0].endswith(")") and len(target) <= 69 and
                    re.fullmatch(r"/assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8}\.ttf", target),
                    "invalid renderer font URL")
            names.add(target[1:])
            require(len(names) < 20, "too many live renderer fonts")
    return sorted(names)


def clock_descriptor(base):
    clock = bytearray(base)
    struct.pack_into("<Q", clock, 48, 2 | 4)
    return clock.hex()


def probe_policy(adapter, desktop, *, listener=None, startup=False, catalog=False, settings=False,
                 relay=False, pattern="", engine=False, movie=False, health=False, wide=False, repeat=False,
                 renderer_index=False, asset_members=None, renderer_session=False, live_fonts=None,
                 first_run_profile=False, lambda_desktop=False, lambda_layout=False, lambda_edit=False,
                 setup_completion=False, conversation_restart=False, conversation_edit=False, renderer_checkpoint=False,
                 conversation_draft=False, clear_draft=False, stale_draft=False, preserve_clear=False,
                 message_bookmark=False, remove_bookmark=False, draft_revisions=False, multiline_draft=False,
                 unicode_escapes=False, thread_rename=False, stale_rename=False, stale_selection=False,
                 empty_selection=False, selection_fallback=False, selection_switch=False):
    # The separate listener and timed desktop descriptors never change
    # ordinary grants. Omitting the listener retains the exact v2 policy.
    loopback = listener is not None
    require(not startup or loopback, "startup requires a listener")
    require(not catalog or startup, "catalog requires startup")
    require(not settings or catalog, "settings requires catalog")
    require(not relay or settings, "relay requires settings")
    require(pattern == "" or (relay and is_digest(pattern)), "bad pattern adapter identity")
    require(not engine or pattern, "engine requires the relay pattern adapter")
    require(not movie or engine, "movie requires engine")
    require(not health or movie, "health requires movie")
    require(not wide or health, "wide locals require health")
    require(not repeat or wide, "repeat requires wide locals")
    require(not renderer_index or repeat, "renderer index requires repeat")
    require(asset_members is None or renderer_index, "renderer assets require index")
    require(not renderer_session or asset_members, "renderer session requires assets")
    require(live_fonts is None or (renderer_session and is_digest(adapter)),
            "live renderer requires a session and the matching WebView adapter")
    require(not first_run_profile or live_fonts is not None, "first-run profile requires live renderer")
    require(not lambda_desktop or first_run_profile, "Lambda desktop requires first-run profile")
    require(not lambda_layout or lambda_desktop, "Lambda layout requires Lambda desktop")
    require(not lambda_edit or lambda_layout, "Lambda edit requires Lambda layout")
    require(not setup_completion or (lambda_layout and not lambda_edit),
            "setup completion requires the layout profile without a layout edit")
    require(not conversation_restart or setup_completion, "conversation restart requires completed setup")
    require(not conversation_edit or conversation_restart, "conversation edit requires conversation restart")
    require(not renderer_checkpoint or conversation_edit, "renderer checkpoint requires conversation edit")
    require(not conversation_draft or renderer_checkpoint, "conversation draft requires renderer checkpoint")
    require(not clear_draft or conversation_draft, "clearing requires a signed conversation draft")
    require(not stale_draft or clear_draft, "stale draft requires a signed clear")
    require(not preserve_clear or stale_draft, "preserving a clear requires a signed stale draft")
    require(not message_bookmark or (conversation_draft and not clear_draft),
            "message bookmark requires a signed draft without a clear")
    require(type(remove_bookmark) is bool and (not remove_bookmark or message_bookmark),
            "bookmark removal requires a signed bookmark")
    require(type(draft_revisions) is bool and
            (not draft_revisions or (conversation_draft and not clear_draft and not message_bookmark)),
            "draft revisions require a signed draft without a clear or bookmark")
    require(type(multiline_draft) is bool and (not multiline_draft or draft_revisions),
            "multiline draft requires signed draft revisions")
    require(type(unicode_escapes) is bool and (not unicode_escapes or multiline_draft),
            "Unicode escapes require a signed multiline draft")
    require(type(thread_rename) is bool and (not thread_rename or unicode_escapes),
            "thread rename requires the escaped draft")
    require(type(stale_rename) is bool and (not stale_rename or thread_rename),
            "stale rename requires the thread rename")
    require(type(stale_selection) is bool and (not stale_selection or stale_rename),
            "stale selection requires the delayed rename")
    require(type(empty_selection) is bool and (not empty_selection or stale_selection),
            "empty selection requires the stale selection sequence")
    require(type(selection_fallback) is bool and (not selection_fallback or (stale_selection and not empty_selection)),
            "selection fallback requires two populated chats")
    require(type(selection_switch) is bool and (not selection_switch or
            (stale_selection and not empty_selection and not selection_fallback)),
            "selection switch requires the populated selection sequence")
    version = (39 if selection_switch else 38 if selection_fallback else 37 if empty_selection else
               36 if stale_selection else 35 if stale_rename else
               34 if thread_rename else 33 if unicode_escapes else
               32 if multiline_draft else 31 if draft_revisions else
               30 if remove_bookmark else 29 if message_bookmark else
               28 if preserve_clear else 27 if stale_draft else
               26 if clear_draft else 25 if conversation_draft else
               24 if renderer_checkpoint else 23 if conversation_edit else
               22 if conversation_restart else 21 if setup_completion else
               20 if lambda_edit else 19 if lambda_layout else
               18 if lambda_desktop else 17 if first_run_profile else
               16 if live_fonts is not None else
               15 if renderer_session else 14 if asset_members is not None else
               13 if renderer_index else 12 if repeat else
               11 if wide else 10 if health else
               9 if movie else 8 if engine else 7 if relay else 6 if settings else
               5 if catalog else 4 if startup else 3 if loopback else 2)
    ops = SETTINGS_OPS if settings else {2: TIMED_OPS, 3: LOOPBACK_OPS, 4: STARTUP_OPS, 5: CATALOG_OPS}[version]
    if pattern:
        ops = {**ops, "server": [*ops["server"], "regex.search"]}
    if movie:
        ops = {**ops, "server": [*ops["server"], "net.wait", "net.next_ready"]}
    if health:
        ops = {**ops, "server": [*ops["server"], *HEALTH_OPS]}
    if renderer_index:
        ops = {**ops, "server": [*ops["server"], "file.read_rooted_snapshot"]}
    if lambda_layout:
        ops = {**ops, "server": [*ops["server"], "file.create_verified_rooted_file",
                                 "file.read_verified_rooted_snapshot_with_permissions"]}
    if lambda_edit:
        ops = {**ops, "server": [*ops["server"], "file.rooted_stage_removal_open", "file.rooted_stage_unlink_file"]}
    if setup_completion:
        ops = {**ops, "server": [*ops["server"], "file.read_versioned_rooted_snapshot",
                                 "file.replace_versioned_owned_rooted_file"]}
    policy = {"schema": f"a2e.linux.probe.v{version}",
              "adapter_sha256": adapter, "operations": ops if adapter else dict(ops, desktop=[]),
              "desktop_anpg": clock_descriptor(desktop) if adapter else ""}
    if loopback:
        policy["listener_anpg"] = clock_descriptor(listener)
    if loopback and adapter:
        policy["smoke"] = SMOKE
    if startup:
        policy["startup"] = {"random_bytes": 24, "draws": 1, "root": "/state",
                             "git_candidates": ["/usr/bin/git", "/bin/git"], "child": "model-downloads"}
        if adapter:
            policy["paired_server"] = PAIRED_SERVER
    if catalog:
        policy["catalog"] = CATALOG_POLICY
    if settings:
        policy["settings"] = SETTINGS_POLICY
    if relay:
        policy["relay"] = RELAY_POLICY
    if pattern:
        policy["pattern_sha256"] = pattern
    if engine:
        policy["engine"] = ENGINE_POLICY
    if movie:
        policy["movie"] = dict(MOVIE_POLICY, local_limit=288) if wide else MOVIE_POLICY
    if health:
        policy["health"] = dict(HEALTH_POLICY, local_limit=288) if wide else HEALTH_POLICY
    if repeat:
        policy["repeat"] = REPEAT_POLICY
    if renderer_index:
        policy["index"] = INDEX_POLICY
    if asset_members is not None:
        policy["asset"] = dict(ASSET_POLICY, members=asset_members)
    if renderer_session:
        clients = 1 + len(asset_members)  # The first request is always the index.
        require(clients <= 20, "too many renderer session clients")
        policy["session"] = dict(SESSION_POLICY, members=asset_members, clients=clients,
                                 wait=dict(SESSION_POLICY["wait"], count=2 * clients))
    if live_fonts is not None:
        members = sorted([*asset_members, *live_fonts])
        clients = 1 + len(members)
        require(clients <= 20, "too many live renderer clients")
        channels = ["surface:get", "surface:open-layout"] if lambda_desktop else []
        if lambda_layout:
            channels.append("surface:commit-layout")
        clients += len(channels)  # Guest POSTs share the listener, never the static file slots.
        policy["live"] = dict(policy["session"], fixtures=["live"], members=members, clients=clients,
                              wait=dict(SESSION_POLICY["wait"], count=2 * clients),
                              order="index-then-browser", bridge=["setup:get"], ready="ready")
        if first_run_profile:
            policy["live"].update(bridge=["setup:get", "user:get"], profile_function=PROFILE_FUNCTION)
        if lambda_desktop:
            policy["live"]["guest_bridge"] = {
                "channels": channels, "method": "POST", "path": "/api/bridge",
                "max_bytes": 4096 if lambda_layout else 256, "response_limit": 1024,
                "missing": ["/state/desktop-surface.json", "/state/lambda-layout.json"],
            }
        if lambda_layout:
            # The final launch serves the same files and both reads, without another commit.
            reopen_clients = 1 + len(members) + 2 + int(renderer_checkpoint)
            policy["live"]["layout"] = {
                "expected_version": 0, "max_bytes": 3072, "commits": 1,
                "reopen": {"clients": reopen_clients, "waits": 2 * reopen_clients,
                           "response_limit": 4096, "read_limit": 921600},
            }
        if lambda_edit:
            # Between WebViews, one server accepts two reads and two commits against the same version.
            policy["live"]["edit"] = {
                "clients": 6, "waits": 12, "member": members[0], "expected_version": 1,
                "commits": 2, "name": "Plan", "stale_name": "Old!",
            }
        if setup_completion:
            policy["live"]["completion"] = {
                "clients": 4, "waits": 8, "member": members[0],
                "save": ["user:set", "setup:complete"], "read": ["user:get", "setup:get"],
                "name": "Ada", "read_limit": 32768, "max_bytes": 768,
                "request_limit": 256, "response_limit": 1024,
            }
        if conversation_restart:
            policy["live"]["history"] = {
                "member": members[0], "save": ["conversations:load", "conversations:save"],
                "read": ["conversations:load"], "save_clients": 4, "read_clients": 3,
                "save_waits": 8, "read_waits": 6, "request_limit": 1024, "response_limit": 1024,
                "max_bytes": 768, "read_limit": 32505856, "drain_ms": 10000,
                "thread": {"id": "desk-1", "title": "A2E notebook", "messages": [],
                           "createdAt": 1700000000000, "pinnedAt": 1700000000001},
            }
        if conversation_edit:
            policy["live"]["history_edit"] = {
                "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                "member": members[0], "base_revision": 1, "request_limit": 1024, "response_limit": 1024,
                "message": {"id": "note-1", "role": "user", "content": "Keep this note after restart."},
                "stale_content": "Replace this with a stale note.",
            }
        if renderer_checkpoint:
            policy["live"]["checkpoint"] = {
                "channel": "conversations:save", "mode": "receipt", "revision": 2, "requests": 1,
                "request_limit": 1024, "response_limit": 1024,
                "body_sha256": "912fc2e069e007523be7ad263010ba04f13c15e4ca69ec4eff53171d517eb231",
                "reply_sha256": "5def99c07e990a054c68bd2da389a3c0beea65c443bdf20a0385d1c9919afdda",
            }
        if conversation_draft:
            policy["live"]["history_draft"] = {
                "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
                "member": members[0], "base_revision": 2, "thread_revision": 2, "mode": "receipt",
                "request_limit": 1024, "response_limit": 1024,
                "draft": {"text": "Keep this draft.", "attachments": []},
                "body_sha256": "0a21facf16f14157f0fc369bb95ee5e0384792fb8750740f0bcb6bc4abfb517c",
            }
            policy["live"]["checkpoint"].update(
                revision=3,
                body_sha256="ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3",
                reply_sha256="d4bda96f2055da1109941c01926d9821b5fc738c99245e4bff4fb02547320858",
            )
        if clear_draft:
            policy["live"]["history_clear"] = {
                "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                "member": members[0], "base_revision": 3, "thread_revision": 2, "mode": "receipt",
                "request_limit": 1024, "response_limit": 1024, "drafts": {},
                "body_sha256": "433af46d5b81463779464de9d4c9f82762a1d347ff3089b9e2c831ba04336a9f",
            }
            policy["live"]["checkpoint"].update(
                revision=4,
                body_sha256="b0ad2fea077d6c3167a859e617bab92048e63ff1cca96027768815874232a665",
                reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f",
            )
        if message_bookmark:
            policy["live"]["history_bookmark"] = {
                "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                "member": members[0], "base_revision": 3, "thread_revision": 2, "mode": "receipt",
                "request_limit": 1024, "response_limit": 1024,
                "bookmark": {"id": "pin-note-1", "threadId": "desk-1", "messageId": "note-1",
                             "createdAt": 1700000000002, "snippet": "Keep this note after restart.", "sourceName": "Ada"},
                "body_sha256": "9d3386ff7d41dd3ba3b922ae72dcaaf6db8728b0474e3402e2ba240188a5daa6",
            }
            if remove_bookmark:
                # Establish the pinned state by reading it back before the removal.
                policy["live"]["history_bookmark"]["save"][1] = "conversations:load"
                policy["live"]["history_unpin"] = {
                    "save": ["conversations:save", "conversations:save"], "clients": 4, "waits": 8,
                    "member": members[0], "base_revision": 4, "thread_revision": 2, "mode": "receipt",
                    "request_limit": 1024, "response_limit": 1024, "pinned": [],
                    "body_sha256": "0f6380f18550dfe150631d9fa81bbbef3503bc2b35b8a7b576b2c9a809cd5b57",
                }
            policy["live"]["checkpoint"].update(
                revision=4,
                body_sha256="dab371ec6819bc4558807c2608334436d25921ac9906f082a672f8fbffcf5191",
                reply_sha256="8527661799ad217da740bb3d979694288d25a523f1a30d745f8359293ce3303f",
            )
        if draft_revisions:
            # Both edits have the v25 draft limits. Only the first gets a delayed save.
            draft = policy["live"]["history_draft"]
            policy["live"]["history_newer"] = dict(
                draft, base_revision=3, save=["conversations:save", "conversations:save"],
                draft={"text": "This is a newer unsent message.", "attachments": []},
                body_sha256="cf849d576929d09309b22b10a4efe81ccfabddf1e8bc4bb16bab978374e21047",
                delayed_sha256=policy["live"]["checkpoint"]["body_sha256"],
            )
            policy["live"]["history_fresh"] = dict(
                draft, base_revision=4, save=["conversations:save", "conversations:load"],
                draft={"text": "Fresh edit after restart.", "attachments": []},
                body_sha256="f43646c792466eadf0976ac76a37be9091497fbccb276d5426d0f7b024b729ea",
            )
            if multiline_draft:
                # Preserve both precomposed and decomposed accents in the signed text.
                policy["live"]["history_fresh"].update(
                    draft={"text": "Café 東京 📝\nSave \"cafe\u0301\" in C:\\notes", "attachments": []},
                    body_sha256=("0de24b83703686557908167c3aa99ff805b3032144a46dc7071c94ca787c9192"
                                 if unicode_escapes else
                                 "53f9fea8acb8248d1cdbd2c13dff6856e3e0e1bdab9c6ed307e7df9e90ef5930"),
                )
        if stale_draft or message_bookmark or draft_revisions:
            # v30 delays the pinned v29 checkpoint. The others delay the v25 draft.
            base = 4 if remove_bookmark else 3
            delayed = (policy["live"]["checkpoint"]["body_sha256"] if remove_bookmark else
                       "ed7c055655887fa4abb2a8a3ac93b7e967352ca984defc8492bafccad46b2fc3")
            if message_bookmark:
                change = "history_unpin" if remove_bookmark else "history_bookmark"
                policy["live"][change]["delayed_sha256"] = delayed
            policy["live"]["history_stale"] = {
                "save": ["conversations:save", "conversations:load"], "clients": 4, "waits": 8,
                "member": members[0], "base_revision": base, "current_revision": base + 1, "thread_revision": 2,
                "mode": "receipt", "request_limit": 1024, "response_limit": 1024,
                "body_sha256": delayed,
            }
            if preserve_clear or message_bookmark or draft_revisions:
                policy["live"]["history_stale"]["allow_replace"] = False
        # The v27 and v30 documents are identical. Each later text has its own checkpoint.
        if draft_revisions or remove_bookmark or (stale_draft and not preserve_clear):
            policy["live"]["checkpoint"].update(
                revision=5,
                body_sha256=("115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354" if multiline_draft else
                             "a23bdf98a853dacd06988356e5a7cba6e2e9458f6a11034f50a381b369b3b55f" if draft_revisions else
                             "5ed1aaad03aea11a5edb47d0e366b8595674c4d492838404b171bf3d36cb1c0e"),
                reply_sha256="109977333b13e18bd2a6b68fab897677a087a81a3676ef44a72147ba5d2dee6c",
            )
        if thread_rename:
            rename = dict(policy["live"]["history_fresh"], base_revision=5, title="Café 東京 📝",
                          body_sha256="5e3c70f2d62496b6fe64e20642979e69b175c77d1130a19cefabe2b93c888212")
            del rename["draft"]
            policy["live"]["history_rename"] = rename
            if stale_rename:
                # Bind the pre-rename WebView request before advancing the checkpoint to 6.
                policy["live"]["history_rename_replay"] = dict(
                    policy["live"]["history_stale"], base_revision=5, current_revision=6, current_thread_revision=3,
                    body_sha256=policy["live"]["checkpoint"]["body_sha256"],
                )
            policy["live"]["checkpoint"].update(
                revision=6,
                body_sha256="e925458ca5645bff3b4273b8e27f69f82aeb0bce3af4cdee00e0faa293c98c5f",
                reply_sha256="782ce3f2916a1b9b204f0c36cf0cb885def335a77c97e3072ee95285e4bc3eb1",
            )
        if stale_selection:
            bodies = {
                "history_select": "c61b939f797839a9df91d5dcc3960307b187231a9d7ccdded5e6337b79dd435a",
                "history_selection_replay": "115167b6455a02c3860f40edea5eb51fce57cf28a246aba57c32649d5feeb354",
                "history_selection_omitted": "c866731d5674006d27b658db573083fd4dabe54476b68e2c29c81d4e816ec00e",
                "history_selection_only": "b3b6b24dc7fadefb3d8564b641e5de6bae2ef0893eee79faee665077c794e925",
                "history_selection_ordered": "00913cc904daeb824676677ca7592f99422661e90d8d82aa9badff87bb0f8afb",
            }
            checkpoint = "b9af17e5877c5f089951475c4aa1d302d4547eafbf21a531880c8b7890b7365d"
            if empty_selection:
                # Only these requests carry the second thread's message list.
                # The compact receipt omits messages and is identical in v36 and v37.
                bodies["history_select"] = "3c789077a244d7232db915f11399c03a4b6d775f2ffbd7004ca5d720a6dc20cc"
                bodies["history_selection_ordered"] = "bfc4b3c2b3c6862194fdb7d9145e59ef5a8617d6497a03081bc973eb0807db4b"
                checkpoint = "a53585a74e8b905b2138444146739c07e3d7d9a932d87ee8785490ac48d4b032"
            if selection_fallback:
                # Start with explicit null. The first live row will be selected by the WebView.
                bodies["history_select"] = "995f94a7af4ec2368089698e182c2cf3d97afb178c82d497fd5c47b766d2dd8b"
            for phase, digest in bodies.items():
                select = phase == "history_select"
                turn = dict(policy["live"]["history_rename_replay"], base_revision=6 if select else 5,
                            current_revision=6 if select else 7, allow_replace=select,
                            active_thread_id=None if selection_fallback else "desk-2", body_sha256=digest)
                del turn["thread_revision"], turn["current_thread_revision"]
                policy["live"][phase] = turn
            policy["live"]["checkpoint"].update(
                revision=7,
                body_sha256=checkpoint,
                reply_sha256="514cf368bb7225d7b0d0bd17cab219250a019f26c13d48f375d47d08daa67ec4",
            )
            if selection_fallback:
                policy["live"]["checkpoint"].update(
                    allow_replace=True, result_revision=8, active_thread_id="desk-2",
                    reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1",
                )
            if selection_switch:
                # Reuse the old browser request verbatim, under the read-only replay grant.
                live = policy["live"]
                live["history_switch"] = dict(
                    live["history_selection_only"], base_revision=7, active_thread_id="desk-1", allow_replace=True,
                    body_sha256="2613071c73ecdc16bd66dcf7b65e187908017f8e9154bb9ac6b30e6a81786f6d",
                )
                live["history_switch_replay"] = dict(
                    live["history_switch"], current_revision=8, allow_replace=False, body_sha256=checkpoint,
                )
                live["checkpoint"].update(
                    revision=8,
                    body_sha256="3ea99ea4b12ab02e5fd63c89dd22e3944ab384c63132307b4e6dfc5c4f51baaa",
                    reply_sha256="1301fdefb8e4a3a79b331b1899a10b87dd47604a095cf2cdc16f377ce45655f1",
                )
    return policy


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def snapshot(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid regular file or size")
        data = stream.read(limit + 1)
        require(len(data) == info.st_size, "input length changed")
        return data


def encode(files, report, signer, public):
    chunks = [{"path": name, "length": len(data), "sha256": digest(data)}
              for name, data in sorted(files.items())]
    manifest = canonical({**POLICY, "report": report, "key_sha256": digest(public), "chunks": chunks})
    offset = HEADER.size + len(manifest)
    size = sum(row["length"] for row in chunks)
    total = offset + size + SIGNATURE
    require(total <= LIMIT and len(manifest) <= MANIFEST_LIMIT, "Reliquary exceeds profile")
    header = HEADER.pack(*PROFILE, HEADER.size, len(manifest), offset, size, total, 0)
    signed = header + manifest + b"".join(files[row["path"]] for row in chunks)
    return signed + signer.sign(signed)


def sections(manifest, payload):
    chunks = manifest["chunks"]
    require(type(chunks) is list and 0 < len(chunks) <= 4096, "invalid chunk count")
    spans = {}
    at, previous = 0, ""
    for row in chunks:
        require(type(row) is dict and set(row) == {"path", "length", "sha256"}, "invalid chunk record")
        name, n = row["path"], row["length"]
        require(type(name) is str and previous < name and "\\" not in name and
                all(piece not in ("", ".", "..") for piece in name.split("/")) and
                all(c.isprintable() for c in name), "unsafe or unordered chunk path")
        require(name in FIXED or name.startswith(DATA + "renderer/"), "unknown application chunk")
        require(type(n) is int and 0 <= n <= len(payload) - at, "invalid chunk length")
        part = payload[at:at+n]
        require(digest(part) == row["sha256"], "chunk digest mismatch")
        spans[name] = part
        previous, at = name, at + n
    require(at == len(payload) and FIXED <= spans.keys() and DATA + "renderer/index.html" in spans,
            "missing or unclaimed application data")
    return spans


def is_digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def check_roles(report, spans):
    require(report["schema"] == "a2e.antimatter.v1" and
            report["execution"] == "linux-hosted-nil" and report["native_anomalous_execution"] is False
            and report["delivery"] == "ANPG v1, int 0xf4, LZ4 block" and
            type(report["roles"]) is dict and set(report["roles"]) == set(ROLES)
            and all(type(v) is dict and is_digest(v.get("sha256")) for v in report["roles"].values())
            and type(report["runtime"]) is dict and set(report["runtime"]) == set(RUNTIME)
            and all(is_digest(value) for value in report["runtime"].values()),
            "unsupported application contract")
    if "linux_probe" in report:
        probe = report["linux_probe"]
        require(type(probe) is dict and probe.get("schema") in
                ("a2e.linux.probe.v1", "a2e.linux.probe.v2", "a2e.linux.probe.v3",
                 "a2e.linux.probe.v4", "a2e.linux.probe.v5", "a2e.linux.probe.v6", "a2e.linux.probe.v7",
                 "a2e.linux.probe.v8", "a2e.linux.probe.v9", "a2e.linux.probe.v10", "a2e.linux.probe.v11",
                 "a2e.linux.probe.v12", "a2e.linux.probe.v13", "a2e.linux.probe.v14", "a2e.linux.probe.v15",
                 "a2e.linux.probe.v16", "a2e.linux.probe.v17", "a2e.linux.probe.v18", "a2e.linux.probe.v19",
                 "a2e.linux.probe.v20", "a2e.linux.probe.v21", "a2e.linux.probe.v22", "a2e.linux.probe.v23",
                 "a2e.linux.probe.v24", "a2e.linux.probe.v25", "a2e.linux.probe.v26", "a2e.linux.probe.v27",
                 "a2e.linux.probe.v28", "a2e.linux.probe.v29", "a2e.linux.probe.v30", "a2e.linux.probe.v31",
                 "a2e.linux.probe.v32", "a2e.linux.probe.v33", "a2e.linux.probe.v34", "a2e.linux.probe.v35",
                 "a2e.linux.probe.v36", "a2e.linux.probe.v37", "a2e.linux.probe.v38", "a2e.linux.probe.v39"),
                "unknown Linux probe profile")
        adapter = probe["adapter_sha256"]
        require(adapter == "" or is_digest(adapter),
                "bad WebView adapter identity")
        if probe["schema"] != "a2e.linux.probe.v1":
            lambda_edit = probe["schema"] == "a2e.linux.probe.v20"
            empty_selection = probe["schema"] == "a2e.linux.probe.v37"
            selection_fallback = probe["schema"] == "a2e.linux.probe.v38"
            selection_switch = probe["schema"] == "a2e.linux.probe.v39"
            stale_selection = (empty_selection or selection_fallback or selection_switch
                               or probe["schema"] == "a2e.linux.probe.v36")
            stale_rename = stale_selection or probe["schema"] == "a2e.linux.probe.v35"
            thread_rename = stale_rename or probe["schema"] == "a2e.linux.probe.v34"
            unicode_escapes = thread_rename or probe["schema"] == "a2e.linux.probe.v33"
            multiline_draft = unicode_escapes or probe["schema"] == "a2e.linux.probe.v32"
            draft_revisions = multiline_draft or probe["schema"] == "a2e.linux.probe.v31"
            remove_bookmark = probe["schema"] == "a2e.linux.probe.v30"
            message_bookmark = remove_bookmark or probe["schema"] == "a2e.linux.probe.v29"
            preserve_clear = probe["schema"] == "a2e.linux.probe.v28"
            stale_draft = preserve_clear or probe["schema"] == "a2e.linux.probe.v27"
            clear_draft = stale_draft or probe["schema"] == "a2e.linux.probe.v26"
            conversation_draft = (draft_revisions or message_bookmark or clear_draft
                                  or probe["schema"] == "a2e.linux.probe.v25")
            renderer_checkpoint = conversation_draft or probe["schema"] == "a2e.linux.probe.v24"
            conversation_edit = renderer_checkpoint or probe["schema"] == "a2e.linux.probe.v23"
            conversation_restart = conversation_edit or probe["schema"] == "a2e.linux.probe.v22"
            setup_completion = conversation_restart or probe["schema"] == "a2e.linux.probe.v21"
            lambda_layout = setup_completion or lambda_edit or probe["schema"] == "a2e.linux.probe.v19"
            lambda_desktop = lambda_layout or probe["schema"] == "a2e.linux.probe.v18"
            first_run_profile = lambda_desktop or probe["schema"] == "a2e.linux.probe.v17"
            live = first_run_profile or probe["schema"] == "a2e.linux.probe.v16"
            renderer_session = live or probe["schema"] == "a2e.linux.probe.v15"
            renderer_assets = renderer_session or probe["schema"] == "a2e.linux.probe.v14"
            renderer_index = renderer_assets or probe["schema"] == "a2e.linux.probe.v13"
            repeat = renderer_index or probe["schema"] == "a2e.linux.probe.v12"
            wide = repeat or probe["schema"] == "a2e.linux.probe.v11"
            health = wide or probe["schema"] == "a2e.linux.probe.v10"
            movie = health or probe["schema"] == "a2e.linux.probe.v9"
            engine = movie or probe["schema"] == "a2e.linux.probe.v8"
            relay = engine or probe["schema"] == "a2e.linux.probe.v7"
            settings = relay or probe["schema"] == "a2e.linux.probe.v6"
            catalog = settings or probe["schema"] == "a2e.linux.probe.v5"
            startup = catalog or probe["schema"] == "a2e.linux.probe.v4"
            listener = spans[DATA + "server.anpg"] if startup or probe["schema"] == "a2e.linux.probe.v3" else None
            members = None
            fonts = None
            if renderer_assets:
                # Reconstruct from the admitted bytes. A signed inventory entry
                # alone never makes a file available to this probe.
                prefix = DATA + "renderer/"
                members = asset_members(spans[prefix + "index.html"])
                for name in members:
                    require(prefix + name in spans and
                            0 < len(spans[prefix + name]) <= ASSET_POLICY["snapshot"]["max_bytes"],
                            "missing or invalid signed renderer asset")
                if renderer_session:
                    total = sum(len(spans[prefix + name]) for name in ("index.html", *members))
                    require(total <= SESSION_POLICY["total_bytes"], "renderer session exceeds total byte limit")
                    if live:
                        fonts = linked_fonts(spans[prefix + name] for name in members if name.endswith(".css"))
                        for name in fonts:
                            require(prefix + name in spans and
                                    0 < len(spans[prefix + name]) <= ASSET_POLICY["snapshot"]["max_bytes"],
                                    "missing or invalid signed renderer font")
                            total += len(spans[prefix + name])
                        require(total <= SESSION_POLICY["total_bytes"], "live renderer exceeds total byte limit")
            policy = probe_policy(adapter, spans[DATA + "desktop.anpg"], listener=listener,
                                  startup=startup, catalog=catalog, settings=settings, relay=relay,
                                  pattern=probe.get("pattern_sha256", ""), engine=engine, movie=movie,
                                  health=health, wide=wide, repeat=repeat, renderer_index=renderer_index,
                                  asset_members=members, renderer_session=renderer_session, live_fonts=fonts,
                                  first_run_profile=first_run_profile, lambda_desktop=lambda_desktop,
                                  lambda_layout=lambda_layout, lambda_edit=lambda_edit, setup_completion=setup_completion,
                                  conversation_restart=conversation_restart, conversation_edit=conversation_edit,
                                  renderer_checkpoint=renderer_checkpoint, conversation_draft=conversation_draft,
                                  clear_draft=clear_draft, stale_draft=stale_draft, preserve_clear=preserve_clear,
                                  message_bookmark=message_bookmark, remove_bookmark=remove_bookmark,
                                  draft_revisions=draft_revisions, multiline_draft=multiline_draft,
                                  unicode_escapes=unicode_escapes, thread_rename=thread_rename,
                                  stale_rename=stale_rename, stale_selection=stale_selection,
                                  empty_selection=empty_selection, selection_fallback=selection_fallback,
                                  selection_switch=selection_switch)
            if renderer_index:
                require(0 < len(spans[DATA + "renderer/index.html"]) <= INDEX_POLICY["snapshot"]["max_bytes"],
                        "invalid signed renderer index size")
        else:
            policy = {"schema": "a2e.linux.probe.v1", "adapter_sha256": adapter,
                      "operations": PROBE_OPS if adapter else dict(PROBE_OPS, desktop=[])}
        require(canonical(probe) == canonical(policy), "unknown Linux probe operations or descriptor")
        if "smoke" in policy:
            opcodes = report["roles"]["desktop"].get("opcodes")
            require(type(opcodes) is dict and type(opcodes.get("TIME_SLEEP")) is int
                    and opcodes["TIME_SLEEP"] > 0, "missing desktop sleep opcode")
        expected = policy["operations"]
        for role in ROLES:
            inventory = report["roles"][role].get("interop_targets")
            require(type(inventory) is list and all(
                type(site) is dict and set(site) == {"namespace", "target", "sites"}
                and type(site["namespace"]) is str and type(site["target"]) is str
                and type(site["sites"]) is int and site["sites"] > 0
                for site in inventory), "invalid Linux probe edition inventory")
            declared = {(site["namespace"], site["target"]) for site in inventory}
            requests = {("std_time", name[9:]) if name.startswith("std_time.") else ("intrinsic", name)
                        for name in expected[role]}
            # The split SDK emits a zero-operand TIME_NOW instead of a direct
            # std_time.now call. Both enter the same locked server service.
            # Keep the literal interop inventory and its site counts intact.
            if role == "server" and ("std_time", "now") in requests - declared:
                opcodes = report["roles"][role].get("opcodes")
                count = opcodes.get("TIME_NOW") if type(opcodes) is dict else None
                if type(count) is int and 0 < count <= 1_000_000:
                    requests.remove(("std_time", "now"))
            require(requests <= declared, "requested Linux probe outside edition inventory")
    prefix = DATA + "renderer/"
    renderer = {name[len(prefix):]: digest(value) for name, value in spans.items() if name.startswith(prefix)}
    require(renderer == report["renderer"], "wrong renderer inventory")
    image = spans[ENTRY]
    require(8192 + 160 <= len(image) <= 65536 and bytes(image[:6]) == b"\x7fELF\x02\x01" and
            digest(image) == report["image_sha256"], "guest image mismatch")
    for i, role in enumerate(ROLES):
        meta = report["roles"][role]
        packed = spans[DATA + role + ".nil.lz4"]
        n = len(packed)
        raw = meta["size_bytes"]
        require(0 < n <= 16 << 20 and type(raw) is int and 0 < raw <= (64 << 20) - n and
                meta["packed_bytes"] == n and digest(packed) == meta["packed_sha256"],
                "edition size or digest mismatch")
        record = struct.pack("<QQ32s32s", n, raw, sha256(packed).digest(), bytes.fromhex(meta["sha256"]))
        start = len(image) - 160 + 80 * i
        require(len(meta["sha256"]) == 64 and image[start:start+80] == record, "wrong guest role record")
        descriptor = struct.pack("<4sHH6Q8xB191s", b"ANPG", 1, 256, 0x804000, 64 << 20,
                                 0x41, n, 0, 2, len(role), role.encode("ascii"))
        require(spans[DATA + role + ".anpg"] == descriptor, "unexpected ANPG grant or role")


def admit(data, public):
    require(HEADER.size + SIGNATURE < len(data) <= LIMIT and len(public) == 32, "invalid image or key size")
    fields = HEADER.unpack_from(data)
    require(fields[:4] == PROFILE, "expected a signed A2E1 Reliquary")
    start, n, pos, size, total, reserved = fields[4:]
    require(start == HEADER.size and 0 < n <= MANIFEST_LIMIT and pos == start + n and
            pos + size + SIGNATURE == total == len(data) and reserved == 0, "invalid Reliquary extent")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(data[-SIGNATURE:], data[:-SIGNATURE])
    except InvalidSignature as error:
        raise ValueError("Reliquary signature verification failed") from error
    raw = data[start:pos]
    manifest = json.loads(raw.decode("ascii"))
    require(type(manifest) is dict and canonical(manifest) == raw and
            set(manifest) == POLICY.keys() | {"report", "key_sha256", "chunks"} and
            all(manifest[k] == v for k, v in POLICY.items()) and manifest["key_sha256"] == digest(public),
            "noncanonical manifest, policy or signing key")
    spans = sections(manifest, memoryview(data)[pos:pos+size])
    check_roles(manifest["report"], spans)
    receipt = {"event": "reliquary.admitted", "sha256": digest(data), "key_sha256": digest(public),
               "profile": "A2E1", "execution": "linux-hosted-nil", "native_anomalous_execution": False,
               "bytes": len(data), "chunks": len(spans), "signature": "Ed25519"}
    return receipt, manifest["report"], spans


def project(root, report, spans):
    for name, chunk in spans.items():
        path = root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(chunk)
    (root / "a2e.json").write_bytes(canonical(report) + b"\n")


def trace(receipt):
    path = os.environ.get("A2E_TRACE")
    if path:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "ab") as stream:
            require(stat.S_ISREG(os.fstat(fd).st_mode), "expected a regular trace file")
            stream.write(canonical(receipt) + b"\n")


def run(receipt, report, spans, args):
    for rel in RUNTIME:
        require(digest(snapshot(ROOT / rel, LIMIT)) == report["runtime"][rel], "incompatible Linux runtime")
    with tempfile.TemporaryDirectory(prefix="a2e-") as tmp:
        root = Path(tmp)
        project(root, report, spans)
        for name in ("bin", "lib", "licenses", "vendor", DATA + "instance.sh", DATA + "vendor"):
            source = ROOT / name
            if source.exists():
                (root / name).symlink_to(source)
        launcher = root / "antimatter"
        shutil.copyfile(ROOT / "libexec/launch", launcher)
        launcher.chmod(0o700)
        trace(receipt)
        # Keep the projection alive across desktop restarts and forward shutdown.
        child = subprocess.Popen([launcher, *args])
        def forward(signum, _frame):
            child.send_signal(signum)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, forward)
        code = child.wait()
        return code if code >= 0 else 128 - code


def call(receipt, report, spans, args, *, entry=False, scenario=None, asset=None):
    require(len(args) >= 2 and args[0] in ROLES, "call requires ROLE FUNCTION [TEXT ...]")
    role, function, *arguments = args
    session = scenario in SESSION_POLICY["fixtures"]
    live = scenario == "live"
    if live:
        require(role == "desktop" and "live" in report.get("linux_probe", {}), "no signed live scenario")
        require(function == "main" and not arguments and asset is None, "live renderer takes no arguments")
    elif session:
        require(role == "server" and "session" in report.get("linux_probe", {}), "no signed session scenario")
        require(not arguments and asset is None, "renderer session takes no arguments")
    elif scenario in ASSET_POLICY["fixtures"]:
        policy = report.get("linux_probe", {})
        require(role == "server" and "asset" in policy, "no signed asset scenario")
        require(not arguments and asset in policy["asset"]["members"], "expected one signed renderer asset")
    else:
        require(asset is None, "unexpected renderer asset")
    with tempfile.TemporaryDirectory(prefix="a2e-call-") as temp:
        root = Path(temp)
        # The paired desktop explicitly opts into a verified Linux server.
        # All other probes and direct calls stay independent of that interpreter.
        data = root / DATA
        data.mkdir(parents=True)
        for name in (ENTRY, DATA + role + ".nil.lz4", DATA + role + ".anpg"):
            (root / name).write_bytes(spans[name])
        command = [ROOT / "bin/a2e-nil", root / ENTRY, role, data / (role + ".nil.lz4"),
                   data / (role + ".anpg"), function, *arguments]
        trace(receipt)
        if scenario is not None:
            require("linux_probe" in report, "image has no Linux probe policy")
            policy = report["linux_probe"]
            if role == "desktop" and policy.get("desktop_anpg"):
                (data / "desktop.anpg").write_bytes(bytes.fromhex(policy["desktop_anpg"]))
            if scenario in RELAY_POLICY["fixtures"]:
                require(role == "server" and "relay" in policy, "no signed relay scenario")
            if scenario in ENGINE_POLICY["fixtures"]:
                require(role == "server" and "engine" in policy, "no signed engine scenario")
            if scenario in MOVIE_POLICY["fixtures"]:
                require(role == "server" and "movie" in policy, "no signed movie scenario")
            if scenario in HEALTH_POLICY["fixtures"]:
                require(role == "server" and "health" in policy, "no signed health scenario")
            if scenario in REPEAT_POLICY["fixtures"]:
                require(role == "server" and "repeat" in policy, "no signed repeat scenario")
            index = scenario in INDEX_POLICY["fixtures"]
            if index:
                require(role == "server" and "index" in policy, "no signed index scenario")
            if role == "server" and scenario in ("listener", "startup", *CATALOG_POLICY["fixtures"],
                                                 *SETTINGS_POLICY["fixtures"], *RELAY_POLICY["fixtures"],
                                                 *ENGINE_POLICY["fixtures"], *MOVIE_POLICY["fixtures"],
                                                 *HEALTH_POLICY["fixtures"], *REPEAT_POLICY["fixtures"],
                                                 *INDEX_POLICY["fixtures"], *ASSET_POLICY["fixtures"],
                                                 *SESSION_POLICY["fixtures"]):
                require("listener_anpg" in policy, "no signed listener scenario")
                require(scenario != "startup" or "startup" in policy, "no signed startup scenario")
                require(scenario not in CATALOG_POLICY["fixtures"] or "catalog" in policy, "no signed catalog scenario")
                require(scenario not in SETTINGS_POLICY["fixtures"] or "settings" in policy, "no signed settings scenario")
                if index or session or asset is not None:
                    # The setup function still needs the ordinary edition-only descriptor.
                    command[4] = data / "server-listener.anpg"
                command[4].write_bytes(bytes.fromhex(policy["listener_anpg"]))
            renderer = None
            if session or live:
                scope = "live" if live else "session"
                renderer = {name: spans[DATA + "renderer/" + name]
                            for name in ("index.html", *policy[scope]["members"])}
                if live:
                    for name in ("server.nil.lz4", "server.anpg"):
                        (data / name).write_bytes(spans[DATA + name])
                    (data / "server-listener.anpg").write_bytes(bytes.fromhex(policy["listener_anpg"]))
            elif asset is not None:
                renderer = {asset: spans[DATA + "renderer/" + asset]}
            elif index:
                renderer = {"index.html": spans[DATA + "renderer/index.html"]}
            elif role == "desktop" and scenario in ("smoke", "paired"):
                require("smoke" in policy, "no signed desktop smoke scenario")
                require(scenario != "paired" or "paired_server" in policy, "no signed paired server")
                prefix = DATA + "renderer/"
                renderer = {k[len(prefix):]: v for k, v in spans.items() if k.startswith(prefix)}
                for ext in (".nil.lz4", ".anpg"):
                    name = DATA + "server" + ext
                    (root / name).write_bytes(spans[name])
            sys.dont_write_bytecode = True
            sys.path.insert(0, str(ROOT / "libexec"))
            from a2e_probe import probe
            response = probe(ROOT, root, receipt, report, role, scenario, command, snapshot, renderer)
            print(json.dumps(response, sort_keys=True))
            return 1 if response["status"] == "blocked" else 0
        result = subprocess.run(command, stdout=subprocess.PIPE, timeout=15)
        if result.returncode:
            return 1
        reply = json.loads(result.stdout)
        require(reply["sha256"] == report["roles"][role]["sha256"] and reply["function"] == function
                and reply["role"] == role and reply["execution"] == "anpg-native-nil",
                "NIL result did not match the requested function and edition")
        if entry:
            require(type(reply["value"]) is int and 0 <= reply["value"] <= 255 and
                    isinstance(reply["stdout"], str), "invalid program return")
            sys.stdout.buffer.write(reply["stdout"].encode("utf-8"))
            return reply["value"]
        print(json.dumps({**reply, "reliquary_sha256": receipt["sha256"]}, sort_keys=True))
        return 0


def main(args):
    if len(args) < 2 or args[0] not in ("inspect", "unpack", "run", "call", "exec", "probe"):
        raise ValueError("usage: a2e inspect FILE | unpack FILE NEW-DIR | run FILE [APP-OPTION] | exec FILE ROLE [ARG ...] | probe FILE ROLE SCENARIO [ASSET] | call FILE ROLE FUNCTION [TEXT ...]")
    command, path, *rest = args
    receipt, report, spans = admit(snapshot(path, LIMIT), snapshot(ROOT / "libexec/reliquary.pub", 32))
    if command == "probe":
        require(len(rest) in (2, 3) and rest[0] in ROLES, "probe requires ROLE SCENARIO [ASSET]")
        return call(receipt, report, spans, [rest[0], "main"], scenario=rest[1],
                    asset=rest[2] if len(rest) == 3 else None)
    if command == "exec":
        require(rest and rest[0] in ROLES, "exec requires ROLE [ARG ...]")
        return call(receipt, report, spans, [rest[0], "main", *rest[1:]], entry=True)
    if command == "call":
        return call(receipt, report, spans, rest)
    if command == "run":
        return run(receipt, report, spans, rest)
    if command == "unpack":
        require(len(rest) == 1, "unpack requires a new directory")
        target = Path(rest[0])
        target.mkdir(mode=0o700, exist_ok=False)
        try:
            project(target, report, spans)
        except BaseException:
            shutil.rmtree(target)
            raise
    else:
        require(not rest, "inspect takes one path")
    # Consumers can identify a verified application without projecting it.
    # Runtime hashes are signed requirements. The actual binaries are
    # checked separately at launch, even after a successful inspection.
    identity = {k: POLICY[k] for k in ("application", "entry", "architecture", "abi", "grants")}
    print(json.dumps({**receipt, **identity, "executed": False, "image_sha256": report["image_sha256"],
                      "runtime": report["runtime"],
                      "roles": {k: v["sha256"] for k, v in report["roles"].items()}}, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ImportError, subprocess.TimeoutExpired, ValueError, TypeError, KeyError, struct.error, RecursionError) as exc:
        print(f"a2e: {exc}", file=sys.stderr)
        sys.exit(1)
