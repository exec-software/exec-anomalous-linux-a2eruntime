# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise real disposable directories and nonblocking Linux advisory locks."""

from contextlib import ExitStack
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from a2e.probe_state import (INITIAL_BODY, INITIAL_STORE, MIGRATION_BODY, MIGRATION_STORE,
                             StateGrant, _desk_edits, _directory_entries, history_json)


EXISTS = "file.exists"
MKDIR = "file.create_private_directory"
PRIVATE = "file.is_private_directory"
ACQUIRE = "file.acquire_file_lock"
LOCK = "/state/.server.lock"
OPEN_ERROR = (0, "file.acquire_file_lock: cannot open lock file")
BUSY = (0, "file.acquire_file_lock: lock is busy")
INSPECT = "file.inspect_rooted_directory"
EXECUTABLE = "file.is_executable"
PROBE = "file.probe_verified_rooted_path"
CREATE = "file.create_verified_rooted_private_directory"
CATALOG = "model-downloads"
CATALOG_PATH = "/state/model-downloads"
PENSIEVE_ERROR = "file.inspect_verified_rooted_directory: cannot open the rooted directory without following links"
VENDOR = "/share/antimatter/vendor/pensieve"
VENDOR_ERROR = "file.inspect_rooted_directory: cannot open root directory"
IDLE = "idle-compaction.json"
SCHEDULE = "/state/impulse-schedule.json"
SETTINGS = "dimension-settings"
SETTINGS_PATH = "/state/dimension-settings"
SETTINGS_LOCK = SETTINGS_PATH + "/settings.lock"
STORE_PATH = SETTINGS_PATH + "/settings.bin"
INDEX_SETUP = b'{"showOnStartup":true}\n'
SETUP_SEED = b'{"showOnStartup":true,"completedAt":null,"assistant":{"name":"Antimatter","personality":""}}\n'
SAVED_USER = b'{"about":"","name":"Ada","pronouns":"","updatedAt":1700000000001}'
SAVED_SETUP = (b'{"assistant":{"name":"Antimatter","personality":""},"completedAt":1700000000002,'
               b'"showOnStartup":false}\n')
SESSION = ("assets/a-abcdefgh.js", "assets/b-abcdefgh.css")
CREATE_ERROR = (0, "file.write_bytes_durable: destination already exists")
UNCERTAIN = (0, "file.write_bytes_durable: publication durability uncertain")
INSPECT_CHILD = "file.inspect_verified_rooted_directory"


def identity(path):
    info = path.stat()
    return f"{info.st_dev}:{info.st_ino}"


class StateGrantTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name)
        self.first_launch = self.enterContext(ExitStack())
        self.state = self.parent / "state"
        self.lock = self.state / ".server.lock"
        self.lambda_desktop = self.lambda_layout = False
        self.index_setup = INDEX_SETUP

    def test_fresh_state_and_task_lock_lifetime(self):
        grant = StateGrant(self.parent, "fresh")
        with self.assertRaises(ValueError):
            grant.request(EXISTS, "/state")
        with grant:
            self.assertFalse(self.state.exists())
            self.assertEqual(grant.request(EXISTS, "/state"), (0, ""))
            self.assertEqual(grant.request(PRIVATE, "/state"),
                             (0, "file.is_private_directory: cannot inspect entry"))
            self.assertEqual(grant.request(MKDIR, "/state"), (1, ""))
            self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
            self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
            self.assertEqual(grant.request(ACQUIRE, LOCK), OPEN_ERROR)
            self.assertFalse(grant.locked)
            token, error = grant.request(ACQUIRE, LOCK, True)
            self.assertEqual(error, "")
            self.assertGreater(token, 0)
            self.assertTrue(grant.locked)
            self.assertEqual(stat.S_IMODE(self.lock.stat().st_mode), 0o600)
            self.assertEqual(grant.request(ACQUIRE, LOCK), BUSY)
            self.assertEqual(grant.request(ACQUIRE, LOCK, True), OPEN_ERROR)
            with self.lock.open("r+") as other, self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertFalse(grant.locked)
        with self.lock.open("r+") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, LOCK)

    def test_only_locked_listener_can_test_for_absent_update_settings(self):
        path = "/state/update-settings.json"
        with StateGrant(self.parent, "listener") as grant:
            grant.request(MKDIR, "/state")
            grant.request(PRIVATE, "/state")
            with self.assertRaises(ValueError):
                grant.request(EXISTS, path)
            self.assertEqual(grant.request(ACQUIRE, LOCK, True)[1], "")
            self.assertEqual(grant.request(EXISTS, path), (0, ""))
            (self.state / "update-settings.json").symlink_to("/unrelated")
            with self.assertRaises(ValueError):
                grant.request(EXISTS, path)
            with self.assertRaises(ValueError):
                grant.request(EXISTS, "/state/../update-settings.json")

    def test_existing_directory_and_lock(self):
        with StateGrant(self.parent, "private") as grant:
            # The SDK asks whether this is a regular file, even for a directory.
            self.assertEqual(grant.request(EXISTS, "/state"), (0, ""))
            self.assertEqual(grant.request(MKDIR, "/state"),
                             (0, "file.create_private_directory: entry already exists"))
            with self.assertRaises(ValueError):
                grant.request(ACQUIRE, LOCK, True)
            self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
            self.lock.touch(mode=0o600)
            self.assertEqual(grant.request(ACQUIRE, LOCK)[1], "")
            self.assertTrue(grant.locked)
            with self.assertRaises(ValueError):
                grant.request(EXISTS, "/state/update-settings.json")
            self.lock.unlink()
            with self.assertRaises(ValueError):
                grant.request(ACQUIRE, LOCK, True)
            self.assertFalse(self.lock.exists())

    def test_shared_and_busy_fixtures(self):
        with StateGrant(self.parent, "shared") as grant:
            self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o755)
            self.assertEqual(grant.request(PRIVATE, "/state"), (0, ""))
            with self.assertRaises(ValueError):
                grant.request(ACQUIRE, LOCK, True)
            self.assertFalse(self.lock.exists())
        self.state.rmdir()
        with StateGrant(self.parent, "busy") as grant:
            self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
            self.assertEqual(grant.request(ACQUIRE, LOCK), BUSY)
            self.assertEqual(grant.request(ACQUIRE, LOCK, True), OPEN_ERROR)
            self.assertFalse(grant.locked)
        with self.lock.open("r+") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_only_exact_operations_and_virtual_names(self):
        with StateGrant(self.parent, "private") as grant:
            self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
            for op, path, create in ((EXISTS, str(self.state), False), (MKDIR, "/state/../x", False),
                                     (ACQUIRE, str(self.lock), True), (ACQUIRE, "/state//.server.lock", True),
                                     (ACQUIRE, "/state/other", True), (ACQUIRE, LOCK, 1),
                                     ("file.read", "/state", False), (EXISTS, "/state", True)):
                with self.subTest(op=op, path=path), self.assertRaises(ValueError):
                    grant.request(op, path, create)
            self.assertFalse(list(self.state.iterdir()))

    def test_directory_replacement_and_privacy_change_invalidate_authority(self):
        with StateGrant(self.parent, "private") as grant:
            self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
            self.state.chmod(0o750)
            with self.assertRaises(ValueError):
                grant.request(ACQUIRE, LOCK, True)
            self.state.rename(self.parent / "retired")
            with self.assertRaises(ValueError):
                grant.request(MKDIR, "/state")
            self.state.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                grant.request(ACQUIRE, LOCK, True)
            self.assertFalse(self.lock.exists())

    def test_wrong_mode_symlink_hardlink_and_replacement(self):
        with StateGrant(self.parent, "private") as grant:
            self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
            target = self.parent / "sentinel"
            target.write_bytes(b"untouched")
            self.lock.symlink_to(target)
            self.assertEqual(grant.request(ACQUIRE, LOCK), OPEN_ERROR)
            self.lock.unlink()
            target.chmod(0o600)
            os.link(target, self.lock)
            bad = (0, "file.acquire_file_lock: lock file is not private and regular")
            self.assertEqual(grant.request(ACQUIRE, LOCK), bad)
            self.lock.unlink()
            self.lock.touch()
            self.lock.chmod(0o644)
            self.assertEqual(grant.request(ACQUIRE, LOCK), bad)
            self.lock.chmod(0o600)
            flock = fcntl.flock

            def replace(fd, flags):
                flock(fd, flags)
                self.lock.rename(self.state / "retired")
                self.lock.touch(mode=0o600)

            with patch("fcntl.flock", side_effect=replace):
                self.assertEqual(grant.request(ACQUIRE, LOCK),
                                 (0, "file.acquire_file_lock: lock file changed while acquiring"))
            self.assertFalse(grant.locked)
            self.assertEqual(target.read_bytes(), b"untouched")

    def test_refuse_ambient_or_preexisting_parent_state(self):
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "unknown")
        self.parent.chmod(0o755)
        with self.assertRaises(ValueError), StateGrant(self.parent, "fresh"):
            pass
        self.parent.chmod(0o700)
        self.state.symlink_to(self.parent)
        with self.assertRaises(ValueError), StateGrant(self.state, "fresh"):
            pass
        with self.assertRaises(ValueError), StateGrant(self.parent, "fresh"):
            pass

    def lock_startup(self, scenario="startup"):
        grant = self.first_launch.enter_context(StateGrant(
            self.parent, scenario, conversation_restart=getattr(self, "conversation_restart", False),
            conversation_edit=getattr(self, "conversation_edit", False),
            renderer_checkpoint=getattr(self, "renderer_checkpoint", False),
            conversation_draft=getattr(self, "conversation_draft", False),
            clear_draft=getattr(self, "clear_draft", False),
            stale_draft=getattr(self, "stale_draft", False),
            preserve_clear=getattr(self, "preserve_clear", False),
            message_bookmark=getattr(self, "message_bookmark", False),
            remove_bookmark=getattr(self, "remove_bookmark", False),
            draft_revisions=getattr(self, "draft_revisions", False),
            multiline_draft=getattr(self, "multiline_draft", False),
            thread_rename=getattr(self, "thread_rename", False),
            stale_rename=getattr(self, "stale_rename", False),
            stale_selection=getattr(self, "stale_selection", False),
            empty_selection=getattr(self, "empty_selection", False),
            selection_fallback=getattr(self, "selection_fallback", False),
            selection_switch=getattr(self, "selection_switch", False)))
        self.assertFalse(grant.starting)
        if scenario == "index":
            grant.prepare_index(INDEX_SETUP)
        if scenario == "asset":
            grant.prepare_index(INDEX_SETUP, asset="assets/main-abcdefgh.js")
        if scenario in ("session", "live"):
            members = list(SESSION)
            if scenario == "live":
                members.append("assets/font-abcdefgh.ttf")
            grant.prepare_index(self.index_setup, session=members, fresh_profile=scenario == "live",
                                lambda_desktop=self.lambda_desktop, lambda_layout=self.lambda_layout)
            members.clear()
        grant.request(MKDIR, "/state")
        grant.request(PRIVATE, "/state")
        for op, name in ((INSPECT, "/state"), (EXECUTABLE, "/bin/git")):
            with self.assertRaises(ValueError):
                grant.request(op, name)
        self.assertEqual(grant.request(ACQUIRE, LOCK, True)[1], "")
        self.assertEqual(grant.starting, scenario in ("startup", "catalog", "catalog-seeded", "settings",
                                                     "relay", "engine", "movie", "health", "repeat",
                                                     "index", "asset", "session", "live"))
        return grant

    def probe_catalog(self, scenario="startup"):
        grant = self.lock_startup(scenario)
        args = ("/state", identity(self.state), CATALOG)
        self.assertEqual(grant.request(INSPECT, "/state"), (args[1], ""))
        self.assertEqual(grant.catalog(PROBE, *args), "missing")
        return grant, args

    def create_catalog(self, scenario="catalog"):
        grant, args = self.probe_catalog(scenario)
        catalog_id = grant.catalog(CREATE, *args)
        self.assertEqual(catalog_id, identity(self.state / CATALOG))
        return grant, (CATALOG_PATH, catalog_id, "", 4096)

    def check_missing_pensieve(self, grant):
        args = ("/state", identity(self.state), "pensieve")
        with self.assertRaises(ValueError):
            grant.inspect_pensieve(*args)
        self.assertEqual(grant.catalog(PROBE, *args), "missing")
        for wrong in ((args[0], args[1], "other"), (args[0], "0:0", args[2]), ("/", args[1], args[2])):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                grant.inspect_pensieve(*wrong)
        self.assertEqual(grant.inspect_pensieve(*args), PENSIEVE_ERROR)
        with self.assertRaises(ValueError):
            grant.inspect_pensieve(*args)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, *args)

    def test_catalog_seeds_real_entries_and_reads_their_metadata(self):
        grant, request = self.create_catalog("catalog-seeded")
        target = self.state / CATALOG
        marker = target / "marker.txt"
        archive = target / "archive"
        self.assertEqual(set(target.iterdir()), {archive, marker})
        self.assertTrue(stat.S_ISDIR(archive.lstat().st_mode))
        self.assertTrue(stat.S_ISREG(marker.lstat().st_mode))
        self.assertEqual(marker.read_bytes(), b"A2E\n")
        for path in (archive, marker):
            self.assertEqual(path.lstat().st_mtime_ns, 1_700_000_000_123_000_000)
        self.assertEqual(grant.list_catalog(*request), [
            ("archive", "directory", 0, 1_700_000_000_123),
            ("marker.txt", "file", 4, 1_700_000_000_123),
        ])
        self.check_missing_pensieve(grant)

    def test_listing_follows_sdk_name_kind_time_and_size_rules(self):
        grant, request = self.create_catalog()
        target = self.state / CATALOG
        for name in ("β", "Z", "alpha", "a:b", "a\\b", os.fsdecode(b"bad-\xff")):
            path = target / name
            path.write_bytes("∑".encode())
            os.utime(path, ns=(-1, -1))
        (target / "dir").mkdir()
        (target / "dir/inner").touch()
        os.utime(target / "dir", ns=(0, 123_999_999))
        (target / "link").symlink_to(self.parent)
        (target / "dangling").symlink_to(self.parent / "nowhere")
        os.mkfifo(target / "fifo")
        self.assertEqual(grant.list_catalog(*request), [
            ("Z", "file", 3, -1), ("alpha", "file", 3, -1),
            ("dir", "directory", 0, 123), ("β", "file", 3, -1),
        ])

    def test_catalog_listing_requires_exact_single_use_grant(self):
        grant, params = self.probe_catalog("catalog")
        with self.assertRaises(ValueError):
            grant.list_catalog(CATALOG_PATH, identity(self.state), "", 4096)
        catalog_id = grant.catalog(CREATE, *params)
        valid = (CATALOG_PATH, catalog_id, "", 4096)
        for index, other in ((0, "/state"), (0, CATALOG_PATH + "/"), (1, params[1]), (2, "."),
                             (2, ".."), (2, "archive"), (3, 0), (3, 4096.0), (3, 4095), (3, 4097)):
            invalid = list(valid)
            invalid[index] = other
            with self.subTest(index=index, other=other), self.assertRaises(ValueError):
                grant.list_catalog(*invalid)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", params[1], "pensieve")
        self.assertEqual(grant.list_catalog(*valid), [])
        with self.assertRaises(ValueError):
            grant.list_catalog(*valid)
        self.check_missing_pensieve(grant)

    def test_v4_startup_never_lists_or_probes_pensieve(self):
        grant, request = self.create_catalog("startup")
        with self.assertRaises(ValueError):
            grant.list_catalog(*request)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", identity(self.state), "pensieve")

    def test_listing_refuses_replaced_catalog_even_if_guest_supplies_new_identity(self):
        grant, request = self.create_catalog()
        target = self.state / CATALOG
        target.rename(self.state / "retired")
        target.mkdir(mode=0o700)
        with patch("os.scandir") as scan:
            for child in (request[1], identity(target)):
                with self.subTest(child=child), self.assertRaises(ValueError):
                    grant.list_catalog(CATALOG_PATH, child, "", 4096)
            target.rmdir()
            target.symlink_to(self.state / "retired")
            with self.assertRaises(ValueError):
                grant.list_catalog(*request)
            scan.assert_not_called()

    def test_listing_rechecks_root_lock_and_child_privacy(self):
        grant, request = self.create_catalog()
        target = self.state / CATALOG
        target.chmod(0o755)
        with self.assertRaises(ValueError):
            grant.list_catalog(*request)
        target.chmod(0o700)
        self.lock.rename(self.state / "old-lock")
        self.lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.list_catalog(*request)
        (self.state / "old-lock").replace(self.lock)
        self.state.rename(self.parent / "retired")
        self.state.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            grant.list_catalog(*request)

    def test_listing_rejects_directory_moved_during_enumeration(self):
        grant, request = self.create_catalog("catalog-seeded")
        target = self.state / CATALOG

        def replace(directory, limit):
            entries = _directory_entries(directory, limit)
            target.rename(self.state / "moved")
            target.mkdir(mode=0o700)
            return entries

        with patch("a2e.probe_state._directory_entries", side_effect=replace), self.assertRaises(ValueError):
            grant.list_catalog(*request)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", identity(self.state), "pensieve")

    def test_listing_enforces_both_raw_and_eligible_entry_limits(self):
        grant, request = self.create_catalog("catalog-seeded")
        with self.assertRaisesRegex(ValueError, "entry limit"):
            _directory_entries(grant._catalog, 1)
        # The SDK counts both dot entries, including when all other entries
        # are filtered. Simulate a cap of three by allowing one extra record.
        with patch("a2e.probe_state._MAX_DIRECTORY_SCAN", 3), self.assertRaisesRegex(ValueError, "scan limit"):
            grant.list_catalog(*request)
        with self.assertRaises(ValueError):
            grant.list_catalog(*request)

    def test_pensieve_cannot_appear_between_probe_and_inspection(self):
        grant, request = self.create_catalog()
        self.assertEqual(grant.list_catalog(*request), [])
        args = ("/state", identity(self.state), "pensieve")
        self.assertEqual(grant.catalog(PROBE, *args), "missing")
        (self.state / "pensieve").symlink_to(self.state / CATALOG)
        with self.assertRaises(ValueError):
            grant.inspect_pensieve(*args)

    def test_pensieve_dangling_link_is_not_missing(self):
        grant, request = self.create_catalog()
        self.assertEqual(grant.list_catalog(*request), [])
        (self.state / "pensieve").symlink_to(self.parent / "missing")
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", identity(self.state), "pensieve")

    def vendor_grant(self, scenario="catalog"):
        grant, request = self.create_catalog(scenario)
        self.assertEqual(len(grant.list_catalog(*request)), 2 if scenario == "catalog-seeded" else 0)
        with self.assertRaises(ValueError):
            grant.request(INSPECT, VENDOR)
        self.check_missing_pensieve(grant)
        (self.parent / "share/antimatter").mkdir(parents=True)
        return grant

    def test_vendor_and_post_catalog_profile_checks_are_narrow_and_single_use(self):
        grant = self.vendor_grant()
        root = identity(self.state)
        with self.assertRaises(ValueError):
            grant.request(EXISTS, SCHEDULE)
        with self.assertRaises(ValueError):
            grant.read_idle("/state", root, IDLE, 4096)
        with self.assertRaises(ValueError):
            grant.request(INSPECT, VENDOR + "/..")
        self.assertEqual(grant.request(INSPECT, VENDOR), (0, VENDOR_ERROR))
        with self.assertRaises(ValueError):
            grant.request(INSPECT, VENDOR)
        for child in ("ny-tools.json", "tasks.json"):
            with self.assertRaises(ValueError):
                grant.catalog(PROBE, "/state", "0:0", child)
            self.assertEqual(grant.catalog(PROBE, "/state", root, child), "missing")
            with self.assertRaises(ValueError):
                grant.catalog(PROBE, "/state", root, child)
        for bad in (("/", root, IDLE, 4096), ("/state", root, "../" + IDLE, 4096),
                    ("/state", "0:0", IDLE, 4096), ("/state", root, IDLE, 4096.0),
                    ("/state", root, IDLE, 4097), ("/state", root, "tasks.json", 4096)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                grant.read_idle(*bad)
        self.assertEqual(grant.read_idle("/state", root, IDLE, 4096),
                         "file.read_rooted_snapshot: cannot open singly linked regular file")
        with self.assertRaises(ValueError):
            grant.read_idle("/state", root, IDLE, 4096)
        self.assertEqual(grant.request(EXISTS, SCHEDULE), (0, ""))
        with self.assertRaises(ValueError):
            grant.request(EXISTS, SCHEDULE)
        self.assertEqual(set(self.state.iterdir()), {self.state / CATALOG, self.lock})

    def test_vendor_path_cannot_escape_projection_by_symlink(self):
        grant = self.vendor_grant()
        other = self.parent / "elsewhere"
        other.mkdir()
        (self.parent / "share/antimatter/vendor").symlink_to(other)
        with self.assertRaises(ValueError):
            grant.request(INSPECT, VENDOR)
        with self.assertRaises(ValueError):
            grant.request(EXISTS, SCHEDULE)

    def test_vendor_present_is_not_missing(self):
        grant = self.vendor_grant()
        (self.parent / VENDOR.lstrip("/")).mkdir(parents=True)
        with self.assertRaises(ValueError):
            grant.request(INSPECT, VENDOR)

    def test_unexpected_profile_contents_abort_lookup(self):
        grant = self.vendor_grant()
        root = identity(self.state)
        self.assertEqual(grant.request(INSPECT, VENDOR), (0, VENDOR_ERROR))
        (self.state / "ny-tools.json").write_bytes(b"unrelated")
        (self.state / "tasks.json").symlink_to(self.state / "missing")
        os.mkfifo(self.state / IDLE)
        (self.state / "impulse-schedule.json").mkdir()
        for name in ("ny-tools.json", "tasks.json"):
            with self.assertRaises(ValueError):
                grant.catalog(PROBE, "/state", root, name)
        with self.assertRaises(ValueError):
            grant.read_idle("/state", root, IDLE, 4096)
        with self.assertRaises(ValueError):
            grant.request(EXISTS, SCHEDULE)

    def test_profile_checks_still_require_original_lock(self):
        grant = self.vendor_grant()
        root = identity(self.state)
        self.assertEqual(grant.request(INSPECT, VENDOR), (0, VENDOR_ERROR))
        self.lock.rename(self.state / "old-lock")
        self.lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", root, "ny-tools.json")
        with self.assertRaises(ValueError):
            grant.read_idle("/state", root, IDLE, 4096)
        with self.assertRaises(ValueError):
            grant.request(EXISTS, SCHEDULE)

    def journal_grant(self, scenario="catalog"):
        grant = self.vendor_grant(scenario)
        root = identity(self.state)
        self.assertEqual(grant.request(INSPECT, VENDOR), (0, VENDOR_ERROR))
        for name in ("ny-tools.json", "tasks.json"):
            self.assertEqual(grant.catalog(PROBE, "/state", root, name), "missing")
        grant.read_idle("/state", root, IDLE, 4096)
        with self.assertRaises(ValueError):
            grant.journal_ready()
        self.assertEqual(grant.request(EXISTS, SCHEDULE), (0, ""))
        args = ("/state", root, SETTINGS)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, *args)
        grant.journal_ready()
        with self.assertRaises(ValueError):
            grant.journal_ready()
        return grant, args

    def settings_grant(self, scenario="catalog"):
        grant, args = self.journal_grant(scenario)
        with self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertEqual(grant.catalog(PROBE, *args), "missing")
        target = self.state / SETTINGS
        self.assertEqual(grant.catalog(CREATE, *args), identity(target))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        with self.assertRaises(ValueError):
            grant.request(PRIVATE, SETTINGS_PATH)
        self.assertEqual(grant.catalog(INSPECT_CHILD, *args), identity(target))
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, SETTINGS_LOCK)
        self.assertEqual(grant.request(PRIVATE, SETTINGS_PATH), (1, ""))
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, SETTINGS_LOCK, True)
        self.assertFalse(grant.settings_locked)
        return grant

    def test_both_locks_are_real_and_released_together(self):
        grant = self.settings_grant("catalog-seeded")
        self.assertEqual(grant.request(ACQUIRE, SETTINGS_LOCK), OPEN_ERROR)
        token, error = grant.request(ACQUIRE, SETTINGS_LOCK, True)
        self.assertEqual(error, "")
        self.assertGreater(token, 0)
        self.assertTrue(grant.settings_locked)
        self.assertTrue(grant.locked)
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, SETTINGS_LOCK, True)
        target = self.state / SETTINGS
        lock = target / "settings.lock"
        self.assertEqual(set(target.iterdir()), {lock})
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
        # Keep independent descriptors open over teardown to check the
        # actual inode locks after the grant and temporary paths are gone.
        with self.lock.open("r+") as server, lock.open("r+") as settings:
            for fd in (server, settings):
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.doCleanups()
            self.assertFalse(grant.locked)
            self.assertFalse(grant.settings_locked)
            for fd in (server, settings):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_failed_profile_read_never_qualifies_journal(self):
        grant = self.vendor_grant()
        root = identity(self.state)
        grant.request(INSPECT, VENDOR)
        for name in ("ny-tools.json", "tasks.json"):
            grant.catalog(PROBE, "/state", root, name)
        grant.read_idle("/state", root, IDLE, 4096)
        (self.state / "impulse-schedule.json").touch()
        with self.assertRaises(ValueError):
            grant.request(EXISTS, SCHEDULE)
        with self.assertRaises(ValueError):
            grant.journal_ready()
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", root, SETTINGS)

    def test_settings_cannot_replace_a_raced_entry(self):
        grant, args = self.journal_grant()
        self.assertEqual(grant.catalog(PROBE, *args), "missing")
        target = self.state / SETTINGS
        before = []

        def race(fd):
            target.mkdir(mode=0o700)
            before.append(identity(target))

        with patch("os.fsync", side_effect=race), self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertEqual(before, [identity(target)])
        self.assertFalse(grant.settings_locked)

    def test_settings_inspection_requires_the_published_inode(self):
        grant, args = self.journal_grant()
        grant.catalog(PROBE, *args)
        grant.catalog(CREATE, *args)
        target = self.state / SETTINGS
        target.rename(self.state / "moved")
        target.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            grant.catalog(INSPECT_CHILD, *args)
        with self.assertRaises(ValueError):
            grant.request(PRIVATE, SETTINGS_PATH)

    def test_settings_lock_does_not_adopt_an_existing_file(self):
        grant = self.settings_grant()
        (self.state / SETTINGS / "settings.lock").touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, SETTINGS_LOCK)
        self.assertFalse(grant.settings_locked)

    def test_settings_lock_creation_cannot_clobber_a_raced_symlink(self):
        grant = self.settings_grant()
        self.assertEqual(grant.request(ACQUIRE, SETTINGS_LOCK), OPEN_ERROR)
        link = self.state / SETTINGS / "settings.lock"
        link.symlink_to(self.lock)
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, SETTINGS_LOCK, True)
        self.assertTrue(link.is_symlink())
        self.assertFalse(grant.settings_locked)
        self.assertTrue(grant.locked)

    def test_settings_locked_rechecks_grant_identities(self):
        grant = self.settings_grant()
        grant.request(ACQUIRE, SETTINGS_LOCK)
        self.assertEqual(grant.request(ACQUIRE, SETTINGS_LOCK, True)[1], "")
        self.assertTrue(grant.settings_locked)
        target = self.state / SETTINGS
        for path in (target / "settings.lock", self.lock):
            path.rename(self.parent / "old")
            path.touch(mode=0o600)
            self.assertFalse(grant.settings_locked)
            (self.parent / "old").replace(path)
            self.assertTrue(grant.settings_locked)
        target.chmod(0o750)
        self.assertFalse(grant.settings_locked)
        target.chmod(0o700)
        target.rename(self.state / "retired")
        target.mkdir(mode=0o700)
        self.assertFalse(grant.settings_locked)

    def locked_store(self, scenario="settings"):
        grant = self.settings_grant(scenario)
        self.assertEqual(grant.request(ACQUIRE, SETTINGS_LOCK), OPEN_ERROR)
        self.settings_token, error = grant.request(ACQUIRE, SETTINGS_LOCK, True)
        self.assertEqual(error, "")
        self.store = self.state / SETTINGS / "settings.bin"
        return grant

    def create_store(self, scenario="settings"):
        grant = self.locked_store(scenario)
        self.assertEqual(grant.settings_digest(INITIAL_BODY), INITIAL_STORE[-64:].decode())
        self.assertEqual(grant.write_settings(STORE_PATH, INITIAL_STORE, False), (1, ""))
        return grant

    def verify_initial_store(self, grant):
        self.assertEqual(grant.private_settings(STORE_PATH), (1, ""))
        self.assertEqual(grant.read_settings(STORE_PATH, 262144), INITIAL_STORE)
        for data in (INITIAL_BODY, INITIAL_STORE):
            self.assertEqual(grant.settings_digest(data), sha256(data).hexdigest())

    def prepare_migration(self, grant):
        self.verify_initial_store(grant)
        for data in (MIGRATION_BODY, MIGRATION_STORE):
            self.assertEqual(grant.settings_digest(data), sha256(data).hexdigest())
        self.assertEqual(grant.request(PRIVATE, SETTINGS_PATH), (1, ""))
        self.assertEqual(grant.private_settings(STORE_PATH), (1, ""))
        self.assertEqual(grant.read_settings(STORE_PATH, 262144), INITIAL_STORE)
        self.assertEqual(grant.settings_digest(INITIAL_STORE), sha256(INITIAL_STORE).hexdigest())

    def assert_snapshot(self, grant, data):
        self.assertEqual(set(p.name for p in self.store.parent.iterdir()), {"settings.lock", "settings.bin"})
        info = self.store.lstat()
        self.assertEqual(info.st_mode, stat.S_IFREG | 0o600)
        self.assertEqual(info.st_nlink, 1)
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(self.store.read_bytes(), data)
        self.assertEqual(data[-64:], sha256(data[:-64]).hexdigest().encode())
        self.assertEqual(grant.settings_evidence(), {"private": True, "lock_held": True,
                         "published_bytes": len(data), "published_sha256": sha256(data).hexdigest(),
                         "checksum_verified": True})

    def test_settings_initialization_and_migration_match_linux(self):
        grant = self.locked_store()
        self.assertEqual(INITIAL_BODY, b"ADKS1\x00")
        self.assertEqual(len(INITIAL_STORE), 70)
        self.assertEqual(len(MIGRATION_STORE), 176)
        self.assertEqual(sha256(MIGRATION_STORE).hexdigest(),
                         "b55fb544df4339410482a5c21160fa86da903052e3e28c0281e0c9d066fbf9af")
        sync, write, barriers = os.fsync, os.write, []

        def record(fd):
            barriers.append(os.fstat(fd))
            sync(fd)

        def short_write(fd, data):
            return write(fd, data[:13])

        with patch("os.fsync", side_effect=record), patch("os.write", side_effect=short_write):
            grant.settings_digest(INITIAL_BODY)
            self.assertEqual(grant.write_settings(STORE_PATH, INITIAL_STORE, False), (1, ""))
            self.assert_snapshot(grant, INITIAL_STORE)
            old = self.store.stat()
            self.prepare_migration(grant)
            with self.store.open("rb") as pinned:
                self.assertEqual(grant.write_settings(STORE_PATH, MIGRATION_STORE, True), (1, ""))
                self.assertEqual(pinned.read(), INITIAL_STORE)
            self.assert_snapshot(grant, MIGRATION_STORE)
            self.assertFalse(os.path.samestat(old, self.store.stat()))
            self.assertEqual(len(barriers), 4)
            directory = self.store.parent.stat()
            for synced, entry in zip(barriers, (old, directory, self.store.stat(), directory)):
                self.assertTrue(os.path.samestat(synced, entry))
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, MIGRATION_STORE, True)
        with self.assertRaises(ValueError):
            grant.settings_digest(INITIAL_BODY)
        self.doCleanups()
        with self.assertRaises(ValueError):
            grant.settings_evidence()

    def test_catalog_cannot_request_settings_operations(self):
        grant = self.locked_store("catalog")
        with self.assertRaises(ValueError):
            grant.settings_lock_held(self.settings_token)
        with self.assertRaises(ValueError):
            grant.settings_digest(INITIAL_BODY)
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, INITIAL_STORE, False)
        with self.assertRaises(ValueError):
            grant.private_settings(STORE_PATH)
        with self.assertRaises(ValueError):
            grant.read_settings(STORE_PATH, 262144)
        self.assertFalse(self.store.exists())

    def test_settings_lock_query_checks_token_phase_and_lifetime(self):
        grant = self.create_store()
        token = self.settings_token
        with self.assertRaises(ValueError):
            grant.settings_lock_held(token)
        self.verify_initial_store(grant)
        for invalid in (True, False, None, 0, -1, float(token), str(token), token - 1, token + 1):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                grant.settings_lock_held(invalid)
        self.assertEqual(grant.settings_lock_held(token), (1, ""))
        self.assertEqual(grant.settings_lock_held(token), (1, ""))
        grant.settings_digest(MIGRATION_BODY)
        with self.assertRaises(ValueError):
            grant.settings_lock_held(token)
        self.doCleanups()
        with self.assertRaises(ValueError):
            grant.settings_lock_held(token)

    def test_settings_lock_query_checks_replacement_and_closed_grant(self):
        grant = self.create_store()
        self.prepare_migration(grant)
        self.assertEqual(grant.write_settings(STORE_PATH, MIGRATION_STORE, True), (1, ""))
        self.assertEqual(grant.settings_lock_held(self.settings_token), (1, ""))
        lock = self.store.parent / "settings.lock"
        lock.rename(self.parent / "retired")
        lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.settings_lock_held(self.settings_token)
        (self.parent / "retired").replace(lock)
        self.assertEqual(grant.settings_lock_held(self.settings_token), (1, ""))
        self.doCleanups()
        with self.assertRaises(ValueError):
            grant.settings_lock_held(self.settings_token)

    def test_settings_lock_check_cannot_reacquire_or_adopt_another_descriptor(self):
        grant = self.create_store()
        self.verify_initial_store(grant)
        fcntl.flock(grant._settings_lock, fcntl.LOCK_UN)
        with self.assertRaises(ValueError):
            grant.settings_lock_held(self.settings_token)
        with (self.store.parent / "settings.lock").open("r+") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(ValueError):
                grant.settings_lock_held(self.settings_token)
            with self.assertRaises(ValueError):
                grant.settings_evidence()

    def test_settings_lock_check_requires_both_kernel_write_locks(self):
        grant = self.create_store()
        self.verify_initial_store(grant)
        self.assertEqual(grant.settings_lock_held(self.settings_token), (1, ""))
        for fd in (grant._lock, grant._settings_lock):
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with self.assertRaises(ValueError):
                grant.settings_lock_held(self.settings_token)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with patch.object(Path, "read_text", side_effect=PermissionError("no fdinfo")):
            with self.assertRaises(ValueError):
                grant.settings_lock_held(self.settings_token)

    def test_settings_only_accept_the_expected_payload_and_order(self):
        grant = self.locked_store()
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, INITIAL_STORE, False)
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        for data in (b"", MIGRATION_BODY, INITIAL_STORE, bytearray(INITIAL_BODY)):
            with self.assertRaises(ValueError):
                grant.settings_digest(data)
        grant.settings_digest(INITIAL_BODY)
        for args in ((STORE_PATH + "/..", INITIAL_STORE, False), (SETTINGS_LOCK, INITIAL_STORE, False),
                     (STORE_PATH, INITIAL_STORE, 0), (STORE_PATH, INITIAL_STORE, True),
                     (STORE_PATH, INITIAL_STORE[:-1], False), (STORE_PATH, MIGRATION_STORE, False),
                     (STORE_PATH, bytearray(INITIAL_STORE), False)):
            with self.assertRaises(ValueError):
                grant.write_settings(*args)
        self.assertFalse(self.store.exists())
        self.assertEqual(grant.write_settings(STORE_PATH, INITIAL_STORE, False), (1, ""))
        with self.assertRaises(ValueError):
            grant.read_settings(STORE_PATH, 262144)
        with self.assertRaises(ValueError):
            grant.private_settings(SETTINGS_LOCK)
        grant.private_settings(STORE_PATH)
        for args in ((STORE_PATH, 262144.0), (STORE_PATH, 1), (SETTINGS_LOCK, 262144)):
            with self.assertRaises(ValueError):
                grant.read_settings(*args)
        self.assertEqual(grant.read_settings(STORE_PATH, 262144), INITIAL_STORE)
        with self.assertRaises(ValueError):
            grant.read_settings(STORE_PATH, 262144)
        with self.assertRaises(ValueError):
            grant.settings_digest(MIGRATION_BODY)

    def test_settings_exclusive_create_does_not_adopt_an_existing_snapshot(self):
        grant = self.locked_store()
        grant.settings_digest(INITIAL_BODY)
        self.store.write_bytes(MIGRATION_STORE)
        old = self.store.stat()
        self.assertEqual(grant.write_settings(STORE_PATH, INITIAL_STORE, False), CREATE_ERROR)
        self.assertEqual(self.store.read_bytes(), MIGRATION_STORE)
        self.assertTrue(os.path.samestat(old, self.store.stat()))
        self.assertEqual(len(list(self.store.parent.iterdir())), 2)
        with self.assertRaises(ValueError):
            grant.settings_evidence()

    def test_settings_raced_dangling_link_blocks_publication(self):
        grant = self.locked_store()
        grant.settings_digest(INITIAL_BODY)
        target = self.parent / "missing"
        link = os.link

        def race(*args, **kwargs):
            self.store.symlink_to(target)
            link(*args, **kwargs)

        with patch("os.link", side_effect=race):
            self.assertEqual(grant.write_settings(STORE_PATH, INITIAL_STORE, False), CREATE_ERROR)
        self.assertEqual(self.store.readlink(), target)
        self.assertFalse(target.exists())
        self.assertEqual(len(list(self.store.parent.iterdir())), 2)

    def test_settings_detect_same_bytes_at_a_different_inode(self):
        grant = self.create_store()
        self.prepare_migration(grant)
        self.store.rename(self.parent / "previous")
        self.store.write_bytes(INITIAL_STORE)
        self.store.chmod(0o600)
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, MIGRATION_STORE, True)
        self.assertEqual(self.store.read_bytes(), INITIAL_STORE)
        self.assertEqual(len(list(self.store.parent.iterdir())), 2)
        with self.assertRaises(ValueError):
            grant.settings_evidence()

    def test_settings_reject_changed_contents_permissions_and_links(self):
        grant = self.create_store()
        for mode in (0o644, 0o400):
            self.store.chmod(mode)
            with self.assertRaises(ValueError):
                grant.settings_evidence()
        self.store.chmod(0o600)
        alias = self.parent / "alias"
        alias.hardlink_to(self.store)
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        alias.unlink()
        self.store.write_bytes(INITIAL_STORE[:-1] + b"x")
        with self.assertRaises(ValueError):
            grant.private_settings(STORE_PATH)

    def test_settings_staging_sync_failure_preserves_old_generation(self):
        grant = self.create_store()
        self.prepare_migration(grant)
        with patch("os.fsync", side_effect=OSError("disk full")):
            self.assertEqual(grant.write_settings(STORE_PATH, MIGRATION_STORE, True),
                             (0, "file.write_bytes_durable: staging flush failed"))
        self.assert_snapshot(grant, INITIAL_STORE)
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, MIGRATION_STORE, True)

    def test_settings_failed_rename_leaves_initial_store_intact(self):
        grant = self.create_store()
        self.prepare_migration(grant)
        before = self.store.stat()
        with patch("os.replace", side_effect=OSError("rename failed")):
            self.assertEqual(grant.write_settings(STORE_PATH, MIGRATION_STORE, True),
                             (0, "file.write_bytes_durable: cannot publish staging file"))
        self.assertTrue(os.path.samestat(before, self.store.stat()))
        self.assert_snapshot(grant, INITIAL_STORE)

    def test_settings_directory_sync_failure_leaves_new_file_visible_without_success(self):
        grant = self.create_store()
        self.prepare_migration(grant)
        sync = os.fsync

        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("lost directory flush")
            sync(fd)

        with patch("os.fsync", side_effect=fail_directory):
            self.assertEqual(grant.write_settings(STORE_PATH, MIGRATION_STORE, True), UNCERTAIN)
        self.assertEqual(self.store.read_bytes(), MIGRATION_STORE)
        self.assertEqual(len(list(self.store.parent.iterdir())), 2)
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, MIGRATION_STORE, True)

    def test_settings_staging_substitution_is_not_removed_or_published(self):
        grant = self.locked_store()
        grant.settings_digest(INITIAL_BODY)
        sync = os.fsync

        def substitute(fd):
            sync(fd)
            stage, = self.store.parent.glob(".settings-*")
            stage.rename(self.parent / "old-stage")
            stage.write_bytes(b"other")

        with patch("os.fsync", side_effect=substitute), self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, INITIAL_STORE, False)
        self.assertFalse(self.store.exists())
        survivor, = self.store.parent.glob(".settings-*")
        self.assertEqual(survivor.read_bytes(), b"other")

    def test_settings_verify_the_published_name_after_directory_sync(self):
        grant = self.locked_store()
        grant.settings_digest(INITIAL_BODY)
        sync = os.fsync

        def swap_published(fd):
            sync(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                self.store.rename(self.parent / "published")
                self.store.write_bytes(INITIAL_STORE)
                self.store.chmod(0o600)

        with patch("os.fsync", side_effect=swap_published), self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, INITIAL_STORE, False)
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        self.assertEqual((self.parent / "published").read_bytes(), INITIAL_STORE)
        self.assertEqual(self.store.read_bytes(), INITIAL_STORE)

    def test_settings_zero_write_never_publishes_partial_bytes(self):
        grant = self.locked_store()
        grant.settings_digest(INITIAL_BODY)
        with patch("os.write", return_value=0):
            self.assertEqual(grant.write_settings(STORE_PATH, INITIAL_STORE, False),
                             (0, "file.write_bytes_durable: staging write failed"))
        self.assertFalse(self.store.exists())
        self.assertEqual(len(list(self.store.parent.iterdir())), 1)
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, INITIAL_STORE, False)

    def test_settings_recheck_lock_at_publication(self):
        grant = self.locked_store()
        grant.settings_digest(INITIAL_BODY)
        sync = os.fsync

        def replace_lock(fd):
            sync(fd)
            name = self.store.parent / "settings.lock"
            name.rename(self.parent / "original-lock")
            name.touch(mode=0o600)

        with patch("os.fsync", side_effect=replace_lock), self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, INITIAL_STORE, False)
        self.assertFalse(self.store.exists())
        self.assertEqual(len(list(self.store.parent.iterdir())), 1)

    def relay_grant(self, scenario="relay"):
        grant = self.create_store(scenario)
        self.prepare_migration(grant)
        with self.assertRaises(ValueError):
            grant.relay_ready()
        self.assertEqual(grant.write_settings(STORE_PATH, MIGRATION_STORE, True), (1, ""))
        for _ in range(2):
            with self.assertRaises(ValueError):
                grant.relay_ready()
            self.assertEqual(grant.settings_lock_held(self.settings_token), (1, ""))
        return grant

    def relay_files(self, grant):
        grant.relay_ready()
        self.assertEqual(grant.request(PRIVATE, "/runtime"), (1, ""))
        self.assertEqual(grant.request(INSPECT, "/runtime"), (identity(self.parent / "runtime"), ""))
        for base in ("/home/Desktop", "/home"):
            self.assertEqual(grant.request(EXECUTABLE, base + "/exec-nil-framework/sdk/nilcompiler"), (0, ""))
        self.assertEqual(grant.request(EXISTS, "/state/model-download-location"), (0, ""))
        self.assertEqual(grant.settings_digest(b"/state"), sha256(b"/state").hexdigest())
        self.assertEqual(grant.request(EXISTS, "/state/goetic-preferences.json"), (0, ""))

    def test_settings_does_not_grant_relay_entropy(self):
        grant = self.relay_grant("settings")
        with self.assertRaises(ValueError):
            grant.relay_ready()
        self.assertFalse((self.parent / "runtime").exists())

    def test_relay_is_bounded_in_both_processes(self):
        grant = self.relay_grant()
        self.relay_files(grant)
        with self.assertRaises(ValueError):
            grant.relay_ready()
        with self.assertRaises(ValueError):
            grant.settings_lock_held(self.settings_token)
        grant.relay_search()
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        grant.relay_search()
        grant.relay_search()
        with self.assertRaises(ValueError):
            grant.relay_search()
        evidence = grant.settings_evidence()
        self.first_launch.close()
        with patch("os.write", side_effect=AssertionError("unexpected restart write")), grant.reopen() as second:
            token = self.lock_existing_settings(second)
            second.private_settings(STORE_PATH)
            second.read_settings(STORE_PATH, 262144)
            second.settings_digest(MIGRATION_BODY)
            second.settings_digest(MIGRATION_STORE)
            for _ in range(5):
                second.settings_lock_held(token)
            self.relay_files(second)
            self.assertEqual(second.settings_evidence(), evidence)

    def test_relay_pins_the_runtime_across_teardown(self):
        grant = self.relay_grant()
        self.relay_files(grant)
        grant.settings_evidence()
        self.first_launch.close()
        (self.parent / "runtime").rename(self.parent / "old")
        (self.parent / "runtime").mkdir(mode=0o700)
        with self.assertRaises(ValueError), grant.reopen():
            pass

    def test_relay_rejects_substitutions_and_out_of_order_requests(self):
        grant = self.relay_grant()
        grant.relay_ready()
        for op, path in ((PRIVATE, "/home"), (INSPECT, "/runtime"), (PRIVATE, "/runtime/."),
                         (EXISTS, "/state/model-download-location"), (EXECUTABLE, "/usr/bin/git")):
            with self.assertRaises(ValueError):
                grant.request(op, path)
        with self.assertRaises(ValueError):
            grant.relay_search()
        with self.assertRaises(ValueError):
            grant.settings_digest(b"/state")
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        (self.parent / "home/Desktop").symlink_to(self.state)
        with self.assertRaises(ValueError):
            grant.request(PRIVATE, "/runtime")

    def test_relay_rechecks_settings_and_missing_entries(self):
        grant = self.relay_grant()
        grant.relay_ready()
        grant.request(PRIVATE, "/runtime")
        grant.request(INSPECT, "/runtime")
        for base in ("/home/Desktop", "/home"):
            grant.request(EXECUTABLE, base + "/exec-nil-framework/sdk/nilcompiler")
        (self.state / "model-download-location").symlink_to(self.parent / "absent")
        with self.assertRaises(ValueError):
            grant.request(EXISTS, "/state/model-download-location")
        (self.state / "model-download-location").unlink()
        self.store.write_bytes(INITIAL_STORE)
        with self.assertRaises(ValueError):
            grant.request(EXISTS, "/state/model-download-location")

    def engine_grant(self, scenario="engine"):
        grant = scenario if isinstance(scenario, StateGrant) else self.relay_grant(scenario)
        self.relay_files(grant)
        for _ in range(3):
            with self.assertRaises(ValueError):
                grant.settings_digest(b"/state")
            grant.relay_search()
        self.assertTrue(grant.engine_active)
        self.assertEqual(grant.settings_digest(b"/state"), sha256(b"/state").hexdigest())
        return grant

    def missing_beholdd(self, grant):
        self.assertEqual(grant.request(EXECUTABLE, "/state/vendor/beholdd/bin/beholdd"), (0, ""))
        with patch("os.path.lexists", return_value=False) as check:
            for path in ("/usr/bin/beholdd", "/bin/beholdd"):
                self.assertEqual(grant.request(EXECUTABLE, path), (0, ""))
                check.assert_called_with(path)
        self.assertEqual(grant.request(EXISTS, "/home/.beholdd/config.v2.yaml"), (0, ""))

    def engine_tools(self, scenario="engine"):
        grant = self.engine_grant(scenario)
        self.missing_beholdd(grant)
        self.assertEqual(grant.engine_manifest("/state/vendor/beholdd/manifest.json", 65536),
                         (0, "file.read_regular_bytes: cannot open a no-follow regular file"))
        self.assertEqual(grant.request(EXISTS, "/state/vendor/beholdd/share/config.example.yaml"), (0, ""))
        self.assertEqual(grant.request(EXISTS, "/state/vulkan-workload-selection.json"), (0, ""))
        return grant

    def movie_grant(self, scenario="movie"):
        grant = self.engine_tools(scenario)
        with patch("os.path.isfile", return_value=True), patch("os.access", return_value=True):
            for name in ("git", "gh"):
                self.assertEqual(grant.request(EXECUTABLE, "/usr/bin/" + name), (1, ""))
        for kind in ("image", "audio"):
            self.assertEqual(grant.request(EXISTS, f"/state/{kind}-generation.json"), (0, ""))
        return grant

    def profile_grant(self, scenario="movie"):
        grant = self.movie_grant(scenario)
        with self.assertRaises(ValueError):
            grant.movie_event("net.wait")
        with self.assertRaises(ValueError):
            grant.request(EXISTS, "/state/movie-comfy-binding.json")
        for kind in ("generator", "comfy", "video-endpoint"):
            self.assertEqual(grant.request(EXISTS, f"/state/movie-{kind}-binding.json"), (0, ""))
        root = identity(self.state)
        for child in ("universes", "node-agent"):
            self.assertEqual(grant.request(INSPECT, "/state"), (root, ""))
            for wrong_id, path in ((root, "other"), ("1:2", child), (root, "../" + child)):
                with self.assertRaises(ValueError):
                    grant.catalog(PROBE, "/state", wrong_id, path)
            with self.assertRaises(ValueError):
                grant.request(PROBE, "/state/" + child)
            self.assertEqual(grant.catalog(PROBE, "/state", root, child), "missing")
            grant.movie_event("std_time.now")
            if child == "universes":
                for path in ("desktop-avatar", "features"):
                    self.assertEqual(grant.request(EXISTS, f"/state/{path}.json"), (0, ""))
                self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
        self.assertEqual(grant.request(EXISTS, "/state/local-providers.json"), (0, ""))
        for _ in range(4):
            grant.movie_event("std_time.now")
        with self.assertRaises(ValueError):
            grant.movie_event("net.next_ready")
        return grant

    def test_movie_requires_ordered_absences_and_a_verified_profile(self):
        grant = self.profile_grant()
        grant.movie_event("net.wait")
        grant.movie_event("net.next_ready")
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        for _ in range(6):
            grant.movie_event("std_time.now")
        self.assertEqual(grant.settings_evidence()["published_bytes"], 176)
        with self.assertRaises(ValueError):
            grant.movie_event("net.wait")

    def http_events(self, grant, events):
        for op in events:
            with self.assertRaises(ValueError):
                grant.settings_evidence()
            with self.assertRaises(ValueError):
                grant.movie_event("net.wait" if op != "net.wait" else "net.receive")
            grant.movie_event(op)

    def http_request(self, grant, surface=None, layout=None):
        now = "std_time.now"
        self.http_events(grant, ("net.wait", "net.next_ready", "net.accept", "net.set_blocking",
                                 "net.set_no_delay", now, "net.peer_address", "net.watch", "net.accept",
                                 "net.next_ready", *([now] * 6), "net.wait", "net.next_ready", "net.receive",
                                 "net.received"))
        if surface:
            grant.surface_request(surface, layout)
        self.http_events(grant, (now, "net.next_ready", now))

    def http_response(self, grant):
        now = "std_time.now"
        self.http_events(grant, (now, "net.send_some", now, "net.unwatch", "net.close", *([now] * 5)))

    def health_exchange(self, grant):
        self.http_request(grant)
        self.http_response(grant)

    def index_grant(self, scenario="index"):
        grant = self.profile_grant(scenario)
        self.http_request(grant)
        root = identity(self.state)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", root, "setup.json")
        self.assertEqual(grant.request(INSPECT, "/state"), (root, ""))
        with self.assertRaises(ValueError):
            grant.index_snapshot("index.html", 2097152)
        for guessed, name in (("0:0", "setup.json"), (root, "../setup.json"), (root, "other.json")):
            with self.subTest(guessed=guessed, name=name), self.assertRaises(ValueError):
                grant.catalog(PROBE, "/state", guessed, name)
        self.assertEqual(grant.catalog(PROBE, "/state", root, "setup.json"), "file")
        return grant

    def test_index_snapshot_requires_ordered_single_use_and_preserves_setup_on_restart(self):
        grant = self.index_grant()
        setup = self.state / "setup.json"
        self.assertEqual(setup.read_bytes(), INDEX_SETUP)
        self.assertEqual(stat.S_IMODE(setup.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            grant.movie_event("std_time.now")
        with self.assertRaises(ValueError):
            grant.request("file.read_rooted_snapshot", "/renderer/index.html")
        for name, limit in (("../index.html", 2097152), ("assets/app.js", 2097152),
                            ("index.html", 2048), ("index.html", 2097152.0)):
            with self.subTest(name=name, limit=limit), self.assertRaises(ValueError):
                grant.index_snapshot(name, limit)
        grant.index_snapshot("index.html", 2097152)
        with self.assertRaises(ValueError):
            grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        self.assertEqual(grant.settings_evidence()["published_bytes"], len(MIGRATION_STORE))
        self.first_launch.close()
        with patch("os.write", side_effect=AssertionError("unexpected setup rewrite")), grant.reopen() as second:
            with self.assertRaises(ValueError):
                second.prepare_index(INDEX_SETUP + b" ")
            second.prepare_index(INDEX_SETUP)
            self.assertEqual(setup.read_bytes(), INDEX_SETUP)
            with self.assertRaises(ValueError):
                second.index_snapshot("index.html", 2097152)

    def test_asset_selected_once_and_pinned_across_profile_restart(self):
        name = "assets/main-abcdefgh.js"
        grant = self.index_grant("asset")
        for wrong in ("index.html", "assets/other-abcdefgh.js", "assets/../" + name, "/" + name):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                grant.index_snapshot(wrong, 2097152)
        grant.index_snapshot(name, 2097152)
        with self.assertRaises(ValueError):
            grant.index_snapshot(name, 2097152)
        self.http_response(grant)
        self.assertEqual(grant.settings_evidence()["published_bytes"], len(MIGRATION_STORE))
        self.first_launch.close()
        with grant.reopen() as restarted:
            with self.assertRaises(ValueError):
                restarted.prepare_index(INDEX_SETUP, asset="assets/other-abcdefgh.js")
            restarted.prepare_index(INDEX_SETUP, asset=name)

    def test_fresh_live_session_refuses_a_profile_appearing_under_lock(self):
        grant = self.index_grant("live")
        user = self.state / "user.json"
        for kind in ("file", "link", "directory"):
            if kind == "file":
                user.write_text("{}")
            elif kind == "link":
                user.symlink_to("missing")
            else:
                user.mkdir()
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "unexpected user profile"):
                grant.index_snapshot("index.html", 2097152)
            if kind == "directory":
                user.rmdir()
            else:
                user.unlink()
        grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        for name in (*SESSION, "assets/font-abcdefgh.ttf"):
            self.http_request(grant)
            grant.index_snapshot(name, 2097152)
            self.http_response(grant)
        user.write_text("{}")
        with self.assertRaisesRegex(ValueError, "unexpected user profile"):
            grant.settings_evidence()

    def test_live_surface_reads_require_order_lock_and_absence(self):
        self.lambda_desktop = True
        grant = self.index_grant("live")
        with self.assertRaises(ValueError):
            grant.surface_request("surface:get")
        grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        for channel, name, asset in (("surface:get", "desktop-surface.json", SESSION[1]),
                                     ("surface:open-layout", "lambda-layout.json", SESSION[0])):
            path = "/state/" + name
            with self.assertRaises(ValueError):
                grant.surface_request(channel)
            self.http_request(grant, channel)
            with self.assertRaises(ValueError):
                grant.index_snapshot(asset, 2097152)
            with self.assertRaises(ValueError):
                grant.request(EXISTS, path)
            with self.assertRaises(ValueError):
                grant.settings_lock_held(self.settings_token + 1)
            self.assertEqual(grant.settings_lock_held(self.settings_token), (1, ""))
            with self.assertRaises(ValueError):
                grant.settings_lock_held(self.settings_token)
            with self.assertRaises(ValueError):
                grant.request(EXISTS, "/state/user.json")
            (self.state / name).symlink_to("missing")
            with self.assertRaises(ValueError):
                grant.request(EXISTS, path)
            (self.state / name).unlink()
            self.assertEqual(grant.request(EXISTS, path), (0, ""))
            with self.assertRaises(ValueError):
                grant.request(EXISTS, path)
            self.http_response(grant)
            self.http_request(grant)
            grant.index_snapshot(asset, 2097152)
            self.http_response(grant)
        self.http_request(grant)
        grant.index_snapshot("assets/font-abcdefgh.ttf", 2097152)
        self.http_response(grant)
        self.assertEqual(grant.settings_evidence()["published_bytes"], len(MIGRATION_STORE))
        for name in ("desktop-surface.json", "lambda-layout.json"):
            entry = self.state / name
            entry.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, name):
                grant.settings_evidence()
            entry.unlink()

    def test_lambda_requires_fresh_profile_and_get_before_layout(self):
        with TemporaryDirectory() as tmp, StateGrant(Path(tmp), "live") as grant, self.assertRaises(ValueError):
            grant.prepare_index(INDEX_SETUP, session=SESSION, lambda_desktop=True)
        self.lambda_desktop = True
        grant = self.index_grant("live")
        grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        with self.assertRaisesRegex(ValueError, "unexpected live surface request"):
            self.http_request(grant, "surface:open-layout")
        grant.surface_request("surface:get")
        for name in ("surface:get", "surface:open-layout", "surface:commit-layout"):
            with self.assertRaises(ValueError):
                grant.surface_request(name)

    def begin_layout(self, data=None):
        self.lambda_desktop = self.lambda_layout = True
        grant = self.index_grant("live")
        grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        for channel, path in (("surface:get", "desktop-surface.json"), ("surface:open-layout", "lambda-layout.json")):
            self.http_request(grant, channel)
            grant.settings_lock_held(self.settings_token)
            grant.request(EXISTS, "/state/" + path)
            self.http_response(grant)
        return self.commit_request(grant, data or b'{"antimatter.lambda.views":"' + b"x" * 1800 + b'"}')

    def commit_request(self, grant, data):
        self.http_request(grant, "surface:commit-layout", data)
        grant.settings_lock_held(self.settings_token)
        ref = b"v1." + sha256(data).hexdigest().encode()
        source = b"default/" + ref
        name = "layout-" + sha256(source).hexdigest() + ".json"
        root = identity(self.state / SETTINGS)
        with self.assertRaises(ValueError):
            grant.settings_digest(data[:-1])
        self.assertEqual(grant.settings_digest(data), ref[3:].decode())
        self.assertEqual(grant.settings_digest(source), name[7:-5])
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, SETTINGS_PATH, "wrong", name)
        self.assertEqual(grant.catalog(PROBE, SETTINGS_PATH, root, name), "missing")
        return grant, data, ref, name, root

    def prepare_commit(self, request, prior=MIGRATION_STORE):
        grant, data, ref, name, root = request
        path = self.state / SETTINGS / name
        for target, claimed, child, blob in ((SETTINGS_PATH, root, name, b"wrong"),
                                             (SETTINGS_PATH, "1:2", name, data),
                                             ("/state", root, name, data),
                                             (SETTINGS_PATH, root, "../" + name, data)):
            with self.assertRaises(ValueError):
                grant.create_layout(target, claimed, child, blob)
        self.assertFalse(path.exists())
        self.assertEqual(grant.create_layout(SETTINGS_PATH, root, name, data), (1, ""))
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            grant.create_layout(SETTINGS_PATH, root, name, data)
        with self.assertRaises(ValueError):
            grant.layout_evidence()
        grant.settings_lock_held(self.settings_token)
        fields = (b"co.antimatter.next", b"co.antimatter.next.settings", b"default", b"layout",
                  b"preference", b"1" if prior == MIGRATION_STORE else b"2", b"text", ref)
        body = b"ADKS1\x02" + MIGRATION_BODY[6:] + b"".join(len(f).to_bytes(2, "little") + f for f in fields)
        store = body + sha256(body).hexdigest().encode()
        grant.settings_digest(body)
        grant.settings_digest(store)
        self.assertEqual(grant.request(PRIVATE, SETTINGS_PATH), (1, ""))
        self.assertEqual(grant.private_settings(STORE_PATH), (1, ""))
        self.assertEqual(grant.read_settings(STORE_PATH, 262144), prior)
        grant.settings_digest(prior)
        for wrong, replace in ((store, False), (prior, True), (store[:-1], True)):
            with self.assertRaises(ValueError):
                grant.write_settings(STORE_PATH, wrong, replace)
        return store, path

    def publish_layout(self, initial=None):
        request = self.begin_layout(initial)
        grant, data, ref, _, _ = request
        store, path = self.prepare_commit(request)
        self.assertEqual(grant.write_settings(STORE_PATH, store, True), (1, ""))
        self.assertEqual(grant.layout_evidence()["sha256"], ref[3:].decode())
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, store, True)
        self.http_response(grant)
        for asset in (*SESSION, "assets/font-abcdefgh.ttf"):
            self.http_request(grant)
            grant.index_snapshot(asset, 2097152)
            self.http_response(grant)
        self.assertEqual(grant.settings_evidence()["published_sha256"], sha256(store).hexdigest())
        self.assertEqual((self.state / SETTINGS / "settings.bin").read_bytes(), store)
        self.first_launch.close()
        return grant, path, data

    @staticmethod
    def desk(name="Desk", active="desk-1", version=1):
        model = dict(version=version, views=[dict(id="desk-1", name=name, lattice={"name": "Desk"},
                                                 updatedAt=12345)], activeId=active)
        encoded = json.dumps(model, separators=(",", ":"))
        return json.dumps({"antimatter.lambda.views": encoded}, separators=(",", ":")).encode()

    def test_edit_only_renames_the_active_outer_view(self):
        self.assertEqual(_desk_edits(self.desk()), (self.desk("Plan"), self.desk("Old!")))
        for invalid in (self.desk("Other"), self.desk(active="elsewhere"), self.desk(version=True),
                        self.desk().replace(b'"{', b'"{ '), self.desk()[:-1] + b',"extra":0}', b"[]", b"{}"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                _desk_edits(invalid)

    def start_live_restart(self, grant, full=False):
        with self.assertRaises(ValueError):
            grant.prepare_index(self.index_setup, session=SESSION, fresh_profile=True, lambda_desktop=True,
                                lambda_layout=True)
        members = (*SESSION, "assets/font-abcdefgh.ttf") if full else SESSION[:1]
        grant.prepare_index(self.index_setup, session=members, fresh_profile=True, lambda_desktop=True,
                            lambda_layout=True)
        self.settings_token = self.lock_existing_settings(grant)
        prior = (self.state / SETTINGS / "settings.bin").read_bytes()
        grant.private_settings(STORE_PATH)
        self.assertEqual(grant.read_settings(STORE_PATH, 262144), prior)
        grant.settings_digest(prior[:-64])
        grant.settings_digest(prior)
        for _ in range(5):
            grant.settings_lock_held(self.settings_token)
        self.index_grant(grant)
        grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        for member in members:
            self.http_request(grant)
            grant.index_snapshot(member, 2097152)
            self.http_response(grant)
        return prior

    def restore_desk(self, grant, path, data):
        self.http_request(grant, "surface:get")
        grant.settings_lock_held(self.settings_token)
        grant.request(EXISTS, "/state/desktop-surface.json")
        self.http_response(grant)
        self.http_request(grant, "surface:open-layout")
        grant.settings_lock_held(self.settings_token)
        source = b"default/v1." + sha256(data).hexdigest().encode()
        grant.settings_digest(source)
        args = (SETTINGS_PATH, identity(path.parent), path.name, 921600)
        self.assertEqual(grant.read_layout(*args)[0], data)
        self.http_response(grant)
        return source, args

    def prepare_edit(self):
        first, path, data = self.publish_layout(self.desk())
        self.middle = self.enterContext(ExitStack())
        grant = self.middle.enter_context(first.reopen(edit=True))
        prior = self.start_live_restart(grant)
        source, args = self.restore_desk(grant, path, data)
        store, new = self.prepare_commit(self.commit_request(grant, self.desk("Plan")), prior)
        with self.assertRaises(ValueError):
            grant.open_removal(*args)
        return grant, store, path, new, source, args

    def open_obsolete(self):
        grant, store, path, new, source, args = self.prepare_edit()
        self.assertEqual(grant.write_settings(STORE_PATH, store, True), (1, ""))
        grant.settings_digest(source)
        for wrong in (("other", *args[1:]), (args[0], "bad", *args[2:]),
                      (*args[:2], new.name, args[-1]), (*args[:3], 921601)):
            with self.assertRaises(ValueError):
                grant.open_removal(*wrong)
        token = grant.open_removal(*args)
        with self.assertRaises(ValueError):
            grant.open_removal(*args)
        with self.assertRaises(ValueError):
            grant.unlink_layout(token + 1)
        return grant, token, path, new, store

    def test_one_edit_one_cleanup_and_a_read_only_conflict(self):
        grant, token, old, new, store = self.open_obsolete()
        self.assertEqual(grant.unlink_layout(token), SETTINGS_PATH + "/" + old.name)
        self.assertFalse(old.exists())
        with self.assertRaises(ValueError):
            grant.unlink_layout(token)
        self.http_response(grant)
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        self.http_request(grant, "surface:commit-layout", self.desk("Old!"))
        grant.settings_lock_held(self.settings_token)
        with self.assertRaises(ValueError):
            grant.settings_digest(self.desk("Old!"))
        with self.assertRaises(ValueError):
            grant.write_settings(STORE_PATH, store, True)
        self.http_response(grant)
        self.assertEqual(grant.settings_evidence()["published_sha256"], sha256(store).hexdigest())
        self.assertEqual(grant.layout_evidence()["version"], 2)
        self.assertEqual(list(new.parent.glob("layout-*")), [new])
        self.middle.close()
        with self.assertRaises(ValueError):
            grant.reopen(edit=True)
        with grant.reopen() as final:
            final.prepare_index(INDEX_SETUP, session=[*SESSION, "assets/font-abcdefgh.ttf"],
                                fresh_profile=True, lambda_desktop=True, lambda_layout=True)
            self.assertEqual(final.restored_layout, self.desk("Plan"))
            self.assertIsNone(final.edit_layouts)
        with self.assertRaises(ValueError):
            grant.reopen()

    def begin_preferences(self):
        self.index_setup = SETUP_SEED
        first, self.desk_path, _ = self.publish_layout(self.desk())
        self.middle = self.enterContext(ExitStack())
        grant = self.middle.enter_context(first.reopen(completion=True))
        self.assertEqual(grant.setup_phase, "save")
        self.start_live_restart(grant)
        self.http_request(grant, "user:set")
        self.assertEqual(grant.request(EXISTS, "/state/user.json"), (0, ""))
        grant.movie_event("std_time.now")
        grant.preference_time(1700000000001)
        return grant

    def read_preference(self, grant, channel, expected):
        self.http_request(grant, channel)
        name = channel.split(":")[0] + ".json"
        path = "/state/" + name
        self.assertEqual(grant.request(EXISTS, path), (1, ""))
        self.assertEqual(grant.request("file.is_private_regular_file", path), (1, ""))
        stamp = (self.state / name).stat().st_mtime_ns // 1_000_000
        self.assertEqual(grant.preference_snapshot(name, 32768), (expected, stamp, ""))

    def begin_completion(self, grant=None):
        if grant is None:
            grant = self.begin_preferences()
        self.assertEqual(grant.write_preference("/state/user.json", SAVED_USER, True), (1, ""))
        self.assertEqual(grant.preference_response("user:set"), b'{"ok":true,"result":' + SAVED_USER + b'}')
        self.http_response(grant)
        self.read_preference(grant, "setup:complete", SETUP_SEED)
        grant.movie_event("std_time.now")
        grant.preference_time(1700000000002)
        root = identity(self.state)
        self.assertEqual(grant.request(INSPECT, "/state"), (root, ""))
        self.assertEqual(grant.catalog(PROBE, "/state", root, "setup.json"), "file")
        grant.check_setup_target("/state", root, "setup.json", 32768)
        seed, modified, revision = grant.preference_snapshot("setup.json", 32768, versioned=True)
        self.assertEqual(seed, SETUP_SEED)
        self.assertEqual(modified, (self.state / "setup.json").stat().st_mtime_ns // 1_000_000)
        self.assertRegex(revision, "^[0-9a-f]{64}$")
        return grant, (sha256(seed).hexdigest(), revision)

    def finish_completion(self):
        grant = self.begin_preferences()
        with patch("os.write", wraps=os.write) as writes:
            grant, previous = self.begin_completion(grant)
            revision = grant.replace_setup(SAVED_SETUP, previous)
        self.assertEqual([call.args[1] for call in writes.call_args_list], [SAVED_USER, SAVED_SETUP])
        self.assertRegex(revision, "^[0-9a-f]{64}$")
        self.assertNotEqual(revision, previous[1])
        self.assertEqual(grant.preference_response("setup:complete"),
                         b'{"ok":true,"result":' + SAVED_SETUP[:-1] + b'}')
        with self.assertRaises(ValueError):
            grant.replace_setup(SAVED_SETUP, previous)
        self.http_response(grant)
        self.assertEqual(grant.layout_evidence()["version"], 1)
        self.settings = grant.settings_evidence()
        self.preferences = grant.preferences_evidence()
        self.middle.close()
        self.assertFalse(grant.settings_locked)
        return grant

    def test_completion_preserves_desk_and_reads_both_private_files_without_rewriting(self):
        grant = self.finish_completion()
        records = (("user", SAVED_USER), ("setup", SAVED_SETUP))
        for key, body in records:
            path = self.state / (key + ".json")
            info = path.stat()
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual(self.preferences[key], dict(bytes=len(body), mode=0o600, value=json.loads(body),
                             sha256=sha256(body).hexdigest(), modified_ms=info.st_mtime_ns // 1_000_000))
        self.assertFalse(list(self.state.glob(".setup-*")))
        with patch("os.write", side_effect=AssertionError("unexpected restart write")):
            with grant.reopen() as reader:
                self.assertEqual(reader.setup_phase, "read")
                self.start_live_restart(reader)
                with self.assertRaises(ValueError):
                    reader.write_preference("/state/user.json", SAVED_USER, True)
                with self.assertRaises(ValueError):
                    reader.preference_snapshot("setup.json", 32768, versioned=True)
                for name, limit in (("../user.json", 32768), ("setup.json", 32769), ("user.json", 32768.0)):
                    with self.assertRaises(ValueError):
                        reader.preference_snapshot(name, limit)
                for key, body in records:
                    channel = key + ":get"
                    self.read_preference(reader, channel, body)
                    reply = reader.preference_response(channel)
                    self.assertEqual(reply, b'{"ok":true,"result":' + body.removesuffix(b"\n") + b'}')
                    reader.readback[channel] = reply
                    self.http_response(reader)
                self.assertEqual(reader.settings_evidence(), self.settings)
                self.assertEqual(reader.preferences_evidence(), self.preferences)
            with reader.reopen() as final:
                self.assertEqual(final.setup_phase, "complete")
                self.assertEqual(final.readback, reader.readback)
                self.start_live_restart(final, full=True)
                self.restore_desk(final, self.desk_path, self.desk())
                self.assertEqual(final.settings_evidence(), self.settings)
                self.assertEqual(final.preferences_evidence(), self.preferences)
            with self.assertRaises(ValueError):
                final.reopen()

    history_file = "/state/conversations.json"
    history_body = (b'{"activeThreadId":"desk-1","drafts":{},"pinned":[],"revision":1,"threads":['
                    b'{"createdAt":1700000000000,"id":"desk-1","messages":[],"pinnedAt":1700000000001,'
                    b'"revision":1,"title":"A2E notebook"}],"version":1}')

    def prepare_history(self):
        self.conversation_restart = True
        with self.finish_completion().reopen() as reader:
            self.start_live_restart(reader)
            for channel, body in (("user:get", SAVED_USER), ("setup:get", SAVED_SETUP)):
                self.read_preference(reader, channel, body)
                reader.readback[channel] = reader.preference_response(channel)
                self.http_response(reader)
            reader.settings_evidence()
        return reader.reopen()

    def begin_history(self, saver):
        self.assertEqual(saver.setup_phase, "history_save")
        self.start_live_restart(saver)
        self.http_request(saver, "conversations:load")
        self.assertEqual(saver.request(EXISTS, self.history_file), (0, ""))
        self.assertEqual(json.loads(saver.history_response("conversations:load"))["result"],
                         dict(activeThreadId=None, drafts={}, pinned=[], revision=0, threads=[], version=1))
        self.http_response(saver)
        self.http_request(saver, "conversations:save")
        for _ in range(2):
            self.assertEqual(saver.request(EXISTS, self.history_file), (0, ""))

    def save_history(self):
        with self.prepare_history() as saver:
            self.begin_history(saver)
            path, body = self.history_file, self.history_body
            for target, data, replace in ((path, body, True), (path, body, 0), (path, body + b" ", False),
                                           (path, body.replace(b"desk-1", b"desk-2"), False),
                                           (path, body.replace(b"pinnedAt", b"pinnedOn"), False),
                                           (path, body * 4, False), ("/state/user.json", body, False)):
                with self.assertRaises(ValueError):
                    saver.write_history(target, data, replace)
            self.assertFalse((self.state / "conversations.json").exists())
            self.assertEqual(saver.write_history(path, body, False), (1, ""))
            with self.assertRaises(ValueError):
                saver.write_history(path, body, False)
            self.assertEqual(saver.history_response("conversations:save"), b'{"ok":true,"result":' + body + b'}')
            self.http_response(saver)
            self.assertEqual(saver.settings_evidence(), self.settings)
            self.history = saver.history_evidence()
            record = self.state / "conversations.json"
            self.assertEqual(record.read_bytes(), body)
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)
            self.assertEqual(self.history, dict(value=json.loads(body), mode=0o600, bytes=205,
                             modified_ms=record.stat().st_mtime_ns // 1_000_000, sha256=sha256(body).hexdigest()))
        return saver.reopen()

    def read_history(self, reader, *, after_fallback=False):
        self.assertEqual(reader.setup_phase, "history_fallback_read" if after_fallback else "history_read")
        self.start_live_restart(reader)
        path = self.history_file
        self.http_request(reader, "conversations:load")
        self.assertEqual(reader.request(EXISTS, path), (1, ""))
        self.assertEqual(reader.request("file.is_private_regular_file", path), (1, ""))
        for target, size in ((path, 768), (path, 32505856.0), ("/state/setup.json", 32505856)):
            with self.assertRaises(ValueError):
                reader.read_history(target, size)
        self.assertEqual(reader.read_history(path, 32505856), self.history_body)
        reply = reader.history_response("conversations:load")
        self.assertEqual(reply, b'{"ok":true,"result":' + self.history_body + b'}')
        self.http_response(reader)
        self.assertEqual(reader.settings_evidence(), self.settings)
        self.assertEqual(reader.history_evidence(), self.history)
        return reply

    def test_history_publishes_once_then_reads_the_same_private_generation_on_reopen(self):
        reader = self.save_history()
        with patch("os.write", side_effect=AssertionError("unexpected rewrite")):
            with reader:
                reader.readback["conversations:load"] = self.read_history(reader)
            with reader.reopen() as final:
                self.start_live_restart(final, full=True)
                self.restore_desk(final, self.desk_path, self.desk())
                self.assertEqual(final.settings_evidence(), self.settings)
                self.assertEqual(final.preferences_evidence(), self.preferences)
                self.assertEqual(final.history_evidence(), self.history)
            with self.assertRaises(ValueError):
                final.reopen()

    edited_body = (b'{"activeThreadId":"desk-1","drafts":{},"pinned":[],"revision":2,"threads":['
                   b'{"createdAt":1700000000000,"id":"desk-1","messages":[{"content":"Keep this note after restart.",'
                   b'"id":"note-1","role":"user"}],"pinnedAt":1700000000001,"revision":2,"title":"A2E notebook"}],'
                   b'"version":1}')

    def begin_history_edit(self, editor, *, stale=False):
        path = self.history_file
        self.http_request(editor, "conversations:save")
        for _ in range(2):
            self.assertEqual(editor.request(EXISTS, path), (1, ""))
        self.assertEqual(editor.request("file.is_private_regular_file", path), (1, ""))
        self.assertEqual(editor.read_history(path, 32505856), self.edited_body if stale else self.history_body)

    def test_history_edit_reads_both_revisions_and_keeps_one_file_after_a_stale_save(self):
        self.check_edited_history(checkpoint=False)

    def test_renderer_checkpoint_requires_an_extra_read_and_forbids_publication(self):
        self.check_edited_history(checkpoint=True)

    def test_history_draft_advances_only_the_store_then_restores_without_a_second_write(self):
        self.check_edited_history(checkpoint=True, draft=True)

    def test_history_clear_replays_the_receipt_then_restores_the_note_without_a_draft(self):
        self.check_edited_history(checkpoint=True, draft=True, clear=True)

    def test_history_stale_reproduces_the_draft_returning_after_a_clear(self):
        self.check_edited_history(checkpoint=True, draft=True, clear=True, stale=True)

    def test_history_replay_preserves_the_exact_clear_through_readback_and_checkpoint(self):
        self.check_edited_history(checkpoint=True, draft=True, clear=True, preserve=True)

    def test_message_bookmark_survives_both_delayed_saves_readback_and_checkpoint(self):
        self.check_edited_history(checkpoint=True, draft=True, bookmark=True)

    def test_removal_survives_both_pinned_replays_load_and_restored_webview(self):
        self.check_edited_history(checkpoint=True, draft=True, bookmark=True, remove=True)

    def test_only_an_edit_based_on_the_recovered_newer_draft_advances_the_store(self):
        self.check_edited_history(checkpoint=True, draft=True, revisions=True)

    def test_multiline_draft_survives_a_fresh_save_both_loads_and_the_read_only_checkpoint(self):
        self.check_edited_history(checkpoint=True, draft=True, multiline=True)

    def test_rename_changes_both_revisions_and_survives_read_only_restart(self):
        self.check_edited_history(checkpoint=True, draft=True, multiline=True, rename=True)

    def test_old_checkpoint_after_rename_reads_current_title_without_another_publication(self):
        self.check_edited_history(checkpoint=True, draft=True, multiline=True, rename=True, stale_rename=True)

    def test_stale_selection_keeps_the_published_pair_and_file_identity_on_all_reopens(self):
        self.check_edited_history(checkpoint=True, draft=True, multiline=True, rename=True,
                                  stale_rename=True, stale_selection=True)

    def test_empty_selection_survives_all_replays_readback_and_checkpoint(self):
        self.check_edited_history(checkpoint=True, draft=True, multiline=True, rename=True,
                                  stale_rename=True, stale_selection=True, empty_selection=True)

    def test_fallback_allows_only_the_first_live_row_on_the_checkpoint_then_reads_it_back(self):
        self.check_edited_history(checkpoint=True, draft=True, multiline=True, rename=True,
                                  stale_rename=True, stale_selection=True, selection_fallback=True)

    def test_switch_changes_only_the_selected_id_and_survives_the_old_checkpoint(self):
        self.check_edited_history(checkpoint=True, draft=True, multiline=True, rename=True,
                                  stale_rename=True, stale_selection=True, selection_switch=True)

    def test_switch_cannot_be_mixed_with_empty_fallback_or_non_live_profiles(self):
        for flags in (dict(empty_selection=True), dict(selection_fallback=True), dict(clear_draft=True)):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", selection_switch=True, **flags)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "startup", selection_switch=True)
        for flag in (1, 0, None):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", selection_switch=flag)

    def test_selection_fallback_cannot_be_mixed_with_empty_or_non_live_profiles(self):
        for flags in (dict(empty_selection=True), dict(clear_draft=True), dict(message_bookmark=True)):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", selection_fallback=True, **flags)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "startup", selection_fallback=True)
        for flag in (0, 1, None):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", selection_fallback=flag)

    def test_empty_selection_implies_the_live_selection_sequence(self):
        grant = StateGrant(self.parent, "live", empty_selection=True)
        self.assertTrue(grant.empty_selection and grant.stale_selection and grant.stale_rename)
        for flag in (0, 1, None, "true"):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", empty_selection=flag)
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", empty_selection=True, stale_selection=flag)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "startup", empty_selection=True)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "live", empty_selection=True, clear_draft=True)

    def test_stale_selection_scope_requires_a_live_rename_and_boolean_flags(self):
        grant = StateGrant(self.parent, "live", stale_selection=True)
        self.assertTrue(grant.stale_rename and grant.thread_rename and grant.multiline_draft)
        for flag in (0, 1, "true", None):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", stale_selection=flag)
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", stale_selection=True, stale_rename=flag)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "startup", stale_selection=True)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "live", stale_selection=True, message_bookmark=True)

    def test_stale_rename_scope_requires_boolean_flags_and_a_live_rename(self):
        grant = StateGrant(self.parent, "live", stale_rename=True)
        self.assertTrue(grant.thread_rename and grant.multiline_draft and grant.draft_revisions)
        for flag in (1, 0, None, ""):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", stale_rename=flag)
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", stale_rename=True, thread_rename=flag)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "startup", stale_rename=True)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "live", stale_rename=True, message_bookmark=True)

    def test_rename_requires_a_live_scope_and_boolean_flags(self):
        grant = StateGrant(self.parent, "live", thread_rename=True)
        self.assertTrue(grant.multiline_draft and grant.draft_revisions)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "startup", thread_rename=True)
        for flag in (1, 0, None, ""):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", thread_rename=flag)
        for other in ("message_bookmark", "clear_draft", "preserve_clear", "stale_draft"):
            with self.assertRaises(ValueError):
                StateGrant(self.parent, "live", thread_rename=True, **{other: True})

    def test_multiline_draft_requires_a_live_scope_and_boolean_flags(self):
        grant = StateGrant(self.parent, "live", multiline_draft=True)
        self.assertTrue(grant.draft_revisions and grant.conversation_draft)
        with self.assertRaisesRegex(ValueError, "live desktop"):
            StateGrant(self.parent, "startup", multiline_draft=True)
        for flag in (0, 1, None, "true"):
            for kwargs in (dict(multiline_draft=flag), dict(multiline_draft=True, draft_revisions=flag)):
                with self.subTest(flags=kwargs), self.assertRaises(ValueError):
                    StateGrant(self.parent, "live", **kwargs)

    def test_draft_revisions_are_separate_from_clear_and_bookmark_profiles(self):
        for flags in (dict(clear_draft=True), dict(stale_draft=True), dict(preserve_clear=True),
                      dict(message_bookmark=True), dict(message_bookmark=True, remove_bookmark=True)):
            for profile in (dict(draft_revisions=True), dict(multiline_draft=True)):
                with self.subTest(flags=flags, profile=profile), self.assertRaisesRegex(ValueError, "draft revisions"):
                    StateGrant(self.parent, "live", **profile, **flags)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "live", draft_revisions=1)

    def test_removal_needs_a_bookmark_and_a_boolean_flag(self):
        for flags in (dict(remove_bookmark=True), dict(message_bookmark=True, remove_bookmark=1)):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "bookmark removal"):
                StateGrant(self.parent, "live", **flags)

    def test_message_bookmark_excludes_draft_clear_variants(self):
        for flags in (dict(clear_draft=True), dict(stale_draft=True), dict(preserve_clear=True)):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "invalid bookmark"):
                StateGrant(self.parent, "live", message_bookmark=True, **flags)
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "live", message_bookmark=1)

    def finish_history_edit(self):
        self.conversation_edit = True
        path = self.state / "conversations.json"
        channel = "conversations:save"
        with self.save_history() as editor:
            self.assertEqual(editor.setup_phase, "history_edit")
            self.start_live_restart(editor)
            original = path.stat()
            with self.assertRaises(ValueError):
                editor.write_history(self.history_file, self.edited_body, True)
            self.begin_history_edit(editor)
            stale = self.edited_body.replace(b"Keep this note after restart.", b"Replace this with a stale note.")
            for target, body, replace in ((self.history_file, self.edited_body, False),
                                          (self.history_file, self.edited_body, 1),
                                          (self.history_file, self.history_body, True),
                                          (self.history_file, stale, True),
                                          ("/state/user.json", self.edited_body, True)):
                with self.assertRaises(ValueError):
                    editor.write_history(target, body, replace)
            with self.assertRaises(ValueError):
                editor.history_response(channel)
            self.assertEqual(path.read_bytes(), self.history_body)
            self.assertEqual(editor.write_history(self.history_file, self.edited_body, True), (1, ""))
            expected = b'{"ok":true,"result":' + self.edited_body + b'}'
            self.assertEqual(editor.history_response(channel), expected)
            self.http_response(editor)
            self.assertEqual(path.read_bytes(), self.edited_body)
            saved = path.stat()
            self.assertFalse(os.path.samestat(saved, original))
            with self.assertRaises(ValueError):
                editor.settings_evidence()
            with patch("os.write", side_effect=AssertionError("unexpected stale write")):
                self.begin_history_edit(editor, stale=True)
                for body in (self.edited_body, stale):
                    with self.assertRaises(ValueError):
                        editor.write_history(self.history_file, body, True)
                self.assertEqual(editor.history_response(channel), expected)
                self.http_response(editor)
                self.assertEqual(editor.settings_evidence(), self.settings)
                self.assertEqual(editor.preferences_evidence(), self.preferences)
                self.history = editor.history_evidence()
                self.assertEqual(self.history, dict(value=json.loads(self.edited_body), bytes=276, mode=0o600,
                                 sha256=sha256(self.edited_body).hexdigest(), modified_ms=saved.st_mtime_ns // 1000000))
        self.history_body = self.edited_body
        return editor, saved

    draft_body = (b'{"activeThreadId":"desk-1","drafts":{"desk-1":{"attachments":[],"text":"Keep this draft."}},'
                  b'"pinned":[],"revision":3,"threads":[{"createdAt":1700000000000,"id":"desk-1",'
                  b'"messages":[{"content":"Keep this note after restart.","id":"note-1","role":"user"}],'
                  b'"pinnedAt":1700000000001,"revision":2,"title":"A2E notebook"}],"version":1}')
    draft_receipt = (b'{"ok":true,"result":{"revision":3,"threads":['
                     b'{"id":"desk-1","revision":2,"title":"A2E notebook"}]}}')

    stale_body = draft_body.replace(b'"revision":3', b'"revision":5', 1)
    stale_receipt = draft_receipt.replace(b'"revision":3', b'"revision":5', 1)

    newer_body = draft_body.replace(b'"revision":3', b'"revision":4', 1).replace(
        b"Keep this draft.", b"This is a newer unsent message.")
    fresh_body = stale_body.replace(b"Keep this draft.", b"Fresh edit after restart.")
    # Native NILData uses a lowercase Unicode escape for LF and preserves
    # the literal path separator before the n in "notes".
    multiline_text = (r'Café 東京 📝\u000aSave \"cafe' + '\u0301' + r'\" in C:\\notes').encode()
    multiline_body = stale_body.replace(b"Keep this draft.", multiline_text)

    renamed_body = multiline_body.replace(b"A2E notebook", "Café 東京 📝".encode()).replace(
        b'"revision":5', b'"revision":6').replace(b'"revision":2', b'"revision":3')
    renamed_receipt = ('{"ok":true,"result":{"revision":6,"threads":['
                       '{"id":"desk-1","revision":3,"title":"Café 東京 📝"}]}}').encode()

    selected_body = renamed_body.replace(b'"activeThreadId":"desk-1"', b'"activeThreadId":"desk-2"').replace(
        b'"revision":6,"threads":[', b'"revision":7,"threads":[{"createdAt":1700000000002,"id":"desk-2",'
        b'"messages":[{"content":"A second note.","id":"note-2","role":"user"}],'
        b'"revision":1,"title":"Second notebook"},')
    null_selection = selected_body.replace(b'"activeThreadId":"desk-2"', b'"activeThreadId":null')
    applied_selection = selected_body.replace(b'"revision":7', b'"revision":8')
    switched_body = applied_selection.replace(b'"activeThreadId":"desk-2"', b'"activeThreadId":"desk-1"')
    empty_selected_body = selected_body.replace(b'{"content":"A second note.","id":"note-2","role":"user"}', b'')
    selected_receipt = renamed_receipt.replace(
        b'"revision":6,"threads":[', b'"revision":7,"threads":[{"id":"desk-2","revision":1,"title":"Second notebook"},')

    def wrong_multiline_bodies(self):
        body = self.multiline_body
        return (self.fresh_body, body.replace(rb"\u000a", rb"\n"), body.replace(rb"\u000a", rb"\u000A"),
                body.replace(rb"\u000a", b"\n"), body.replace(rb"\\notes", rb"\notes"),
                body.replace("cafe\u0301".encode(), "café".encode()),
                body.replace("é".encode(), rb"\u00e9"), body.replace("📝".encode(), b"\xf0\x9f\x93"))

    def publish_history_draft(self, editor, prior, *, stale=False, pin=False, fresh=False, rename=False, select=False,
                              switch=False):
        path = self.state / "conversations.json"
        target = self.history_file
        body = self.stale_body if stale else self.draft_body
        receipt = self.stale_receipt if stale else self.draft_receipt
        previous = self.clear_body if stale else self.edited_body
        wrong_generation = self.draft_body if stale else self.stale_body
        if pin:
            previous, body, receipt = self.draft_body, self.bookmark_body, self.clear_receipt
        if fresh:
            previous, body, receipt = self.newer_body, self.fresh_body, self.stale_receipt
            if self.multiline_draft:
                body = self.multiline_body
                self.assertEqual(sha256(body).hexdigest(),
                                 "98e6109f1559f14e313a2068015061beb1a5069f95188fae1d944a04612f65df")
        if rename:
            previous, body, receipt = self.multiline_body, self.renamed_body, self.renamed_receipt
            self.assertEqual(sha256(body).hexdigest(), "e9c3eb5e0f6916e754e75386728cfd66cd69c4c338d155a5eaaf7a2755451e6b")
        if select:
            previous, body, receipt = self.renamed_body, self.selection_body, self.selected_receipt
            digest = ("d71672cff8eebddad7437e53a7a3a1b5bd24b3951d47c1a4805a5a5929d96712" if self.selection_fallback else
                      "5ab82f1ed973ba9971ab275d8f1d22a01c6a3fb08481fec983fd8e1fe4f66757" if self.empty_selection else
                      "5c7f284a27f7a70585eccf95cf873b8de2e9bea9ac6cda62e75516c3f58bf44c")
            self.assertEqual(sha256(body).hexdigest(), digest)
        if switch:
            previous, body = self.selected_body, self.switched_body
            receipt = self.selected_receipt.replace(b'"revision":7', b'"revision":8')
            self.assertEqual(sha256(body).hexdigest(), "34f6038cf53dd4e85187a125c0c6ad5e09c39c3c8cf02599a54ad32b2fc1b3f7")
        self.assertEqual(self.history_body, previous)
        save, load = "conversations:save", "conversations:load"
        with editor.reopen() as writer:
            self.assertEqual(writer.setup_phase, "history_switch" if switch else
                             "history_select" if select else "history_rename" if rename else
                             "history_fresh" if fresh else
                             "history_bookmark" if pin else
                             "history_stale" if stale else "history_draft")
            self.assertEqual(writer.history_revision, json.loads(body)["revision"])
            self.assertFalse(writer.checkpoint)
            self.assertTrue(writer.recovery_pending)
            self.start_live_restart(writer)
            with self.assertRaises(ValueError):
                writer.write_history(target, body, True)
            self.begin_history_edit(writer)
            with self.assertRaises(ValueError):
                writer.history_response(save)
            with self.assertRaises(ValueError):
                writer.history_evidence()
            # The original thread and its message must remain intact.
            text = b"Fresh edit after restart." if fresh else b"Keep this draft."
            if switch:
                text = self.multiline_text
                moved = json.loads(body)
                moved["threads"].reverse()
                for wrong in (self.applied_selection, history_json(moved), body.replace(b"note-2", b"note-1"),
                              body.replace(b'"revision":8', b'"revision":7'), body.replace(b'"pinnedAt"', b'"other"')):
                    with self.assertRaises(ValueError):
                        writer.write_history(target, wrong, True)
            if select:
                text = self.multiline_text
                changed = json.loads(body)
                changed["threads"].reverse()
                different_notes = ((self.selected_body,) if self.empty_selection else
                                   (self.empty_selected_body, body.replace(b"note-2", b"note-1"),
                                    body.replace(b"A second note.", b"A third note.")))
                active = b'null' if self.selection_fallback else b'"desk-2"'
                for other in (body.replace(b'"activeThreadId":' + active, b'"activeThreadId":"desk-1"'),
                              body.replace(b'"revision":7', b'"revision":6'), history_json(changed), *different_notes):
                    with self.subTest(body=other), self.assertRaises(ValueError):
                        writer.write_history(target, other, True)
            if rename:
                text = self.multiline_text
                for other in (body.replace('"title":"Café'.encode(), '"title":"Cafe\u0301'.encode()),
                              body.replace(b'"revision":6', b'"revision":5'),
                              body.replace(b'"pinnedAt":1700000000001', b'"pinnedAt":null')):
                    with self.subTest(body=other), self.assertRaises(ValueError):
                        writer.write_history(target, other, True)
            if fresh:
                if self.multiline_draft:
                    text = self.multiline_text
                for other in self.wrong_multiline_bodies() if self.multiline_draft else (self.multiline_body,):
                    with self.subTest(body=other), self.assertRaises(ValueError):
                        writer.write_history(target, other, True)
            for name, data, replace in ((target, body, False), (target, body, 1), (target, bytearray(body), True),
                                        (target, previous, True), (target, wrong_generation, True),
                                        (target, body + b" ", True),
                                        (target, body.replace(text, b"Send this draft."), True),
                                        (target, body.replace(b"Keep this note", b"Drop this note"), True),
                                        (target, body.replace(b'"revision":3' if rename or select or switch else b'"revision":2',
                                                              b'"revision":1'), True),
                                        (target, body.replace(b'"attachments":[]', b'"attachments":[1]'), True),
                                        ("/state/user.json", body, True)):
                with self.subTest(target=name, data=data, replace=replace), self.assertRaises(ValueError):
                    writer.write_history(name, data, replace)
            self.assertTrue(os.path.samestat(prior, path.stat()))
            self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(writer.write_history(target, body, True), (1, ""))
            saved = path.stat()
            self.assertFalse(os.path.samestat(saved, prior))
            self.assertEqual(stat.S_IMODE(saved.st_mode), 0o600)
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(writer.history_response(save), receipt)
            with self.assertRaises(ValueError):
                writer.history_response(load)
            with patch("os.write", side_effect=AssertionError("draft was published twice")):
                with self.assertRaises(ValueError):
                    writer.write_history(target, body, True)
                self.http_response(writer)
                with self.assertRaisesRegex(ValueError, "incomplete live renderer"):
                    writer.settings_evidence()
                self.http_request(writer, load)
                self.assertEqual(writer.request(EXISTS, target), (1, ""))
                self.assertEqual(writer.request("file.is_private_regular_file", target), (1, ""))
                self.assertEqual(writer.read_history(target, 32505856), body)
                with self.assertRaises(ValueError):
                    writer.read_history(target, 32505856)
                with self.assertRaises(ValueError):
                    writer.write_history(target, body, True)
                with self.assertRaises(ValueError):
                    writer.history_response(save)
                self.assertEqual(writer.history_response(load), b'{"ok":true,"result":' + body + b'}')
                self.http_response(writer)
                self.assertEqual(writer.settings_evidence(), self.settings)
                self.assertEqual(writer.preferences_evidence(), self.preferences)
                self.history = writer.history_evidence()
                size = (516 if select and self.selection_fallback else 464 if select and self.empty_selection else
                        520 if select or switch else 369 if rename else 476 if pin else
                        364 if fresh and self.multiline_draft else 338 if fresh else 329)
                self.assertEqual(self.history, dict(value=json.loads(body), bytes=size, mode=0o600,
                                 sha256=sha256(body).hexdigest(), modified_ms=saved.st_mtime_ns // 1000000))
        self.history_body = body
        return writer, saved

    # The store advances to 4. No change to the thread accepted at revision 2.
    clear_body = edited_body.replace(b'"revision":2', b'"revision":4', 1)
    clear_receipt = draft_receipt.replace(b'"revision":3', b'"revision":4', 1)

    bookmark_body = draft_body.replace(
        b'"pinned":[],"revision":3',
        b'"pinned":[{"createdAt":1700000000002,"id":"pin-note-1","messageId":"note-1",'
        b'"snippet":"Keep this note after restart.","sourceName":"Ada","threadId":"desk-1"}],"revision":4')

    def publish_two_saves(self, editor, prior, *, bookmark=False, remove=False, newer=False):
        path = self.state / "conversations.json"
        target, body = self.history_file, self.bookmark_body if bookmark else self.clear_body
        old = self.bookmark_body if remove else self.draft_body
        receipt = self.stale_receipt if remove else self.clear_receipt
        if remove:
            body = self.stale_body
        if newer:
            body = self.newer_body
        save = "conversations:save"
        with editor.reopen() as writer:
            self.assertEqual(writer.setup_phase, "history_newer" if newer else "history_unpin" if remove else
                             "history_bookmark" if bookmark else "history_clear")
            self.assertEqual(writer.history_revision, 5 if remove else 4)
            self.assertFalse(writer.checkpoint)
            self.assertTrue(writer.recovery_pending)
            self.start_live_restart(writer)
            with self.assertRaises(ValueError):
                writer.write_history(target, body, True)
            self.begin_history_edit(writer)
            with self.assertRaises(ValueError):
                writer.history_response(save)
            with self.assertRaises(ValueError):
                writer.history_evidence()
            retained = self.draft_body.replace(b'"revision":3', b'"revision":4')
            if remove:
                for wrong in (self.clear_body, old, old.replace(b'"revision":4', b'"revision":5')):
                    with self.assertRaises(ValueError):
                        writer.write_history(target, wrong, True)
            elif bookmark:
                self.assertEqual(sha256(body).hexdigest(), "c077ca9f3ed3137209be015de8fd92fc1c97e18a30231ffa782bc7e582820e5e")
                for wrong in (self.clear_body, body.replace(b"pin-note-1", b"pin-note-2"),
                              body.replace(b'"messageId":"note-1"', b'"messageId":"note-2"'),
                              body.replace(b'"threadId":"desk-1"', b'"threadId":"desk-2"'),
                              body.replace(b"Keep this draft.", b"Send this draft."), body.replace(b"Ada", b"Eve")):
                    with self.subTest(data=wrong), self.assertRaises(ValueError):
                        writer.write_history(target, wrong, True)
            else:
                with self.assertRaises(ValueError):
                    writer.write_history(target, self.bookmark_body, True)
            for name, data, replace in ((target, body, False), (target, body, 1), (target, bytearray(body), True),
                                        (target, self.draft_body, True), (target, self.edited_body, True),
                                        (target, retained, True), (target, body + b" ", True),
                                        (target, body.replace(b"Keep this note", b"Drop this note"), True),
                                        (target, body.replace(b'"revision":2', b'"revision":3'), True),
                                        ("/state/user.json", body, True)):
                with self.subTest(target=name, data=data, replace=replace), self.assertRaises(ValueError):
                    writer.write_history(name, data, replace)
            self.assertTrue(os.path.samestat(prior, path.stat()))
            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(writer.write_history(target, body, True), (1, ""))
            saved = path.stat()
            self.assertFalse(os.path.samestat(saved, prior))
            self.assertEqual(stat.S_IMODE(saved.st_mode), 0o600)
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(writer.history_response(save), receipt)
            self.history_body = body
            with patch("os.write", side_effect=AssertionError("second save rewrote history")):
                with self.assertRaises(ValueError):
                    writer.write_history(target, body, True)
                self.http_response(writer)
                with self.assertRaisesRegex(ValueError, "incomplete live renderer"):
                    writer.settings_evidence()
                self.begin_history_edit(writer)
                with self.assertRaises(ValueError):
                    writer.read_history(target, 32505856)
                for data in (body, retained, self.draft_body):
                    with self.assertRaises(ValueError):
                        writer.write_history(target, data, True)
                with self.assertRaises(ValueError):
                    writer.history_response("conversations:load")
                self.assertEqual(writer.history_response(save), receipt)
                self.http_response(writer)
                self.assertEqual(writer.settings_evidence(), self.settings)
                self.assertEqual(writer.preferences_evidence(), self.preferences)
                self.history = writer.history_evidence()
                size = 344 if newer else 329 if remove else 476 if bookmark else 276
                self.assertEqual(self.history, dict(value=json.loads(body), bytes=size, mode=0o600,
                                 sha256=sha256(body).hexdigest(), modified_ms=saved.st_mtime_ns // 1000000))
        return writer, saved

    def replay_saved_history(self, editor, *, bookmark=False, remove=False, newer=False, renamed=False,
                             selection_phase=None):
        target = self.history_file
        save, load = "conversations:save", "conversations:load"
        expected = self.stale_body if remove else self.bookmark_body if bookmark else self.clear_body
        if newer:
            expected = self.newer_body
        receipt = self.stale_receipt if remove else self.clear_receipt
        if renamed:
            expected, receipt = self.renamed_body, self.renamed_receipt
        if selection_phase:
            expected, receipt = self.selection_body, self.selected_receipt
        if selection_phase == "history_switch_replay":
            expected = self.switched_body
            receipt = self.selected_receipt.replace(b'"revision":7', b'"revision":8')
        self.assertEqual(self.history_body, expected)
        with editor.reopen() as replay, patch("os.write", side_effect=AssertionError("replay wrote history")):
            self.assertEqual(replay.setup_phase, selection_phase or ("history_rename_replay" if renamed else "history_stale"))
            self.assertEqual(replay.stale_draft, not (bookmark or newer or renamed or selection_phase))
            self.assertEqual(replay.message_bookmark, bookmark)
            self.assertTrue(replay.replay_read_only)
            self.assertTrue(replay.recovery_pending)
            self.assertEqual(replay.history_revision, json.loads(expected)["revision"])
            self.start_live_restart(replay)
            for channel, reply in ((save, receipt), (load, b'{"ok":true,"result":' + expected + b'}')):
                self.http_request(replay, channel)
                for _ in range(2 if channel == save else 1):
                    self.assertEqual(replay.request(EXISTS, target), (1, ""))
                self.assertEqual(replay.request("file.is_private_regular_file", target), (1, ""))
                with self.assertRaises(ValueError):
                    replay.movie_event("std_time.now")
                with self.assertRaises(ValueError):
                    replay.read_history(target, 768)
                with self.assertRaises(ValueError):
                    replay.write_history(target, self.stale_body, True)
                self.assertEqual(replay.read_history(target, 32505856), expected)
                with self.assertRaises(ValueError):
                    replay.read_history(target, 32505856)
                for body in (self.clear_body, self.draft_body, self.stale_body, self.bookmark_body,
                             self.newer_body, self.fresh_body, self.multiline_body, self.renamed_body,
                             self.selected_body, self.empty_selected_body, self.switched_body):
                    for replace in (False, True):
                        with self.assertRaises(ValueError):
                            replay.write_history(target, body, replace)
                with self.assertRaises(ValueError):
                    replay.history_response(load if channel == save else save)
                self.assertEqual(replay.history_response(channel), reply)
                self.http_response(replay)
                if channel == save:
                    with self.assertRaisesRegex(ValueError, "incomplete live renderer"):
                        replay.settings_evidence()
            self.assertEqual(replay.settings_evidence(), self.settings)
            self.assertEqual(replay.preferences_evidence(), self.preferences)
            self.assertEqual(replay.history_evidence(), self.history)
        return replay

    def check_edited_history(self, checkpoint, draft=False, clear=False, stale=False, preserve=False, bookmark=False,
                             remove=False, revisions=False, multiline=False, rename=False, stale_rename=False,
                             stale_selection=False, empty_selection=False, selection_fallback=False, selection_switch=False):
        self.selection_switch = selection_switch
        self.selection_fallback = selection_fallback
        self.empty_selection = empty_selection
        self.selection_body = (self.null_selection if selection_fallback else
                               self.empty_selected_body if empty_selection else self.selected_body)
        self.stale_selection = stale_selection
        self.stale_rename = stale_rename
        self.thread_rename = rename
        self.multiline_draft = multiline
        self.draft_revisions = revisions
        revisions = revisions or multiline
        self.remove_bookmark = remove
        self.message_bookmark = bookmark
        self.renderer_checkpoint = checkpoint
        self.conversation_draft = draft
        self.clear_draft = clear
        self.stale_draft = stale
        self.preserve_clear = preserve
        path = self.state / "conversations.json"
        editor, saved = self.finish_history_edit()
        if draft:
            editor, saved = self.publish_history_draft(editor, saved)
        if revisions:
            editor, saved = self.publish_two_saves(editor, saved, newer=True)
            editor = self.replay_saved_history(editor, newer=True)
            current = path.stat()
            self.assertTrue(os.path.samestat(saved, current))
            self.assertEqual((current.st_mtime_ns, current.st_ctime_ns), (saved.st_mtime_ns, saved.st_ctime_ns))
            editor, saved = self.publish_history_draft(editor, saved, fresh=True)
            if rename:
                editor, saved = self.publish_history_draft(editor, saved, rename=True)
            if stale_rename:
                editor = self.replay_saved_history(editor, renamed=True)
                current = path.stat()
                self.assertTrue(os.path.samestat(saved, current))
                self.assertEqual((current.st_mtime_ns, current.st_ctime_ns), (saved.st_mtime_ns, saved.st_ctime_ns))
                self.assertEqual(path.read_bytes(), self.renamed_body)
            if stale_selection:
                editor, saved = self.publish_history_draft(editor, saved, select=True)
                for phase in ("history_selection_replay", "history_selection_omitted",
                              "history_selection_only", "history_selection_ordered"):
                    editor = self.replay_saved_history(editor, selection_phase=phase)
                    current = path.stat()
                    self.assertTrue(os.path.samestat(saved, current))
                    self.assertEqual((saved.st_mtime_ns, saved.st_ctime_ns), (current.st_mtime_ns, current.st_ctime_ns))
                    self.assertEqual(path.read_bytes(), self.selection_body)
                if selection_switch:
                    editor, saved = self.publish_history_draft(editor, saved, switch=True)
                    editor = self.replay_saved_history(editor, selection_phase="history_switch_replay")
                    current = path.stat()
                    self.assertTrue(os.path.samestat(saved, current))
                    self.assertEqual((saved.st_mtime_ns, saved.st_ctime_ns), (current.st_mtime_ns, current.st_ctime_ns))
                    self.assertEqual(path.read_bytes(), self.switched_body)
        elif remove:
            editor, saved = self.publish_history_draft(editor, saved, pin=True)
            editor, saved = self.publish_two_saves(editor, saved, remove=True)
        elif clear or bookmark:
            editor, saved = self.publish_two_saves(editor, saved, bookmark=bookmark)
        if stale:
            editor, saved = self.publish_history_draft(editor, saved, stale=True)
        if preserve or bookmark:
            editor = self.replay_saved_history(editor, bookmark=bookmark, remove=remove)
        with editor.reopen() as reader:
            self.assertFalse(reader.replay_read_only)
            reply = self.read_history(reader)
        if draft:
            # A receipt or a valid reply for the previous revision cannot
            # serve as the fresh load witness for the restored WebView.
            # A stale replay also has to distinguish the restored file from
            # the old revision 3 that contains exactly the same draft text.
            wrong_replies = [self.draft_receipt, b'{"ok":true,"result":' + self.edited_body + b'}']
            if clear or bookmark:
                wrong_replies.extend((self.clear_receipt, b'{"ok":true,"result":' + self.draft_body + b'}'))
            if remove:
                wrong_replies.extend((self.stale_receipt, b'{"ok":true,"result":' + self.bookmark_body + b'}'))
            elif bookmark:
                wrong_replies.extend((b'{"ok":true,"result":' + self.clear_body + b'}',
                                      reply.replace(b"pin-note-1", b"pin-note-2")))
            if stale:
                wrong_replies.extend((self.stale_receipt, b'{"ok":true,"result":' + self.clear_body + b'}'))
            if preserve:
                wrong_replies.extend((self.stale_receipt, b'{"ok":true,"result":' + self.stale_body + b'}'))
            if revisions:
                wrong_replies.extend(b'{"ok":true,"result":' + data + b'}'
                                     for data in (self.newer_body, self.stale_body))
                if stale_selection:
                    self.assertEqual(len(reply), 537 if selection_fallback else 485 if empty_selection else 541)
                    digest = ("34b9922cacfe82908c84c6636db29edf21b72f0298db803d01874565b4830c13" if empty_selection else
                              "7793dd25c37c9e6feb8314978e3d02e426b81b156f74352f7102e9d1f18a14ab")
                    if selection_fallback:
                        digest = "7728573f2ce3e0a68764b48dfdff1472fbc0a4ecfe90d258125be04a63fb4ca7"
                        wrong_replies.append(b'{"ok":true,"result":' + self.selected_body + b'}')
                    if selection_switch:
                        digest = "40d22e64c7ff39bf6fa2611c6a7172ec740018c761ede97fff19a69075038eb0"
                        wrong_replies.append(b'{"ok":true,"result":' + self.selected_body + b'}')
                    self.assertEqual(sha256(reply).hexdigest(), digest)
                    other = self.selected_body if empty_selection else self.empty_selected_body
                    wrong_replies.append(b'{"ok":true,"result":' + other + b'}')
                    wrong_replies.extend((self.selected_receipt, b'{"ok":true,"result":' + self.renamed_body + b'}',
                                          b'{"ok":true,"result":' + self.applied_selection + b'}' if selection_switch else
                                          reply.replace(b'"activeThreadId":null' if selection_fallback else
                                                        b'"activeThreadId":"desk-2"', b'"activeThreadId":"desk-1"'),
                                          reply.replace(b"Second notebook", b"First notebook")))
                elif rename:
                    self.assertEqual(len(reply), 390)
                    self.assertEqual(sha256(reply).hexdigest(),
                                     "138e536d56b0d992878998561be26b4870e89799598cc91f6755b7ec90f30d01")
                    wrong_replies.extend((self.renamed_receipt, b'{"ok":true,"result":' + self.multiline_body + b'}',
                                          reply.replace(b'"revision":3', b'"revision":2')))
                elif multiline:
                    self.assertEqual(len(reply), 385)
                    self.assertEqual(sha256(reply).hexdigest(),
                                     "0353c87b760a514e248a800eabce5b18064cd393ec0d0b34e09a49035d3528ca")
                    wrong_replies.extend(b'{"ok":true,"result":' + data + b'}'
                                         for data in self.wrong_multiline_bodies())
                else:
                    wrong_replies.extend((reply.replace(b"Fresh edit", b"Older edit"),
                                          b'{"ok":true,"result":' + self.multiline_body + b'}'))
            else:
                wrong_replies.append(reply.replace(b'"drafts":{}', b'"drafts":{"desk-1":{}}') if clear and not stale
                                     else reply.replace(b"Keep this draft.", b"Send this draft."))
            for wrong in wrong_replies:
                reader.readback["conversations:load"] = wrong
                with self.assertRaises(ValueError):
                    reader.reopen()
        reader.readback["conversations:load"] = reply
        with reader.reopen() as final:
            self.start_live_restart(final, full=True)
            self.restore_desk(final, self.desk_path, self.desk())
            self.assertEqual(final.checkpoint, checkpoint)
            if selection_fallback:
                self.assertTrue(final.fallback_checkpoint)
                with self.assertRaises(ValueError):
                    final.write_history(self.history_file, self.applied_selection, True)
                self.begin_history_edit(final)
                for wrong in (self.history_body, self.selected_body, self.applied_selection.replace(b"desk-2", b"desk-1", 1),
                              self.applied_selection.replace(b"note-1", b"note-3"),
                              self.applied_selection.replace(b'"revision":3', b'"revision":4')):
                    with self.assertRaises(ValueError):
                        final.write_history(self.history_file, wrong, True)
                with self.assertRaises(ValueError):
                    final.write_history(self.history_file, self.applied_selection, False)
                self.assertTrue(os.path.samestat(saved, path.stat()))
                self.assertEqual(final.write_history(self.history_file, self.applied_selection, True), (1, ""))
                self.assertFalse(os.path.samestat(saved, path.stat()))
                saved = path.stat()
                self.history_body = self.applied_selection
                with self.assertRaises(ValueError):
                    final.write_history(self.history_file, self.applied_selection, True)
                self.http_response(final)
                self.history = final.history_evidence()
                self.assertEqual(self.history["value"], dict(json.loads(self.null_selection), activeThreadId="desk-2",
                                                             revision=8))
            elif checkpoint:
                with self.assertRaisesRegex(ValueError, "incomplete live renderer"):
                    final.settings_evidence()
                with patch("os.write", side_effect=AssertionError("checkpoint rewrote history")):
                    self.begin_history_edit(final)
                    with self.assertRaises(ValueError):
                        final.write_history(self.history_file, self.history_body, True)
                    with self.assertRaises(ValueError):
                        final.read_history(self.history_file, 32505856)
                    self.http_response(final)
            self.assertEqual(final.settings_evidence(), self.settings)
            self.assertEqual(final.history_evidence(), self.history)
        if selection_fallback:
            with final.reopen() as reader:
                self.assertFalse(reader.checkpoint)
                self.read_history(reader, after_fallback=True)
                with self.assertRaises(ValueError):
                    reader.write_history(self.history_file, self.history_body, True)
            with self.assertRaises(ValueError):
                reader.reopen()
        current = path.stat()
        self.assertTrue(os.path.samestat(saved, current))
        self.assertEqual((current.st_mtime_ns, current.st_ctime_ns), (saved.st_mtime_ns, saved.st_ctime_ns))
        self.assertEqual(path.read_bytes(), self.history_body)

    def test_history_clear_refuses_an_identical_draft_substituted_after_the_read(self):
        self.clear_draft = True
        editor, _ = self.publish_history_draft(*self.finish_history_edit())
        with editor.reopen() as writer:
            self.start_live_restart(writer)
            self.begin_history_edit(writer)
            path = self.state / "conversations.json"
            path.rename(self.state / "old")
            path.write_bytes(self.draft_body)
            path.chmod(0o600)
            substitute = path.stat()
            with self.assertRaises(ValueError):
                writer.write_history(self.history_file, self.clear_body, True)
            self.assertTrue(os.path.samestat(substitute, path.stat()))
            self.assertEqual(path.read_bytes(), self.draft_body)

    def test_history_replay_refuses_a_substituted_clear_between_save_and_load(self):
        self.check_substituted_replay(bookmark=False)

    def test_history_replay_refuses_a_substituted_bookmark_between_save_and_load(self):
        self.check_substituted_replay(bookmark=True)

    def test_history_replay_refuses_a_substituted_unpin_between_save_and_load(self):
        self.check_substituted_replay(bookmark=True, remove=True)

    def check_substituted_replay(self, *, bookmark, remove=False):
        self.remove_bookmark = remove
        self.preserve_clear = not bookmark
        self.message_bookmark = bookmark
        editor, saved = self.publish_history_draft(*self.finish_history_edit())
        if remove:
            editor, saved = self.publish_history_draft(editor, saved, pin=True)
        writer, saved = self.publish_two_saves(editor, saved, bookmark=bookmark, remove=remove)
        with writer.reopen() as replay:
            self.assertTrue(replay.replay_read_only)
            self.start_live_restart(replay)
            self.begin_history_edit(replay)
            self.assertEqual(replay.history_response("conversations:save"),
                             self.stale_receipt if remove else self.clear_receipt)
            self.http_response(replay)
            self.http_request(replay, "conversations:load")
            self.assertEqual(replay.request(EXISTS, self.history_file), (1, ""))
            self.assertEqual(replay.request("file.is_private_regular_file", self.history_file), (1, ""))
            path = self.state / "conversations.json"
            path.rename(self.state / "old")
            path.write_bytes(self.history_body)
            path.chmod(0o600)
            self.assertFalse(os.path.samestat(saved, path.stat()))
            with self.assertRaises(ValueError):
                replay.read_history(self.history_file, 32505856)
            with self.assertRaises(ValueError):
                replay.history_evidence()
        with self.assertRaises(ValueError):
            replay.reopen()

    def test_history_draft_rejects_a_substituted_base_after_reading_it(self):
        self.check_substituted_draft_base(stale=False)

    def test_history_stale_rejects_a_substituted_clear_after_reading_it(self):
        self.check_substituted_draft_base(stale=True)

    def check_substituted_draft_base(self, *, stale):
        self.conversation_draft = True
        self.stale_draft = stale
        editor, prior = self.finish_history_edit()
        if stale:
            editor, saved = self.publish_history_draft(editor, prior)
            editor, _ = self.publish_two_saves(editor, saved)
        with editor.reopen() as writer:
            self.assertEqual(writer.setup_phase, "history_stale" if stale else "history_draft")
            self.start_live_restart(writer)
            self.begin_history_edit(writer)
            path = self.state / "conversations.json"
            path.rename(self.state / "old")
            path.write_bytes(self.history_body)
            path.chmod(0o600)
            substitute = path.stat()
            with self.assertRaises(ValueError):
                writer.write_history(self.history_file, self.stale_body if stale else self.draft_body, True)
            self.assertTrue(os.path.samestat(substitute, path.stat()))
            self.assertEqual(path.read_bytes(), self.history_body)

    def test_history_draft_checkpoint_rechecks_the_published_file_after_reading(self):
        self.conversation_draft = True
        writer, saved = self.publish_history_draft(*self.finish_history_edit())
        with writer.reopen() as reader:
            reader.readback["conversations:load"] = self.read_history(reader)
        with reader.reopen() as final:
            self.start_live_restart(final, full=True)
            self.restore_desk(final, self.desk_path, self.desk())
            self.begin_history_edit(final)
            self.assertEqual(final.history_evidence(), self.history)
            path = self.state / "conversations.json"
            path.rename(self.state / "old")
            path.write_bytes(self.draft_body)
            path.chmod(0o600)
            self.assertFalse(os.path.samestat(saved, path.stat()))
            with self.assertRaises(ValueError):
                final.history_evidence()

    def test_history_edit_refuses_an_identical_file_substitution_between_read_and_replace(self):
        self.conversation_edit = True
        with self.save_history() as editor:
            self.start_live_restart(editor)
            self.begin_history_edit(editor)
            path = self.state / "conversations.json"
            path.rename(self.state / "old")
            path.write_bytes(self.history_body)
            path.chmod(0o600)
            replacement = path.stat()
            with self.assertRaises(ValueError):
                editor.write_history(self.history_file, self.edited_body, True)
            self.assertTrue(os.path.samestat(replacement, path.stat()))
            self.assertEqual(path.read_bytes(), self.history_body)

    def test_history_readback_must_match_before_launching_the_reopened_desktop(self):
        with self.save_history() as reader:
            reply = self.read_history(reader)
        with self.assertRaises(ValueError):
            reader.reopen()
        reader.readback["conversations:load"] = reply.replace(b"notebook", b"Notebook")
        with self.assertRaises(ValueError):
            reader.reopen()

    def test_history_does_not_replace_an_unexpected_conversation(self):
        with self.prepare_history() as saver:
            self.begin_history(saver)
            path = self.state / "conversations.json"
            path.write_bytes(b"other")
            with self.assertRaises((ValueError, FileExistsError)):
                saver.write_history(self.history_file, self.history_body, False)
            self.assertEqual(path.read_bytes(), b"other")

    def test_history_rejects_an_identical_replacement_on_restart(self):
        reader = self.save_history()
        path = self.state / "conversations.json"
        path.rename(self.state / "old")
        path.write_bytes(self.history_body)
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            with reader:
                self.read_history(reader)

    def test_completion_requires_both_verified_readback_replies(self):
        with self.finish_completion().reopen() as reader:
            self.start_live_restart(reader)
            for channel, body in (("user:get", SAVED_USER), ("setup:get", SAVED_SETUP)):
                self.read_preference(reader, channel, body)
                if channel == "user:get":
                    reader.readback[channel] = reader.preference_response(channel)
                self.http_response(reader)
            reader.settings_evidence()
        with self.assertRaises(ValueError):
            reader.reopen()

    def test_only_the_signed_user_edit_can_precede_completion(self):
        grant = self.begin_preferences()
        path = "/state/user.json"
        for target, body, replace in ((path, SAVED_USER.replace(b"Ada", b"Ann"), True),
                                      (path, SAVED_USER.replace(b'""', b'"x"'), True),
                                      (path, SAVED_USER.replace(b"001}", b"002}"), True),
                                      (path, SAVED_USER, False), (path, SAVED_USER, 1),
                                      ("/state/setup.json", SAVED_USER, True)):
            with self.subTest(target=target, body=body, replace=replace), self.assertRaises(ValueError):
                grant.write_preference(target, body, replace)
        self.assertFalse((self.state / "user.json").exists())
        self.assertEqual(grant.write_preference(path, SAVED_USER, True), (1, ""))
        self.http_response(grant)
        with self.assertRaises(ValueError):
            grant.preferences_evidence()
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        self.middle.close()
        with self.assertRaises(ValueError):
            grant.reopen()
        self.assertEqual((self.state / "setup.json").read_bytes(), SETUP_SEED)

    def test_completion_refuses_wrong_target_or_changed_setup_fields(self):
        grant, previous = self.begin_completion()
        root = identity(self.state)
        for target in (("/other", root, "setup.json", 32768), ("/state", "1:2", "setup.json", 32768),
                       ("/state", root, "user.json", 32768), ("/state", root, "setup.json", 32769)):
            with self.subTest(target=target), self.assertRaises(ValueError):
                grant.check_setup_target(*target)
        for wrong in (SAVED_SETUP[:-1], SAVED_SETUP.replace(b"false", b"true"),
                      SAVED_SETUP.replace(b"002,", b"001,"), SAVED_SETUP.replace(b"Antimatter", b"Other")):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                grant.replace_setup(wrong, previous)
        self.assertEqual((self.state / "setup.json").read_bytes(), SETUP_SEED)
        self.assertFalse(list(self.state.glob(".setup-*")))

    def refuse_setup_version(self, index):
        grant, previous = self.begin_completion()
        changed = list(previous)
        changed[index] = "0" * 64
        with self.assertRaisesRegex(ValueError, "changed setup version"):
            grant.replace_setup(SAVED_SETUP, tuple(changed))
        with self.assertRaises(ValueError):
            grant.replace_setup(SAVED_SETUP, previous)
        self.assertEqual((self.state / "setup.json").read_bytes(), SETUP_SEED)
        self.middle.close()
        with self.assertRaises(ValueError):
            grant.reopen()

    def test_completion_refuses_stale_setup_revision(self):
        self.refuse_setup_version(1)

    def test_completion_refuses_wrong_setup_digest(self):
        self.refuse_setup_version(0)

    def test_partial_setup_write_keeps_old_file_and_cannot_restart(self):
        grant, previous = self.begin_completion()
        with patch("os.write", return_value=len(SAVED_SETUP) - 1), self.assertRaises(ValueError):
            grant.replace_setup(SAVED_SETUP, previous)
        self.assertEqual((self.state / "setup.json").read_bytes(), SETUP_SEED)
        self.middle.close()
        with self.assertRaises(ValueError):
            grant.reopen()

    def test_changed_setup_generation_after_snapshot_refuses_publication(self):
        grant, previous = self.begin_completion()
        setup = self.state / "setup.json"
        info = setup.stat()
        os.utime(setup, ns=(info.st_atime_ns, info.st_mtime_ns + 10**9))
        with patch("os.write", side_effect=AssertionError("unexpected staging write")), self.assertRaises(ValueError):
            grant.replace_setup(SAVED_SETUP, previous)
        self.assertEqual(setup.read_bytes(), SETUP_SEED)

    def test_replacing_user_with_identical_bytes_between_launches_is_refused(self):
        grant = self.finish_completion()
        user = self.state / "user.json"
        user.rename(self.state / "old-user")
        user.touch(mode=0o600)
        user.write_bytes(SAVED_USER)
        with self.assertRaises(ValueError), grant.reopen():
            pass

    def test_setup_generation_is_rechecked_even_when_its_bytes_match(self):
        grant = self.finish_completion()
        path = self.state / "setup.json"
        info = path.stat()
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 10**9))
        with grant.reopen() as reader, self.assertRaisesRegex(ValueError, "setup fixture changed"):
            reader.prepare_index(SETUP_SEED, session=SESSION[:1], fresh_profile=True,
                                 lambda_desktop=True, lambda_layout=True)

    def test_interrupted_edit_keeps_the_first_reference_and_cannot_remove_its_blob(self):
        grant, store, old, new, _, args = self.prepare_edit()
        reference = old.parent / "settings.bin"
        original = reference.read_bytes()
        with patch("os.replace", side_effect=OSError("interrupted")):
            self.assertEqual(grant.write_settings(STORE_PATH, store, True)[0], 0)
        with self.assertRaises(ValueError):
            grant.open_removal(*args)
        self.assertEqual(reference.read_bytes(), original)
        self.assertEqual(old.read_bytes(), self.desk())
        self.assertEqual(new.read_bytes(), self.desk("Plan"))
        self.middle.close()
        with self.assertRaises(ValueError):
            grant.reopen()

    def test_replacing_the_obsolete_name_invalidates_the_removal(self):
        grant, token, old, new, _ = self.open_obsolete()
        old.rename(old.with_name("moved"))
        old.touch(mode=0o600)
        old.write_bytes(self.desk())
        with self.assertRaises(ValueError):
            grant.unlink_layout(token)
        self.assertEqual(old.read_bytes(), self.desk())
        self.assertEqual(new.read_bytes(), self.desk("Plan"))

    def test_one_layout_is_reopened_by_generation_and_never_created_twice(self):
        grant, path, data = self.publish_layout()
        with grant.reopen() as child:
            child.prepare_index(INDEX_SETUP, session=[*SESSION, "assets/font-abcdefgh.ttf"],
                                fresh_profile=True, lambda_desktop=True, lambda_layout=True)
            self.assertEqual(child.restored_layout, data)
            with self.assertRaises(ValueError):
                child.layout_evidence()
            with self.assertRaises(ValueError):
                child.create_layout(SETTINGS_PATH, identity(path.parent), path.name, data)
        with self.assertRaises(ValueError):
            grant.reopen()

    def test_replaced_layout_with_identical_bytes_is_refused_on_restart(self):
        grant, path, data = self.publish_layout()
        path.rename(path.with_name("old"))
        path.touch(mode=0o600)
        path.write_bytes(data)
        with self.assertRaises(ValueError), grant.reopen():
            pass

    def test_layout_cannot_replace_an_intervening_file(self):
        grant, data, _, name, root = self.begin_layout()
        path = self.state / SETTINGS / name
        path.write_bytes(b"keep")
        result, _ = grant.create_layout(SETTINGS_PATH, root, name, data)
        self.assertEqual(result, 0)
        self.assertEqual(path.read_bytes(), b"keep")
        self.assertEqual((path.parent / "settings.bin").read_bytes(), MIGRATION_STORE)
        with self.assertRaises(ValueError):
            grant.settings_evidence()

    def test_profile_precondition_cannot_be_added_to_a_server_session(self):
        with StateGrant(self.parent, "session") as grant, self.assertRaises(ValueError):
            grant.prepare_index(INDEX_SETUP, session=SESSION, fresh_profile=True)
        self.assertFalse(self.state.exists())

    def test_live_snapshots_require_index_then_every_member_once(self):
        font = "assets/font-abcdefgh.ttf"
        with self.assertRaises(ValueError):
            StateGrant(self.parent, "live").index_snapshot("index.html", 2097152)
        grant = self.index_grant("live")
        for name in (*SESSION, font):
            with self.assertRaises(ValueError):
                grant.index_snapshot(name, 2097152)
        seen = []
        for name in ("index.html", font, *reversed(SESSION)):
            if seen:
                self.http_request(grant)
            for wrong in (*seen, "assets/z-abcdefgh.ttf", "../" + name):
                with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                    grant.index_snapshot(wrong, 2097152)
            with self.assertRaises(ValueError):
                grant.index_snapshot(name, 2097153)
            grant.index_snapshot(name, 2097152)
            seen.append(name)
            self.http_response(grant)
        self.assertEqual(grant.settings_evidence()["published_bytes"], len(MIGRATION_STORE))
        self.first_launch.close()
        with self.assertRaises(ValueError):
            grant.reopen()

    def test_session_pins_member_order_and_checks_setup_only_on_first_request(self):
        grant = self.index_grant("session")
        for name in ("index.html", *SESSION):
            if name != "index.html":
                self.http_request(grant)
                with self.assertRaises(ValueError):
                    grant.request(INSPECT, "/state")
                with self.assertRaises(ValueError):
                    grant.catalog(PROBE, "/state", identity(self.state), "setup.json")
            for other in ("index.html", *SESSION):
                if other != name:
                    with self.assertRaises(ValueError):
                        grant.index_snapshot(other, 2097152)
            grant.index_snapshot(name, 2097152)
            with self.assertRaises(ValueError):
                grant.index_snapshot(name, 2097152)
            self.http_response(grant)
        self.assertEqual(grant.settings_evidence()["published_bytes"], len(MIGRATION_STORE))
        with self.assertRaises(ValueError):
            grant.movie_event("net.wait")
        self.first_launch.close()
        with patch("os.write", side_effect=AssertionError("unexpected setup rewrite")), grant.reopen() as restarted:
            for changed in (None, SESSION[:1], SESSION[::-1], (SESSION[0], "assets/c-abcdefgh.js")):
                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    restarted.prepare_index(INDEX_SETUP, session=changed)
            restarted.prepare_index(INDEX_SETUP, session=SESSION)
            with self.assertRaises(ValueError):
                restarted.prepare_index(INDEX_SETUP, session=SESSION)

    def test_session_rechecks_setup_before_later_snapshots(self):
        grant = self.index_grant("session")
        grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        self.http_request(grant)
        (self.state / "setup.json").write_bytes(INDEX_SETUP + b" ")
        with self.assertRaisesRegex(ValueError, "setup fixture changed"):
            grant.index_snapshot(SESSION[0], 2097152)
        self.first_launch.close()
        with self.assertRaises(ValueError):
            grant.reopen()

    def test_session_requires_an_ordered_nonempty_set_of_assets(self):
        with StateGrant(self.parent, "session") as grant:
            for names in (None, [], SESSION[::-1], SESSION * 2, ("index.html",), (None,), SESSION[0]):
                with self.subTest(names=names), self.assertRaises(ValueError):
                    grant.prepare_index(INDEX_SETUP, session=names)
            with self.assertRaises(ValueError):
                grant.prepare_index(INDEX_SETUP, session=SESSION, asset=SESSION[0])
            self.assertFalse(self.state.exists())

    def test_index_rechecks_setup_bytes_and_identity_after_probe(self):
        grant = self.index_grant()
        with patch("os.read", return_value=b"different"), self.assertRaises(ValueError):
            grant.index_snapshot("index.html", 2097152)
        setup = self.state / "setup.json"
        setup.rename(self.parent / "original")
        setup.touch(mode=0o600)
        setup.write_bytes(INDEX_SETUP)
        with self.assertRaises(ValueError):
            grant.index_snapshot("index.html", 2097152)

    def test_index_requires_live_settings_lock_during_snapshot(self):
        grant = self.index_grant()
        lock = self.state / SETTINGS / "settings.lock"
        lock.unlink()
        lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.index_snapshot("index.html", 2097152)

    def test_index_verifies_setup_again_before_completion(self):
        grant = self.index_grant()
        grant.index_snapshot("index.html", 2097152)
        self.http_response(grant)
        (self.state / "setup.json").write_bytes(b"{}\n")
        with self.assertRaises(ValueError):
            grant.settings_evidence()

    def test_index_setup_rejects_invalid_inputs_and_other_scenarios(self):
        with StateGrant(self.parent, "index") as grant:
            for setup in (b"", b"x" * 32769, bytearray(INDEX_SETUP), "text"):
                with self.subTest(kind=type(setup), size=len(setup)), self.assertRaises(ValueError):
                    grant.prepare_index(setup)
            self.assertFalse(self.state.exists())
        with StateGrant(self.parent, "private") as grant:
            with self.assertRaises(ValueError):
                grant.prepare_index(INDEX_SETUP)
            with self.assertRaises(ValueError):
                grant.index_snapshot("index.html", 2097152)

    def test_health_requires_ordered_socket_work_and_live_locks(self):
        grant = self.profile_grant("health")
        self.health_exchange(grant)
        self.assertEqual(grant.settings_evidence()["published_bytes"], 176)
        with self.assertRaises(ValueError):
            grant.movie_event("net.wait")

    def test_repeat_requires_two_ordered_exchanges_before_restart(self):
        grant = self.profile_grant("repeat")
        self.health_exchange(grant)
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        self.health_exchange(grant)
        self.assertEqual(grant.settings_evidence()["published_bytes"], 176)
        with self.assertRaises(ValueError):
            grant.movie_event("net.wait")
        self.first_launch.close()
        with grant.reopen() as reopened:
            self.assertEqual(reopened._scenario, "repeat-reopen")
            with self.assertRaises(ValueError):
                reopened.movie_event("net.wait")

    def test_repeat_refuses_lock_replacement_between_clients(self):
        grant = self.profile_grant("repeat")
        self.health_exchange(grant)
        lock = self.state / SETTINGS / "settings.lock"
        lock.unlink()
        lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.movie_event("net.wait")

    def test_health_cannot_advance_after_lock_replacement(self):
        grant = self.profile_grant("health")
        grant.movie_event("net.wait")
        lock = self.state / SETTINGS / "settings.lock"
        lock.unlink()
        lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.movie_event("net.next_ready")

    def test_movie_does_not_follow_preference_symlinks(self):
        grant = self.movie_grant()
        name = "movie-generator-binding.json"
        (self.state / name).symlink_to("missing")
        with self.assertRaises(ValueError):
            grant.request(EXISTS, "/state/" + name)

    def test_engine_rejects_wrong_manifest_and_out_of_order_reads(self):
        grant = self.engine_grant()
        path = "/state/vendor/beholdd/manifest.json"
        with self.assertRaises(ValueError):
            grant.engine_manifest(path, 65536)
        self.missing_beholdd(grant)
        for name, limit in ((path, True), (path, 65535), (path, 65537), (STORE_PATH, 65536),
                            (path + "/..", 65536), ("/home/manifest.json", 65536)):
            with self.subTest(name=name, limit=limit), self.assertRaises(ValueError):
                grant.engine_manifest(name, limit)
        with self.assertRaises(ValueError):
            grant.request("file.read_regular_bytes", path)
        with self.assertRaises(ValueError):
            grant.settings_evidence()
        (self.state / "vendor").symlink_to(self.parent)
        with self.assertRaises(ValueError):
            grant.engine_manifest(path, 65536)

    def test_engine_never_follows_replaced_vendor_or_exposes_real_install(self):
        grant = self.engine_grant()
        with self.assertRaises(ValueError):
            grant.request(EXECUTABLE, "/usr/bin/beholdd")
        self.assertEqual(grant.request(EXECUTABLE, "/state/vendor/beholdd/bin/beholdd"), (0, ""))
        with patch("os.path.lexists", return_value=True), self.assertRaises(ValueError):
            grant.request(EXECUTABLE, "/usr/bin/beholdd")
        with self.assertRaises(ValueError):
            grant.request(EXECUTABLE, "/bin/beholdd")

    def test_engine_metadata_only_and_no_fallback_after_match(self):
        grant = self.engine_tools()
        with patch("os.path.isfile", return_value=True), patch("os.access", return_value=True) as access:
            for name in ("git", "gh"):
                for wrong in ("/bin/" + name, "/usr/bin/../bin/" + name, "/usr/local/bin/" + name):
                    with self.assertRaises(ValueError):
                        grant.request(EXECUTABLE, wrong)
                self.assertEqual(grant.request(EXECUTABLE, "/usr/bin/" + name), (1, ""))
                access.assert_called_with("/usr/bin/" + name, os.X_OK, effective_ids=True)
                with self.assertRaises(ValueError):
                    grant.request(EXECUTABLE, "/bin/" + name)
            self.assertEqual(access.call_count, 2)
        for path in ("/state/image-generation.json", "/state/audio-generation.json"):
            self.assertEqual(grant.request(EXISTS, path), (0, ""))
        self.assertEqual(grant.settings_evidence()["published_bytes"], 176)
        with self.assertRaises(ValueError):
            grant.request(EXISTS, "/state/audio-generation.json")
        self.first_launch.close()
        with grant.reopen() as second:
            self.assertFalse(second.engine_active)
            with self.assertRaises(ValueError):
                second.engine_manifest("/state/vendor/beholdd/manifest.json", 65536)

    def test_engine_checks_bin_only_after_missing_or_non_executable_tool(self):
        grant = self.engine_tools()
        with patch("os.path.isfile", side_effect=[True, True, False, False]), \
                patch("os.access", side_effect=[False, True]):
            self.assertEqual(grant.request(EXECUTABLE, "/usr/bin/git"), (0, ""))
            with self.assertRaises(ValueError):
                grant.request(EXECUTABLE, "/usr/bin/gh")
            self.assertEqual(grant.request(EXECUTABLE, "/bin/git"), (1, ""))
            self.assertEqual(grant.request(EXECUTABLE, "/usr/bin/gh"), (0, ""))
            self.assertEqual(grant.request(EXECUTABLE, "/bin/gh"), (0, ""))
        self.assertEqual(grant.request(EXISTS, "/state/image-generation.json"), (0, ""))
        (self.state / "audio-generation.json").touch()
        with self.assertRaises(ValueError):
            grant.request(EXISTS, "/state/audio-generation.json")
        with self.assertRaises(ValueError):
            grant.settings_evidence()

    def finish_first_launch(self):
        grant = self.create_store()
        self.prepare_migration(grant)
        self.assertEqual(grant.write_settings(STORE_PATH, MIGRATION_STORE, True), (1, ""))
        self.first_evidence = grant.settings_evidence()
        with self.assertRaises(ValueError):
            grant.reopen()
        self.first_launch.close()
        self.assertFalse(grant.settings_locked)
        return grant

    def lock_existing_settings(self, grant):
        self.assertEqual(grant.request(EXISTS, "/state"), (0, ""))
        self.assertEqual(grant.request(MKDIR, "/state"),
                         (0, "file.create_private_directory: entry already exists"))
        self.assertEqual(grant.request(PRIVATE, "/state"), (1, ""))
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, LOCK, True)
        self.assertEqual(grant.request(ACQUIRE, LOCK)[1], "")
        if grant.recovery_pending:
            path = self.history_file
            read = "file.read_regular_bytes"
            with self.assertRaises(ValueError):
                grant.recover_history(read, path, 32505856)
            self.assertEqual(grant.recover_history(EXISTS, path, 0), (1, ""))
            self.assertEqual(grant.recover_history("file.is_private_regular_file", path, 0), (1, ""))
            for target, limit in ((path, 768), ("/state/user.json", 32505856)):
                with self.assertRaises(ValueError):
                    grant.recover_history(read, target, limit)
            self.assertEqual(grant.recover_history(read, path, 32505856), (self.history_body, ""))
            self.assertFalse(grant.recovery_pending)
            with self.assertRaises(ValueError):
                grant.recover_history(read, path, 32505856)
        root = identity(self.state)
        self.assertEqual(grant.request(INSPECT, "/state"), (root, ""))
        args = ("/state", root, CATALOG)
        self.assertEqual(grant.catalog(PROBE, *args), "directory")
        with self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertEqual(grant.request(PRIVATE, CATALOG_PATH), (1, ""))
        folder = identity(self.state / CATALOG)
        self.assertEqual(grant.request(INSPECT, CATALOG_PATH), (folder, ""))
        self.assertEqual(grant.request(INSPECT, "/state"), (root, ""))
        self.assertEqual(grant.list_catalog(CATALOG_PATH, folder, "", 4096), [])
        self.check_missing_pensieve(grant)
        self.assertEqual(grant.request(INSPECT, VENDOR), (0, VENDOR_ERROR))
        for name in ("ny-tools.json", "tasks.json"):
            self.assertEqual(grant.catalog(PROBE, "/state", root, name), "missing")
        grant.read_idle("/state", root, IDLE, 4096)
        self.assertEqual(grant.request(EXISTS, SCHEDULE), (0, ""))
        grant.journal_ready()
        args = ("/state", root, SETTINGS)
        self.assertEqual(grant.catalog(PROBE, *args), "directory")
        with self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertEqual(grant.catalog(INSPECT_CHILD, *args), identity(self.state / SETTINGS))
        self.assertEqual(grant.request(PRIVATE, SETTINGS_PATH), (1, ""))
        with self.assertRaises(ValueError):
            grant.request(ACQUIRE, SETTINGS_LOCK, True)
        token, error = grant.request(ACQUIRE, SETTINGS_LOCK)
        self.assertEqual(error, "")
        self.assertNotEqual(token, self.settings_token)
        return token

    def test_settings_restart_requires_a_completed_closed_migration(self):
        with self.assertRaises(ValueError), StateGrant(self.parent, "settings-reopen"):
            pass
        first = self.create_store()
        self.assertEqual(first.settings_evidence()["published_bytes"], 70)
        self.first_launch.close()
        with self.assertRaises(ValueError):
            first.reopen()
        with self.assertRaises(ValueError), StateGrant(self.parent, "settings-reopen"):
            pass

    def test_settings_restart_reacquires_locks_and_verifies_existing_store_without_writes(self):
        first = self.finish_first_launch()
        second = first.reopen()
        with self.assertRaises(ValueError):
            first.reopen()
        with patch("os.write", side_effect=AssertionError("unexpected write")), \
                patch("os.mkdir", side_effect=AssertionError("unexpected mkdir")), second:
            token = self.lock_existing_settings(second)
            with self.assertRaises(ValueError):
                second.settings_evidence()
            with self.assertRaises(ValueError):
                second.settings_lock_held(token)
            self.assertEqual(second.private_settings(STORE_PATH), (1, ""))
            self.assertEqual(second.read_settings(STORE_PATH, 262144), MIGRATION_STORE)
            with self.assertRaises(ValueError):
                second.settings_digest(INITIAL_BODY)
            self.assertEqual(second.settings_digest(MIGRATION_BODY), MIGRATION_STORE[-64:].decode())
            self.assertEqual(second.settings_digest(MIGRATION_STORE), self.first_evidence["published_sha256"])
            with self.assertRaises(ValueError):
                second.settings_lock_held(self.settings_token)
            with self.assertRaises(ValueError):
                first.settings_lock_held(token)
            with self.assertRaises(ValueError):
                second.request("file.release_file_lock", str(token))
            for _ in range(5):
                self.assertEqual(second.settings_lock_held(token), (1, ""))
            for data, replace in ((INITIAL_STORE, False), (MIGRATION_STORE, True)):
                with self.assertRaises(ValueError):
                    second.write_settings(STORE_PATH, data, replace)
            self.assertEqual(second.settings_evidence(), self.first_evidence)
            with (self.store.parent / "settings.lock").open("r+") as lock, self.assertRaises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(ValueError):
            second.settings_lock_held(token)
        with self.assertRaises(ValueError):
            second.reopen()
        with self.assertRaises(ValueError), second:
            pass

    def test_settings_restart_rejects_replaced_store_with_identical_bytes(self):
        second = self.finish_first_launch().reopen()
        self.store.rename(self.state / "previous")
        self.store.write_bytes(MIGRATION_STORE)
        self.store.chmod(0o600)
        with self.assertRaises(ValueError), second:
            pass
        self.assertEqual(self.store.read_bytes(), MIGRATION_STORE)

    def test_settings_restart_rejects_lost_lock_without_recreation(self):
        second = self.finish_first_launch().reopen()
        lock = self.store.parent / "settings.lock"
        lock.unlink()
        with self.assertRaises(ValueError), second:
            pass
        self.assertFalse(lock.exists())

    def test_settings_restart_rejects_changed_file_before_read(self):
        with self.finish_first_launch().reopen() as second:
            self.lock_existing_settings(second)
            self.assertEqual(second.private_settings(STORE_PATH), (1, ""))
            self.store.write_bytes(MIGRATION_STORE[:-1] + b"x")
            with self.assertRaises(ValueError):
                second.read_settings(STORE_PATH, 262144)

    def test_settings_restart_rejects_changed_catalog(self):
        second = self.finish_first_launch().reopen()
        (self.state / CATALOG / "unexpected").touch()
        with self.assertRaises(ValueError), second:
            pass

    def test_settings_restart_does_not_adopt_a_busy_server_lock(self):
        second = self.finish_first_launch().reopen()
        with self.lock.open("r+") as contender, second:
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(second.request(PRIVATE, "/state"), (1, ""))
            self.assertEqual(second.request(ACQUIRE, LOCK), BUSY)
            self.assertFalse(second.locked)

    def test_settings_restart_refuses_substituted_root_and_symlink(self):
        second = self.finish_first_launch().reopen()
        self.state.rename(self.parent / "original")
        self.state.symlink_to(self.parent / "original", target_is_directory=True)
        with self.assertRaises(ValueError), second:
            pass
        self.assertTrue(self.state.is_symlink())

    def test_startup_executable_checks_and_verified_publication(self):
        grant, args = self.probe_catalog()
        for path in ("/usr/bin/git", "/bin/git"):
            expected = os.path.isfile(path) and os.access(path, os.X_OK, effective_ids=True)
            self.assertEqual(grant.request(EXECUTABLE, path), (int(expected), ""))
        for op, name in ((EXECUTABLE, "/usr/bin/sh"), (EXECUTABLE, "git"), (INSPECT, str(self.state))):
            with self.assertRaises(ValueError):
                grant.request(op, name)
        self.assertEqual(grant.request(EXISTS, "/state/update-settings.json"), (0, ""))
        synced = []
        sync = os.fsync

        def record(fd):
            synced.append(os.fstat(fd))
            sync(fd)

        target = self.state / CATALOG
        with patch("os.fsync", side_effect=record):
            self.assertEqual(grant.catalog(CREATE, *args), identity(target))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual(len(synced), 2)
        self.assertTrue(os.path.samestat(synced[0], target.stat()))
        self.assertTrue(os.path.samestat(synced[1], self.state.stat()))
        self.assertEqual(set(self.state.iterdir()), {target, self.lock})
        grant.request(INSPECT, "/state")
        for op in (PROBE, CREATE):
            with self.assertRaises(ValueError):
                grant.catalog(op, *args)

    def test_catalog_is_startup_only(self):
        grant = self.lock_startup("listener")
        for op, name in ((INSPECT, "/state"), (EXECUTABLE, "/bin/git")):
            with self.assertRaises(ValueError):
                grant.request(op, name)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", identity(self.state), CATALOG)

    def test_catalog_requires_exact_names_identity_and_order(self):
        grant = self.lock_startup()
        root = identity(self.state)
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", root, CATALOG)
        grant.request(INSPECT, "/state")
        for entry in ((PROBE, str(self.state), root, CATALOG), (PROBE, "/state", "1:2", CATALOG),
                      (PROBE, "/state", root, "../model-downloads"), (MKDIR, "/state", root, CATALOG),
                      (CREATE, "/state", root, CATALOG)):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                grant.catalog(*entry)
        self.assertEqual(grant.catalog(PROBE, "/state", root, CATALOG), "missing")
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", root, CATALOG)
        with self.assertRaises(ValueError):
            grant.catalog(CREATE, "/state", root + "0", CATALOG)
        self.assertEqual(list(self.state.iterdir()), [self.lock])

    def test_catalog_rejects_replaced_lock_and_replaced_root(self):
        grant, args = self.probe_catalog()
        self.lock.rename(self.state / "original")
        self.lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            grant.request(INSPECT, "/state")
        with self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.lock.unlink()
        (self.state / "original").rename(self.lock)
        self.state.rename(self.parent / "retired")
        self.state.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertFalse((self.parent / "retired" / CATALOG).exists())
        self.assertFalse((self.state / CATALOG).exists())

    def test_existing_or_broken_symlink_is_never_missing(self):
        grant = self.lock_startup()
        grant.request(INSPECT, "/state")
        (self.state / CATALOG).symlink_to(self.parent / "does-not-exist")
        with self.assertRaises(ValueError):
            grant.catalog(PROBE, "/state", identity(self.state), CATALOG)
        self.assertTrue((self.state / CATALOG).is_symlink())

    def test_concurrent_empty_directory_is_never_clobbered(self):
        grant, args = self.probe_catalog()
        target = self.state / CATALOG
        original = []

        def race(fd):
            target.mkdir(mode=0o700)
            original.append(target.stat())

        with patch("os.fsync", side_effect=race), self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertTrue(os.path.samestat(target.stat(), original[0]))
        self.assertEqual(set(self.state.iterdir()), {target, self.lock})

    def test_failed_directory_sync_removes_only_the_staged_child(self):
        grant, args = self.probe_catalog()
        with patch("os.fsync", side_effect=OSError), self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertEqual(list(self.state.iterdir()), [self.lock])
        with self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)

    def test_directory_moved_during_parent_sync_is_not_reported_as_created(self):
        grant, args = self.probe_catalog()
        target = self.state / CATALOG

        def race(fd):
            if os.path.samestat(os.fstat(fd), self.state.stat()):
                target.rename(self.state / "moved")
                target.mkdir(mode=0o700)

        with patch("os.fsync", side_effect=race), self.assertRaises(ValueError):
            grant.catalog(CREATE, *args)
        self.assertTrue(target.is_dir())
        self.assertTrue((self.state / "moved").is_dir())
