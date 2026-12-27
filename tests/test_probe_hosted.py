# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise paired-server admission, HTTP checks and cleanup without a release."""

import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from a2e import probe_hosted as hosted
from a2e.reliquary import snapshot


def digest(data):
    return sha256(data).hexdigest()


class HostedTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bundle = self.root / "bundle"
        (self.bundle / "bin").mkdir(parents=True)
        (self.bundle / "bin/nilinterpreter").write_bytes(b"interpreter")
        self.files = {"index.html": memoryview(b"index"), "assets/app.js": memoryview(b"script")}
        self.report = {"roles": {"server": {"sha256": digest(b"edition")}},
                       "runtime": {"bin/nilinterpreter": digest(b"interpreter")},
                       "renderer": {name: digest(body) for name, body in self.files.items()}}
        self.server = hosted.HostedServer(self.bundle, self.root, self.report, self.files, snapshot)
        self.network = self.enterContext(patch.object(hosted.socket, "if_nameindex", return_value=[(1, "lo")]))
        self.deliver = self.enterContext(patch.object(hosted.subprocess, "run", side_effect=self.delivery))
        self.spawn = self.enterContext(patch.object(hosted.subprocess, "Popen"))
        self.process = self.spawn.return_value
        self.process.poll.return_value = None
        self.process.wait.return_value = -signal.SIGTERM
        self.kill = self.enterContext(patch.object(hosted.os, "killpg"))
        self.http = self.enterContext(patch.object(hosted, "HTTPConnection"))
        self.enterContext(patch.object(hosted.secrets, "token_hex", return_value="challenge"))
        self.values = {"setup:get": {"showOnStartup": True}, "surface:get": "test surface",
                       "surface:open-layout": {"version": 2, "values": {}}, "user:get": {"name": "test"}}
        self.responses = [self.reply(b"challenge"), self.reply(b"index")]
        self.responses += [self.reply(json.dumps({"ok": True, "result": v}).encode()) for v in self.values.values()]
        self.http.return_value.getresponse.side_effect = iter(self.responses)

    @staticmethod
    def delivery(command, **options):
        command[-1].write_bytes(b"edition")
        return subprocess.CompletedProcess(command, 0)

    @staticmethod
    def reply(data, status=200):
        reply = Mock(status=status)
        reply.read.side_effect = lambda n: data[:n]
        return reply

    def test_sealed_inputs_clean_environment_and_read_only_bridge(self):
        with patch.dict(os.environ, HF_TOKEN="secret", ANTIMATTER_BUNDLE_DIR="/outside", DBUS_SESSION_BUS_ADDRESS="bus"):
            with self.server as server:
                args, options = self.spawn.call_args
                env = options["env"]
                self.assertEqual(args[0][1:3], ["--no-ai", "--memory-mode=safe"])
                self.assertTrue(options["start_new_session"])
                for fd, expected in zip(options["pass_fds"], (b"interpreter", b"edition"), strict=True):
                    self.assertEqual(os.pread(fd, 64, 0), expected)
                    self.assertTrue(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & fcntl.F_SEAL_WRITE)
                self.assertFalse({"HF_TOKEN", "ANTIMATTER_BUNDLE_DIR", "DBUS_SESSION_BUS_ADDRESS"} & env.keys())
                self.assertEqual(env["ANTIMATTER_KEYRING"], "off")
                self.assertEqual(env["HOME"], str(options["cwd"]))
                self.assertFalse((options["cwd"] / "server.nil").exists())
                self.assertEqual((Path(env["ANTIMATTER_RENDERER_DIR"]) / "assets/app.js").read_bytes(), b"script")
                self.assertEqual(server.address, "http://127.0.0.1:" + env["ANTIMATTER_PORT"] + "/")
                with self.assertRaises(ValueError):
                    server.receipt()
        receipt = json.loads(json.dumps(server.receipt()))
        self.assertTrue(receipt["reaped"] and receipt["state_removed"] and receipt["health"]["token_verified"])
        self.assertEqual(receipt["bridge"], {k: {"status": 200, "value": v} for k, v in self.values.items()})
        self.assertEqual(receipt["index_sha256"], digest(b"index"))
        self.assertNotIn("challenge", json.dumps(receipt))
        requests = self.http.return_value.request.call_args_list
        self.assertEqual([r.args[:2] for r in requests], [("GET", "/healthz"), ("GET", "/")] +
                         [("POST", "/api/bridge")] * 4)
        for request, channel in zip(requests[2:], self.values, strict=True):
            self.assertEqual(json.loads(request.args[2]), {"channel": channel, "args": []})
            self.assertEqual(request.args[3]["Origin"], server.address[:-1])
        self.assert_clean()

    def assert_clean(self):
        self.kill.assert_called_once_with(self.process.pid, signal.SIGTERM)
        self.process.wait.assert_called()
        self.assertEqual(list(self.root.iterdir()), [self.bundle])

    def test_requires_loopback_and_the_signed_interpreter(self):
        self.network.return_value = [(1, "lo"), (2, "eth0")]
        with self.assertRaisesRegex(ValueError, "loopback"):
            self.server.__enter__()
        self.network.return_value = [(1, "lo")]
        (self.bundle / "bin/nilinterpreter").write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "interpreter"):
            self.server.__enter__()
        self.deliver.assert_not_called()
        self.spawn.assert_not_called()

    def test_rejects_wrong_edition_before_start(self):
        self.report["roles"]["server"]["sha256"] = digest(b"wrong")
        with self.assertRaisesRegex(ValueError, "server identity"):
            self.server.__enter__()
        self.spawn.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [self.bundle])

    def test_no_unsafe_or_changed_renderer_projection(self):
        for i, name in enumerate(("../escape", "/abs", "a//b", "assets/./script", "assets/changed.js")):
            files = {**self.files, name: b"bad"}
            inventory = {**self.report["renderer"], name: digest(b"bad" if i < 4 else b"other")}
            with self.subTest(name=name), self.assertRaises(ValueError):
                hosted._renderer(self.root / str(i), files, inventory)
        self.assertFalse((self.root / "escape").exists())

    def test_refuses_wrong_health_token_and_cleans_before_entering(self):
        self.responses[0] = self.reply(b"different")
        with self.assertRaisesRegex(ValueError, "token"):
            self.server.__enter__()
        self.assertEqual(self.http.call_count, 1)
        self.assert_clean()

    def test_never_accepts_a_redirect_or_false_bridge_success(self):
        for bad in (self.reply(b"{}", 302), self.reply(b'{"ok":false,"result":{}}'),
                    self.reply(b'{"ok":true}'), self.reply(b" " * 65537)):
            self.http.return_value.getresponse.side_effect = [*self.responses[:2], bad]
            with self.assertRaises(ValueError):
                hosted._verify(self.process, 1, "challenge", b"index")
        with self.assertRaises(ValueError):
            hosted._request(1, "/api/bridge", 64, "setup:complete")

    def test_desktop_failure_also_reaps_server(self):
        with self.assertRaisesRegex(RuntimeError, "desktop"):
            with self.server:
                raise RuntimeError("desktop failed")
        self.assert_clean()
