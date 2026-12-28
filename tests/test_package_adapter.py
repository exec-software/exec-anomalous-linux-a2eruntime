# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise the standalone WebView link without an installed SDK or display."""

from functools import partial
from hashlib import sha256
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from a2e import package


class WebViewAdapterTests(unittest.TestCase):
    def test_only_unreachable_ui_dependencies_may_be_absent(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdk = root / "build"
            src = root / "nilcompiler/src"
            stage = root / "stage"
            (sdk / "bin").mkdir(parents=True)
            (sdk / "bin/nilinterpreter").write_bytes(b"matching VM")
            (sdk / "CMakeCache.txt").write_text(f"CMAKE_HOME_DIRECTORY:INTERNAL={root}\n")
            src.mkdir(parents=True)
            # Both entry points share one SDK translation unit. Only the
            # embedded view requires a symbol from the optional UI runtime.
            (src / "webview_runtime.cpp").write_text(
                "int reserve_webview();\n"
                "int mount() { return reserve_webview(); }\n"
                "int window() { return 42; }\n")
            data = stage / "share/antimatter"
            data.mkdir(parents=True)
            for role in package.ROLES:
                (data / f"{role}.anpg").write_bytes(package.descriptor(role, 1))
            report = {"runtime": {"bin/nilinterpreter": sha256(b"matching VM").hexdigest()}}
            client = root / "probe_webview.cpp"
            with patch.dict(os.environ, {"NIL_SDK": str(sdk)}), patch.object(package, "NATIVE", root):
                client.write_text("int window(); int main() { return window() == 42 ? 0 : 1; }\n")
                package.install_probe(stage, report)
                adapter = stage / "libexec/probe-webview"
                subprocess.run([adapter], check=True)
                self.assertEqual(report["linux_probe"]["adapter_sha256"], sha256(adapter.read_bytes()).hexdigest())

                client.write_text("int mount(); int main() { return mount(); }\n")
                capture = partial(subprocess.run, stderr=subprocess.PIPE)
                with patch.object(subprocess, "run", capture), self.assertRaises(subprocess.CalledProcessError) as error:
                    package.install_probe(stage, report)
                self.assertIn(b"reserve_webview", error.exception.stderr)
