# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Explicit mixed-mode comparison against the signed Linux-hosted server.

The launcher has already admitted the image and isolated the network. The
desktop connects to the real application's full HTTP service. Only this
supervisor's checks are restricted to the four startup reads below.
"""

from contextlib import ExitStack
import ctypes
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import time


_HOST = "127.0.0.1"
_CHANNELS = ("setup:get", "surface:get", "surface:open-layout", "user:get")
_LIMIT = 128 << 20


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _parent_guard():
    # This launcher is single-threaded and has not started the WebView yet.
    # The task's private server must also die if the supervisor is killed.
    parent = os.getpid()
    prctl = ctypes.CDLL(None).prctl

    def guard():
        if prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:  # PR_SET_PDEATHSIG
            os._exit(125)
    return guard


def _renderer(directory, files, inventory):
    _require(0 < len(files) <= 4096 and files.keys() == inventory.keys()
             and "index.html" in files and files["index.html"], "wrong hosted renderer inventory")
    directory.mkdir(mode=0o700)
    total = 0
    for name, data in files.items():
        total += memoryview(data).nbytes
        _require(total <= _LIMIT and 0 < len(name) <= 512 and all(
            re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part) for part in name.split("/")
        ), "invalid hosted renderer path or size")
        _require(sha256(data).hexdigest() == inventory[name], "hosted renderer identity mismatch")
        target = directory / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as out:
            out.write(data)


def _request(port, target, limit, channel=None):
    connection = HTTPConnection(_HOST, port, timeout=2)
    try:
        headers = {"Connection": "close"}
        if channel is None:
            connection.request("GET", target, headers=headers)
        else:
            _require(channel in _CHANNELS and target == "/api/bridge", "unexpected hosted read")
            headers.update({"Content-Type": "application/json", "Origin": f"http://{_HOST}:{port}"})
            connection.request("POST", target, json.dumps({"channel": channel, "args": []}), headers)
        response = connection.getresponse()
        _require(response.status == 200, f"hosted {channel or target} returned {response.status}")
        data = response.read(limit + 1)
        _require(len(data) <= limit, "oversized hosted response")
        return response.status, data
    except HTTPException as exc:
        raise ValueError("invalid hosted HTTP response") from exc
    finally:
        connection.close()


def _verify(process, port, token, index):
    # Compiling the cold server edition can overlap the comparison build.
    # Keep this inside the desktop driver's 150-second end-to-end deadline.
    deadline = time.monotonic() + 75
    while True:
        _require(process.poll() is None, "hosted server exited before readiness")
        _require(time.monotonic() < deadline, "hosted server readiness timeout")
        try:
            status, body = _request(port, "/healthz", len(token))
            break
        except ConnectionRefusedError:
            time.sleep(0.05)
    _require(body == token.encode("ascii"), "wrong hosted readiness token")
    evidence = {"health": {"status": status, "token_verified": True}, "bridge": {}}
    _, page = _request(port, "/", len(index))
    _require(page == index, "hosted entry differs from the signed renderer")
    evidence["index_sha256"] = sha256(page).hexdigest()
    for channel in _CHANNELS:
        status, body = _request(port, "/api/bridge", 64 << 10, channel)
        answer = json.loads(body)
        _require(type(answer) is dict and set(answer) == {"ok", "result"} and answer["ok"] is True
                 and isinstance(answer["result"], str if channel == "surface:get" else dict),
                 f"invalid hosted response for {channel}")
        evidence["bridge"][channel] = {"status": status, "value": answer["result"]}
    return evidence


class HostedServer:
    """One signed Linux interpreter and server edition with a disposable profile."""

    def __init__(self, bundle, root, report, files, snapshot):
        self.bundle, self.root, self.report = bundle, root, report
        self.files, self.snapshot = files, snapshot
        self._evidence = {"execution": "linux-hosted-nil"}

    def __enter__(self):
        # Lazy import also works in the installed, flat libexec directory.
        if __package__:
            from .probe import memory_file
        else:
            from a2e_probe import memory_file

        _require(not hasattr(self, "_scratch"), "hosted server already used")
        _require([name for _, name in socket.if_nameindex()] == ["lo"],
                 "hosted server requires isolated loopback")
        interpreter = self.snapshot(self.bundle / "bin/nilinterpreter", _LIMIT)
        digest = sha256(interpreter).hexdigest()
        _require(digest == self.report["runtime"]["bin/nilinterpreter"], "hosted interpreter identity mismatch")
        with ExitStack() as resources:
            scratch = self._scratch = Path(resources.enter_context(
                tempfile.TemporaryDirectory(prefix="hosted-", dir=self.root)))
            renderer = scratch / "renderer"
            _renderer(renderer, self.files, self.report["renderer"])
            # No inherited secrets, keyring, system bus, tool search path, SDK,
            # update helper, bundle directory or user's desktop session.
            env = dict(HOME=str(scratch), TMPDIR=str(scratch), PATH=str(scratch / "no-tools"),
                       LANG="C.UTF-8", XDG_DATA_HOME=str(scratch / "data"), XDG_CACHE_HOME=str(scratch / "cache"),
                       XDG_CONFIG_HOME=str(scratch / "config"), XDG_STATE_HOME=str(scratch / "xdg-state"),
                       XDG_RUNTIME_DIR=str(scratch), ANTIMATTER_KEYRING="off",
                       ANTIMATTER_RENDERER_DIR=str(renderer), ANTIMATTER_STATE_DIR=str(scratch / "state"))
            data = self.root / "share/antimatter"
            edition = scratch / "server.nil"
            delivery = subprocess.run(
                [self.bundle / "bin/a2e", self.root / "antimatter-next.an", "server",
                 data / "server.nil.lz4", data / "server.anpg", edition],
                cwd=scratch, env=env, timeout=15, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, umask=0o077)
            _require(delivery.returncode == 0, "hosted server ANPG delivery failed")
            raw = self.snapshot(edition, 64 << 20)
            edition.unlink()
            server = sha256(raw).hexdigest()
            _require(server == self.report["roles"]["server"]["sha256"], "hosted server identity mismatch")
            exe = resources.enter_context(memory_file("nilinterpreter", interpreter))
            nil = resources.enter_context(memory_file("server.nil", raw))
            token = secrets.token_hex(24)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                reservation.bind((_HOST, 0))
                port = reservation.getsockname()[1]
                self.address = f"http://{_HOST}:{port}/"
                env.update(ANTIMATTER_PORT=str(port), ANTIMATTER_READY_TOKEN=token)
            process = subprocess.Popen([f"/proc/self/fd/{exe}", "--no-ai", "--memory-mode=safe",
                                        f"/proc/self/fd/{nil}"], cwd=scratch, env=env, pass_fds=(exe, nil),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       start_new_session=True, preexec_fn=_parent_guard(), umask=0o077)
            resources.callback(self._stop, process)
            self._evidence.update(address=self.address, sha256=server, interpreter_sha256=digest)
            self._evidence.update(_verify(process, port, token, self.files["index.html"]))
            self._resources = resources.pop_all()
        return self

    def _stop(self, process):
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=3)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
        self._evidence.update(returncode=process.wait(timeout=3), reaped=True)

    def __exit__(self, kind, value, traceback):
        self._resources.close()
        self._evidence["state_removed"] = not self._scratch.exists()
        if kind is None:
            _require(self._evidence["state_removed"] and self._evidence["returncode"] == -signal.SIGTERM,
                     "unexpected hosted server exit or cleanup failure")

    def receipt(self):
        _require("state_removed" in self._evidence, "hosted server still active")
        return self._evidence
