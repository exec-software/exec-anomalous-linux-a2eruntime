# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Observe two consecutive health requests on each of two isolated Linux launches."""

from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


HOST = "127.0.0.1"
BODY = b"antimatter-next"


def _exchange(port):
    request = (f"GET /healthz HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
               "Connection: close\r\n\r\n").encode("ascii")
    response = bytearray()
    deadline = time.monotonic() + 15
    with socket.create_connection((HOST, port), timeout=5) as client:
        client_port = client.getsockname()[1]
        client.sendall(request)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Linux did not finish the health response")
            client.settimeout(remaining)
            part = client.recv(1025 - len(response))
            if not part:
                break
            response.extend(part)
            if len(response) > 1024:
                raise ValueError("Linux health response exceeded 1024 bytes")
    head, separator, body = bytes(response).partition(b"\r\n\r\n")
    status, *headers = head.split(b"\r\n")
    lengths = [line.partition(b":")[2].strip() for line in headers
               if line.partition(b":")[0].lower() == b"content-length"]
    if (not separator or status != b"HTTP/1.1 200 OK" or body != BODY or lengths != [b"15"]
            or any(line.lower().startswith(b"transfer-encoding:") for line in headers)):
        raise ValueError("Unexpected Linux health response")
    return {"client_port": client_port, "status": 200, "client_eof": True,
            "request_bytes": len(request), "request_sha256": sha256(request).hexdigest(),
            "response_bytes": len(response), "response_sha256": sha256(response).hexdigest(),
            "body_bytes": len(body), "body_sha256": sha256(body).hexdigest()}


def _run(linux, port):
    # Enter the new namespace only in this short-lived child. The comparison
    # process retains its own network and may already have worker threads.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from a2e.probe import private_loopback
    private_loopback()
    root = Path.cwd()
    if (os.environ.get("HOME") != str(root / "home")
            or os.environ.get("ANTIMATTER_STATE_DIR") != str(root / "state")
            or "ANTIMATTER_READY_TOKEN" in os.environ):
        raise ValueError("Expected the disposable Linux test environment")
    if not port:
        with socket.socket() as reservation:
            reservation.bind((HOST, 0))
            port = reservation.getsockname()[1]
    data = linux / "share/antimatter"
    command = [linux / "bin/nilinterpreter", "--no-ai", "--memory-mode=safe", data / "server.nil", "--"]
    env = dict(os.environ, ANTIMATTER_PORT=str(port), ANTIMATTER_RENDERER_DIR=str(data / "renderer"))
    process = subprocess.Popen(command, env=env, stdout=sys.stderr)
    try:
        # Wait for LISTEN without spending an extra request on readiness.
        endpoint = f"0100007F:{port:04X}"
        deadline = time.monotonic() + 90
        while True:
            if process.poll() is not None:
                raise RuntimeError(f"Linux exited before listening ({process.returncode})")
            rows = Path("/proc/net/tcp").read_text().splitlines()[1:]
            if any(row.split()[1] == endpoint and row.split()[3] == "0A" for row in rows):
                break
            if time.monotonic() >= deadline:
                raise TimeoutError("Linux listener unavailable")
            time.sleep(0.1)
        first = _exchange(port)
        second = _exchange(port)
        if process.poll() is not None or first["client_port"] == second["client_port"]:
            raise RuntimeError("Expected one Linux server and two distinct health connections")
        if first["response_sha256"] != second["response_sha256"]:
            raise ValueError("Linux health response changed between requests")
        return {"pid": process.pid, "port": port, "exchanges": [first, second]}
    finally:
        process.kill()
        process.wait(timeout=5)


def check_linux(linux: Path, *, ports=None):
    """Match the guest's two Host ports if provided, reusing only our own profile."""
    linux = linux.resolve(strict=True)
    if ports is None:
        ports = (0, 0)
    elif len(ports) != 2 or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("Expected a fresh and a restart port")
    with tempfile.TemporaryDirectory(prefix="a2e-repeat-linux-") as folder:
        root = Path(folder).resolve()
        home = root / "home"
        paths = {"HOME": home, "TMPDIR": root / "tmp", "XDG_RUNTIME_DIR": root / "runtime",
                 "ANTIMATTER_STATE_DIR": root / "state"}
        for kind in ("cache", "config", "data", "state"):
            paths[f"XDG_{kind.upper()}_HOME"] = home / kind
        for path in paths.values():
            path.mkdir(mode=0o700)
        env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "ANTIMATTER_KEYRING": "off", **paths}
        runs = []
        settings = root / "state/dimension-settings/settings.bin"
        for phase, port in zip(("fresh", "restart"), ports):
            command = [sys.executable, "-I", "-B", Path(__file__).resolve(), "--worker", linux, str(port)]
            worker = subprocess.Popen(command, cwd=root, env=env, start_new_session=True,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                output, diagnostics = worker.communicate(timeout=130)
            except BaseException:
                try:
                    os.killpg(worker.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                worker.wait(timeout=5)
                raise
            if worker.returncode:
                raise RuntimeError(f"Linux {phase} health check failed ({worker.returncode})\n"
                                   + diagnostics.decode(errors="replace"))
            published = settings.read_bytes()
            runs.append({"phase": phase, **json.loads(output),
                         "settings_bytes": len(published), "settings_sha256": sha256(published).hexdigest()})
            if phase == "fresh":
                saved = published
            elif not saved or published != saved:
                raise ValueError("Linux did not retain the fresh settings after restart")
        return runs


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]))))
    elif len(sys.argv) == 2:
        print(json.dumps(check_linux(Path(sys.argv[1])), indent=2))
    else:
        sys.exit("Usage: python3 -B tests/repeat_linux.py LINUX_BUNDLE")
