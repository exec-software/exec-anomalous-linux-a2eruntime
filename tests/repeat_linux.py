# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Observe two health requests or one renderer request per isolated Linux launch."""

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
INDEX_LIMIT = 2048
INDEX_MTIME_NS = 1_700_000_000_000_000_000


def _snapshot(path):
    st = path.lstat()
    return (st.st_dev, st.st_ino, st.st_mode, st.st_mtime_ns, path.read_bytes())


def _seed_renderer(root, linux, setup):
    if not isinstance(setup, bytes) or not setup:
        raise ValueError("Expected the guest's setup bytes")
    with (linux / "share/antimatter/renderer/index.html").open("rb") as source:
        index = source.read(INDEX_LIMIT + 1)
    if not 0 < len(index) <= INDEX_LIMIT:
        raise ValueError("Invalid Linux index size")
    # Match the guest's Last-Modified metadata without touching the release.
    (root / "renderer").mkdir(mode=0o700)
    page, seed = root / "renderer/index.html", root / "state/setup.json"
    for path, data in ((page, index), (seed, setup)):
        path.touch(mode=0o600, exist_ok=False)
        path.write_bytes(data)
    os.utime(page, ns=(INDEX_MTIME_NS, INDEX_MTIME_NS))
    return {path: _snapshot(path) for path in (page, seed)}


def _exchange(port, *, index=None):
    path, expected, limit = ("/healthz", BODY, 1024) if index is None else ("/", index, 2816)
    if not 0 < len(expected) <= INDEX_LIMIT:
        raise ValueError("Invalid expected Linux response size")
    request = (f"GET {path} HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
               "Connection: close\r\n\r\n").encode("ascii")
    response = bytearray()
    deadline = time.monotonic() + 15
    with socket.create_connection((HOST, port), timeout=5) as client:
        client_port = client.getsockname()[1]
        client.sendall(request)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Linux did not finish the {path} response")
            client.settimeout(remaining)
            part = client.recv(limit + 1 - len(response))
            if not part:
                break
            response.extend(part)
            if len(response) > limit:
                raise ValueError(f"Linux {path} response exceeded {limit} bytes")
    head, separator, body = bytes(response).partition(b"\r\n\r\n")
    status, *headers = head.split(b"\r\n")
    lengths = [line.partition(b":")[2].strip() for line in headers
               if line.partition(b":")[0].lower() == b"content-length"]
    if (not separator or status != b"HTTP/1.1 200 OK" or body != expected
            or lengths != [str(len(expected)).encode("ascii")]
            or any(line.lower().startswith(b"transfer-encoding:") for line in headers)):
        raise ValueError(f"Unexpected Linux {path} response")
    return {"client_port": client_port, "status": 200, "client_eof": True,
            "request_bytes": len(request), "request_sha256": sha256(request).hexdigest(),
            "response_bytes": len(response), "response_sha256": sha256(response).hexdigest(),
            "body_bytes": len(body), "body_sha256": sha256(body).hexdigest()}


def _run(linux, port, *, renderer=False):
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
    directory = (root if renderer else data) / "renderer"
    index = (directory / "index.html").read_bytes() if renderer else None
    command = [linux / "bin/nilinterpreter", "--no-ai", "--memory-mode=safe", data / "server.nil", "--"]
    env = dict(os.environ, ANTIMATTER_PORT=str(port), ANTIMATTER_RENDERER_DIR=str(directory))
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
        exchanges = [_exchange(port, index=index) for _ in range(1 if renderer else 2)]
        if process.poll() is not None or len({e["client_port"] for e in exchanges}) != len(exchanges):
            raise RuntimeError("Expected one Linux server and distinct client connections")
        if len({e["response_sha256"] for e in exchanges}) != 1:
            raise ValueError("Linux health response changed between requests")
        return {"pid": process.pid, "port": port, "exchanges": exchanges}
    finally:
        process.kill()
        process.wait(timeout=5)


def check_linux(linux: Path, *, ports=None, setup=None):
    """Supply setup bytes for a single GET / per launch, otherwise use two health requests."""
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
        snapshots = _seed_renderer(root, linux, setup) if setup is not None else {}
        env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "ANTIMATTER_KEYRING": "off", **paths}
        runs = []
        settings = root / "state/dimension-settings/settings.bin"
        for phase, port in zip(("fresh", "restart"), ports):
            mode = "--renderer-worker" if setup is not None else "--worker"
            command = [sys.executable, "-I", "-B", Path(__file__).resolve(), mode, linux, str(port)]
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
                raise RuntimeError(f"Linux {phase} HTTP check failed ({worker.returncode})\n"
                                   + diagnostics.decode(errors="replace"))
            for path, before in snapshots.items():
                if _snapshot(path) != before:
                    raise ValueError(f"Linux {phase} changed {path.name}")
            published = settings.read_bytes()
            runs.append({"phase": phase, **json.loads(output),
                         "settings_bytes": len(published), "settings_sha256": sha256(published).hexdigest()})
            if phase == "fresh":
                saved = published
            elif not saved or published != saved:
                raise ValueError("Linux did not retain the fresh settings after restart")
        return runs


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] in ("--worker", "--renderer-worker"):
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=sys.argv[1] == "--renderer-worker")))
    elif len(sys.argv) == 2:
        print(json.dumps(check_linux(Path(sys.argv[1])), indent=2))
    else:
        sys.exit("Usage: python3 -B tests/repeat_linux.py LINUX_BUNDLE")
