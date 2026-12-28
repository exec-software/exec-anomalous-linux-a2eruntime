# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Observe sequential HTTP requests on a single isolated Linux listener per launch."""

from email.utils import formatdate
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time


HOST = "127.0.0.1"
BODY = b"antimatter-next"
INDEX_LIMIT = 2048
ASSET_LIMIT = 2 * 1024 * 1024
INDEX_MTIME_NS = 1_700_000_000_000_000_000
SURFACE_BODIES = {
    "surface:get": b'{"ok":true,"result":"lambda"}',
    "surface:open-layout": b'{"ok":true,"result":{"version":0,"values":{}}}',
}
SURFACE_FILES = ["/state/desktop-surface.json", "/state/lambda-layout.json"]


def _snapshot(path):
    st = path.lstat()
    return (st.st_dev, st.st_ino, st.st_mode, st.st_mtime_ns, path.read_bytes())


def _member(asset, *, live=False):
    if asset is None:
        return "index.html"
    # Leave 60 bytes for GET /, the HTTP version, headers and a five-digit port.
    if (type(asset) is not str or len(asset) > 68 or
            not re.fullmatch(r"assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8}\.(?:js|css|ttf)", asset)
            or (not live and asset.endswith(".ttf"))):
        raise ValueError("Invalid Linux renderer asset name")
    return asset


def read_renderer(directory, asset, *, live=False):
    name = _member(asset, live=live)
    limit = INDEX_LIMIT if asset is None else ASSET_LIMIT
    # Hold each directory while opening its child. Never traverse a symlink
    # or wait on a special file while staging the reference response.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(directory, flags)
    try:
        if asset is not None:
            child = os.open("assets", flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(Path(name).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as source:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Expected a regular Linux renderer member")
            data = source.read(limit + 1)
    finally:
        os.close(parent)
    if not 0 < len(data) <= limit:
        raise ValueError("Invalid Linux index size" if asset is None else "Invalid Linux asset size")
    return data


def _targets(asset, members, *, live=False):
    """None requests the index. A session follows it with each signed asset in order."""
    if members is None and not live:
        _member(asset)
        return (asset,)
    if (asset is not None or type(members) is not list or not 1 <= len(members) <= 19
            or any(type(name) is not str for name in members)
            or len(set(members)) != len(members) or (not live and members != sorted(members))):
        raise ValueError("Expected ordered distinct Linux renderer assets")
    return (None, *(_member(name, live=live) for name in members))


def _static_members(order):
    """Exclude the two guest POSTs when staging files, keeping their live order on the wire."""
    if (type(order) is not list or not 3 <= len(order) <= 21 or any(type(n) is not str for n in order)
            or [name for name in order if name in SURFACE_BODIES] != list(SURFACE_BODIES)):
        raise ValueError("Expected surface:get followed by surface:open-layout")
    return [name for name in order if name not in SURFACE_BODIES]


def _seed_renderer(root, linux, setup, *, asset=None, members=None, live=False, first_run_profile=False):
    if not isinstance(setup, bytes) or not 0 < len(setup) <= 32768:
        raise ValueError("Expected the guest's setup bytes")
    targets = _targets(asset, members, live=live)
    # Match the guest's Last-Modified metadata without touching the release.
    directory = root / "renderer"
    directory.mkdir(mode=0o700)
    if asset is not None or members is not None:
        (directory / "assets").mkdir(mode=0o700)
    snapshots = {}
    if not first_run_profile:
        seed = root / "state/setup.json"
        seed.touch(mode=0o600, exist_ok=False)
        seed.write_bytes(setup)
        snapshots[seed] = _snapshot(seed)
    total = 0
    for target in targets:
        page = directory / _member(target, live=live)
        data = read_renderer(linux / "share/antimatter/renderer", target, live=live)
        total += len(data)
        if total > 4 << 20:
            raise ValueError("Linux renderer session exceeds 4 MiB")
        page.touch(mode=0o600, exist_ok=False)
        page.write_bytes(data)
        os.utime(page, ns=(INDEX_MTIME_NS, INDEX_MTIME_NS))
        snapshots[page] = _snapshot(page)
    return snapshots


def _request(port, path, request, limit):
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
            part = client.recv(min(65536, limit + 1 - len(response)))
            if not part:
                break
            response.extend(part)
            if len(response) > limit:
                raise ValueError(f"Linux {path} response exceeded {limit} bytes")
    head, separator, body = bytes(response).partition(b"\r\n\r\n")
    status, *headers = head.split(b"\r\n")
    fields = {}
    for line in headers:
        name, colon, value = line.partition(b":")
        if not colon or not name or name != name.strip():
            raise ValueError("Malformed Linux response header")
        fields.setdefault(name.lower(), []).append(value.strip())
    if (not separator or status != b"HTTP/1.1 200 OK"
            or fields.get(b"content-length") != [str(len(body)).encode("ascii")]
            or b"transfer-encoding" in fields):
        raise ValueError(f"Unexpected Linux {path} response")
    return client_port, fields, body, response


def _post(port, channel):
    payload = json.dumps({"channel": channel, "args": []}, separators=(",", ":")).encode()
    host = f"{HOST}:{port}"
    return (f"POST /api/bridge HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii") + payload


def _bridge(port, channel):
    if channel not in ("setup:get", "user:get"):
        raise ValueError("Expected a first-run read")
    request = _post(port, channel)
    _, fields, body, _ = _request(port, "/api/bridge", request, 4096 + 1024)
    if (len(body) > 4096 or fields.get(b"content-type") not in
            ([b"application/json"], [b"application/json; charset=utf-8"])):
        raise ValueError(f"Unexpected Linux {channel} metadata")
    reply = json.loads(body)
    if (type(reply) is not dict or set(reply) != {"ok", "result"} or reply["ok"] is not True
            or type(reply["result"]) is not dict):
        raise ValueError(f"Unexpected Linux {channel} result")
    return {"status": 200, "value": reply["result"], "body_bytes": len(body), "body_sha256": sha256(body).hexdigest()}


def _require_no_profile(root, lambda_desktop=False):
    # Include symlinks with missing targets. No entry may be published by a read.
    for path in ["/state/user.json", *(SURFACE_FILES if lambda_desktop else ())]:
        if os.path.lexists(root / path.lstrip("/")):
            raise ValueError(f"Linux unexpectedly published {path}")


def _wire_receipt(client_port, request, response, body):
    return {"client_port": client_port, "status": 200, "client_eof": True,
            "request_bytes": len(request), "request_sha256": sha256(request).hexdigest(),
            "response_bytes": len(response), "response_sha256": sha256(response).hexdigest(),
            "body_bytes": len(body), "body_sha256": sha256(body).hexdigest()}


def _surface_exchange(port, name):
    if name not in SURFACE_BODIES:
        raise ValueError("Unknown Lambda desktop read")
    request = _post(port, name)
    client_port, fields, body, response = _request(port, "/api/bridge", request, 1024)
    if body != SURFACE_BODIES[name] or fields.get(b"content-type") != [b"application/json"]:
        raise ValueError(f"Unexpected Linux {name} response")
    return dict(_wire_receipt(client_port, request, response, body), channel=name, value=json.loads(body)["result"])


def _exchange(port, *, index=None, asset=None, live=False):
    if asset is not None:
        path, expected, limit = "/" + _member(asset, live=live), index, ASSET_LIMIT + 1024
    else:
        path, expected, limit = ("/healthz", BODY, 1024) if index is None else ("/", index, 2816)
    if type(expected) is not bytes or not 0 < len(expected) <= (ASSET_LIMIT if asset is not None else INDEX_LIMIT):
        raise ValueError("Invalid expected Linux response size")
    request = (f"GET {path} HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
               "Connection: close\r\n\r\n").encode("ascii")
    client_port, fields, body, response = _request(port, path, request, limit)
    if body != expected:
        raise ValueError(f"Unexpected Linux {path} response")
    if asset is not None:
        kind = {".js": b"text/javascript; charset=utf-8", ".css": b"text/css; charset=utf-8",
                ".ttf": b"font/ttf"}[Path(asset).suffix]
        modified = formatdate(INDEX_MTIME_NS // 1_000_000_000, usegmt=True).encode("ascii")
        if (fields.get(b"content-type") != [kind]
                or fields.get(b"etag") != [b'"' + sha256(expected).hexdigest().encode("ascii") + b'"']
                or fields.get(b"last-modified") != [modified]):
            raise ValueError(f"Unexpected Linux {path} metadata")
    return _wire_receipt(client_port, request, response, body)


def _run(linux, port, *, renderer=False, asset=None, members=None, live=False, first_run_profile=False,
         lambda_desktop=False):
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
    requests = [(None, None)] * 2
    if renderer:
        static = _static_members(members) if lambda_desktop else members
        targets = _targets(asset, static, live=live)
        bodies = {name: read_renderer(directory, name, live=live) for name in targets}
        order = (None, *members) if lambda_desktop else targets
        requests = [(name, bodies.get(name)) for name in order]
    command = [linux / "bin/nilinterpreter", "--no-ai", "--memory-mode=safe", data / "server.nil", "--"]
    env = dict(os.environ, ANTIMATTER_PORT=str(port), ANTIMATTER_RENDERER_DIR=str(directory))
    if first_run_profile:
        _require_no_profile(root, lambda_desktop)
        if os.path.lexists(root / "state/setup.json"):
            raise ValueError("Expected an unseeded first-run Linux profile")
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
        options = {"live": True} if live else {}
        exchanges = []
        for name, body in requests:
            if lambda_desktop and name in SURFACE_BODIES:
                exchanges.append(_surface_exchange(port, name))
                _require_no_profile(root, lambda_desktop)
            else:
                exchanges.append(_exchange(port, index=body, asset=name, **options))
        result = {"pid": process.pid, "port": port, "exchanges": exchanges}
        if first_run_profile:
            _require_no_profile(root, lambda_desktop)
            result["bridge"] = {}
            for channel in ("setup:get", "user:get"):
                result["bridge"][channel] = _bridge(port, channel)
                _require_no_profile(root, lambda_desktop)
        if process.poll() is not None or len({e["client_port"] for e in exchanges}) != len(exchanges):
            raise RuntimeError("Expected one Linux server and distinct client connections")
        if not renderer and len({e["response_sha256"] for e in exchanges}) != 1:
            raise ValueError("Linux health response changed between requests")
        return result
    finally:
        process.kill()
        process.wait(timeout=5)


def check_linux(linux: Path, *, ports=None, setup=None, asset=None, members=None, live=False, first_run_profile=False,
                lambda_desktop=False):
    """Repeat on a shared profile, or replay a single live WebView launch in browser order."""
    if lambda_desktop and not first_run_profile:
        raise ValueError("Lambda desktop requires first-run profile reads")
    static = _static_members(members) if lambda_desktop else members
    if first_run_profile and not live:
        raise ValueError("First-run profile reads require the live renderer")
    phases = ("fresh",) if live else ("fresh", "restart")
    if asset is not None or members is not None or live:
        _targets(asset, static, live=live)
        if setup is None:
            raise ValueError("Renderer assets require a setup fixture")
    linux = linux.resolve(strict=True)
    if ports is None:
        ports = (0,) * len(phases)
    elif len(ports) != len(phases) or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("Expected one Linux port per launch")
    with tempfile.TemporaryDirectory(prefix="a2e-repeat-linux-") as folder:
        root = Path(folder).resolve()
        home = root / "home"
        paths = {"HOME": home, "TMPDIR": root / "tmp", "XDG_RUNTIME_DIR": root / "runtime",
                 "ANTIMATTER_STATE_DIR": root / "state"}
        for kind in ("cache", "config", "data", "state"):
            paths[f"XDG_{kind.upper()}_HOME"] = home / kind
        for path in paths.values():
            path.mkdir(mode=0o700)
        snapshots = {}
        if setup is not None:
            snapshots = _seed_renderer(root, linux, setup, asset=asset, members=static, live=live,
                                       first_run_profile=first_run_profile)
        env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "ANTIMATTER_KEYRING": "off", **paths}
        runs = []
        settings = root / "state/dimension-settings/settings.bin"
        for phase, port in zip(phases, ports, strict=True):
            mode = "--renderer-worker" if setup is not None else "--worker"
            if first_run_profile:
                mode = "--lambda-worker" if lambda_desktop else "--profile-worker"
            elif members is not None:
                mode = "--live-worker" if live else "--session-worker"
            command = [sys.executable, "-I", "-B", Path(__file__).resolve(), mode, linux, str(port)]
            if members is not None:
                command.extend(members)
            elif asset is not None:
                command.append(asset)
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
            generation = _snapshot(settings)
            published = generation[-1]
            result = json.loads(output)
            if first_run_profile:
                _require_no_profile(root, lambda_desktop)
                seed = root / "state/setup.json"
                if not stat.S_ISREG(seed.lstat().st_mode) or seed.read_bytes() != setup:
                    raise ValueError("Linux first-run setup differs from the guest default")
                result["user_json_absent"] = True
                if lambda_desktop:
                    result["surface_files_absent"] = SURFACE_FILES.copy()
            runs.append({"phase": phase, **result,
                         "settings_bytes": len(published), "settings_sha256": sha256(published).hexdigest()})
            if phase == "fresh":
                saved = generation
            elif not published or generation != saved:
                raise ValueError("Linux did not retain the fresh settings after restart")
        return runs


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] in ("--session-worker", "--live-worker", "--profile-worker", "--lambda-worker"):
        mode = sys.argv[1]
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=True, members=sys.argv[4:],
                              live=mode != "--session-worker", first_run_profile=mode in ("--profile-worker", "--lambda-worker"),
                              lambda_desktop=mode == "--lambda-worker")))
    elif len(sys.argv) == 5 and sys.argv[1] == "--renderer-worker":
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=True, asset=sys.argv[4])))
    elif len(sys.argv) == 4 and sys.argv[1] in ("--worker", "--renderer-worker"):
        print(json.dumps(_run(Path(sys.argv[2]), int(sys.argv[3]), renderer=sys.argv[1] == "--renderer-worker")))
    elif len(sys.argv) == 2:
        print(json.dumps(check_linux(Path(sys.argv[1])), indent=2))
    else:
        sys.exit("Usage: python3 -B tests/repeat_linux.py LINUX_BUNDLE")
