# =============================================================
# FILE: tests/unit/signed_patronai.py
# VERSION: 1.0.0
# UPDATED: 2026-12-28
# OWNER: Giggso Inc
# PURPOSE: Test support for the signed PatronAI updater (auto-update Phase 7
#          slice 5, Odoo task 20138): a fake PatronAI server and a throwaway
#          ~/.patronai for the tests that run the real apply_update.sh.
#          The server answers GET /agent/update-check as routers/agent_update.py
#          does (only with the install token in X-PatronAI-Token), serves the
#          15-minute "links", takes POST /agent/update-report, and stands in
#          for the presigned heartbeat and scan uploads. Releases are signed by
#          a test key made fresh for each run (`cryptography`, test-only; the
#          machine verifies with agent/install/raven_ed25519.py). Bundles come
#          from the real scripts/build_agent_update_bundle.py.
# =============================================================
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / "agent" / "install"
sys.path.insert(0, str(REPO / "scripts"))

import build_agent_update_bundle as bundle_builder  # noqa: E402 — must follow the sys.path setup above

KEY_ID = "patronai-test-1"
KEY = ed25519.Ed25519PrivateKey.generate()
OTHER_KEY = ed25519.Ed25519PrivateKey.generate()
TOKEN = "3f2b8c1e-5a7d-4e9f-8b6c-1d2e3f4a5b6c"
OLD_VERSION = "2.2.4"
NEW_VERSION = "2.3.0"
# Each link carries this, as a presigned link carries its signature: a log line must never show it.
LINK_SECRET = "X-Amz-Signature=never-in-a-log-4c1d"
MARK = "# release marker: "


def public_key(key=KEY) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def keys_doc(key=KEY, key_id: str = KEY_ID) -> dict:
    return {"version": 1, "keys": [{"key_id": key_id, "algorithm": "Ed25519", "status": "active",
                                     "public_key": public_key(key)}]}


def sign(raw: bytes, key=KEY) -> bytes:
    return base64.b64encode(key.sign(raw))


# ── bundles ──────────────────────────────────────────────────────────────────

def tree_files() -> dict[str, bytes]:
    """bundle-unix.zip's files as the real builder makes them from this tree."""
    with zipfile.ZipFile(io.BytesIO(bundle_builder._build_zip(bundle_builder.UNIX_FILES))) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def release_files(version: str = NEW_VERSION, **changes) -> dict[str, bytes]:
    """The tree's files, each marked with the version so a test can tell which release is live. A change of
    None leaves a file out."""
    files = tree_files()
    for name in list(files):
        if name.endswith((".sh", ".py")):
            files[name] = files[name] + f"\n{MARK}{version}\n".encode()
    for name, content in changes.items():
        name = name.replace("__", ".")
        if content is None:
            files.pop(name, None)
        else:
            files[name] = content if isinstance(content, bytes) else content.encode()
    return files


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def release_doc(package: bytes, *, version: str = NEW_VERSION, build: int = 2, release: str | None = None,
                min_from: str = "2.0.0", **changes) -> dict:
    windows = b"not this machine's bundle"
    doc = {"product": "patronai", "release": release or f"patronai-{version}-b{build}", "build": build,
           "version": version, "min_from": min_from, "is_rollback": False, "rollback_of": [],
           "reads_state_schema": [1, 1], "state_schema": 1, "key_id": KEY_ID,
           "files": [{"name": "bundle-unix.zip", "size": len(package), "sha256": hashlib.sha256(package).hexdigest()},
                     {"name": "bundle-windows.zip", "size": len(windows),
                      "sha256": hashlib.sha256(windows).hexdigest()}]}
    doc.update(changes)
    return doc


# ── the server ───────────────────────────────────────────────────────────────

class Server:
    """One fake PatronAI server per test. Change `answer`, `relayed`, `heartbeat_statuses` and the release
    between runs to model the next hour."""

    def __init__(self, prefix: str = ""):
        self.prefix = prefix              # hub_base_url's path prefix, such as /patronai behind Raven's proxy
        self.answer: dict = {}
        self.relayed = True
        self.check_status = 200
        self.heartbeat_statuses: list[int] = []   # popped per heartbeat; 200 once empty
        self.checks: list[dict] = []
        self.check_headers: list[dict] = []
        self.reports: list[dict] = []
        self.downloads: list[str] = []
        self.paths: list[str] = []
        self.heartbeats = 0
        self.lock = threading.Lock()
        self.set_release(make_zip(release_files()))
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _send(self, body: bytes, status: int = 200):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _token_ok(self) -> bool:
                return self.headers.get("X-PatronAI-Token") == TOKEN

            def _api(self, url) -> str:
                """The server's own routes sit behind the prefix; links and uploads don't."""
                return url.path[len(outer.prefix):] if url.path.startswith(outer.prefix + "/agent/") else ""

            def do_GET(self):
                url = urlparse(self.path)
                outer.paths.append(self.path)
                if self._api(url) == "/agent/update-check":
                    if not self._token_ok():
                        self._send(b'{"detail":"unknown_token"}', 401)
                        return
                    outer.checks.append({k: v[0] for k, v in parse_qs(url.query).items()})
                    outer.check_headers.append(dict(self.headers))
                    if outer.check_status != 200:
                        self._send(b"{}", outer.check_status)
                        return
                    self._send(json.dumps(outer.offer()).encode())
                    return
                served = {"release.json": outer.release_json, "release.json.sig": outer.signature,
                          "bundle-unix.zip": outer.served_bundle}
                name = url.path.rsplit("/", 1)[-1]
                if url.path.startswith("/r/") and name in served:
                    outer.downloads.append(name)
                    self._send(served[name])
                    return
                self._send(b"", 404)

            def do_PUT(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                outer.paths.append(self.path)
                if self.path == "/hb":
                    with outer.lock:
                        outer.heartbeats += 1
                        status = outer.heartbeat_statuses.pop(0) if outer.heartbeat_statuses else 200
                    self._send(b"", status)
                    return
                self._send(b"", 200)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                outer.paths.append(self.path)
                if self._api(urlparse(self.path)) != "/agent/update-report" or not self._token_ok():
                    self._send(b"{}", 401)
                    return
                outer.reports.append(json.loads(body or b"{}"))
                self._send(json.dumps({"api": 1, "relayed": outer.relayed,
                                       "reason": None if outer.relayed else "hub_unreachable"}).encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def set_release(self, package: bytes, doc: dict | None = None, signature: bytes | None = None,
                    served_bundle: bytes | None = None) -> None:
        self.package = package
        self.doc = doc or release_doc(package)
        self.release_json = json.dumps(self.doc, indent=1).encode()
        self.signature = sign(self.release_json) if signature is None else signature
        self.served_bundle = package if served_bundle is None else served_bundle

    def offer(self) -> dict:
        base = f"{self.base}/r/{self.doc['release']}"
        answer = {"api": 1, "relay": "ok", "update_available": True, "pinned": False, "auto_update_enabled": True,
                  "release": self.doc["release"], "build": self.doc["build"], "latest_version": self.doc["version"],
                  "release_json_url": f"{base}/release.json?{LINK_SECRET}",
                  "release_json_sig_url": f"{base}/release.json.sig?{LINK_SECRET}",
                  "download_url": f"{base}/bundle-unix.zip?{LINK_SECRET}",
                  "halt": False, "past_deadline": False, "compliance": "outdated", "next_check_sec": 3600}
        answer.update(self.answer)
        return answer

    @property
    def statuses(self) -> list:
        return [r["last_update"]["status"] for r in self.reports]

    @property
    def reasons(self) -> list:
        return [r["last_update"]["reason"] for r in self.reports]

    def stop(self):
        self.httpd.shutdown()


# ── the machine ──────────────────────────────────────────────────────────────

class Machine:
    """A throwaway home with ~/.patronai as a machine already on the signed updater (this tree, marked as the
    old version), trusting the test key."""

    def __init__(self, root: Path, server: Server):
        self.home = root / "home"
        self.agent = self.home / ".patronai"
        self.agent.mkdir(parents=True)
        self.server = server
        self.tmp = root / "tmp"
        self.tmp.mkdir()
        self.bin = root / "bin"
        self.bin.mkdir()
        self.argv_log = root / "curl-argv.log"
        real_curl = shutil.which("curl")
        (self.bin / "curl").write_text(
            "#!/usr/bin/env bash\n"
            f"printf '%s\\n' \"$*\" >> '{self.argv_log}'\n"
            f"exec '{real_curl}' \"$@\"\n")
        (self.bin / "curl").chmod(0o755)
        for name, data in release_files(OLD_VERSION).items():
            if name != "agent-trusted-keys.json":
                (self.agent / name).write_bytes(data)
                (self.agent / name).chmod(0o755 if name.endswith(".sh") else 0o644)
        (self.agent / "agent_version.txt").write_text(OLD_VERSION + "\n")
        (self.agent / "config.json").write_text(json.dumps({"token": TOKEN, "company": "acme",
                                                            "email": "priya@acme.com"}))
        (self.agent / "hub_base_url").write_text(server.base + server.prefix + "\n")
        (self.agent / "heartbeat_url").write_text(f"{server.base}/hb")
        (self.agent / "scan_url").write_text(f"{server.base}/scan")
        incoming = root / "keys.json"
        incoming.write_text(json.dumps(keys_doc()))
        assert self.core("merge-keys", "--incoming", str(incoming))["ok"]
        self.device_id = self.core("device-id")["device_id"]

    def env(self, **extra) -> dict:
        env = {"HOME": str(self.home), "PATH": f"{self.bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
               "TMPDIR": str(self.tmp), "LANG": "C.UTF-8", "PATRONAI_HEARTBEAT_RETRY_S": "0"}
        env.update(extra)
        return env

    def run(self, **extra) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(self.agent / "apply_update.sh")], env=self.env(**extra),
                              capture_output=True, text=True, timeout=180, check=False)

    def core(self, *args: str) -> dict:
        done = subprocess.run([sys.executable, str(self.agent / "product_update_core.py"), args[0],
                               "--state-dir", str(self.agent), "--product", "patronai", *args[1:]],
                              capture_output=True, text=True, timeout=60, check=False)
        return json.loads(done.stdout)

    def state(self) -> dict:
        path = self.agent / "update-state.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def version(self) -> str:
        return (self.agent / "agent_version.txt").read_text().strip()

    def marked(self, name: str) -> str | None:
        """The release a live file came from."""
        text = (self.agent / name).read_text(encoding="utf-8")
        return text.rsplit(MARK, 1)[1].strip() if MARK in text else None

    def log(self) -> str:
        path = self.agent / "agent.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def log_entries(self, kind: str) -> list[dict]:
        found = []
        for line in self.log().splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if entry.get("type") == kind:
                found.append(entry)
        return found

    def backups(self) -> list[Path]:
        return sorted(p for p in self.agent.iterdir() if p.name.startswith("_backup_") and p.is_dir())

    def curl_argv(self) -> str:
        return self.argv_log.read_text() if self.argv_log.exists() else ""
