"""PatronAI's own updater steps, shared by apply_update.sh and apply_update.ps1 (auto-update Phase 7, slice 5).

The signed-release rules (keys, release.json, builds, the window, the journal, probation, blocking) are in
product_update_core.py, a copy of Raven's. This file holds what is PatronAI's alone:

  get <path>...          read JSON on stdin; print one line per dotted path (bools as 1/0, objects as JSON);
                         with --marked each line starts with "|", so none is empty (PowerShell reads them)
  offer                  read the server's update-check answer on stdin; say whether it offers a signed release
  check-bundle           is an unpacked bundle complete, and does its Python compile? Names the files a switch copies
  smoke-scan             does the scan script still carry its Python, and does it compile?
  health                 do agent.log's heartbeat and scan lines since a switch say the release is broken? (probation)
  queue-report           keep a result to send; read its last_update on stdin
  next-report            the oldest result not yet relayed
  drop-report            forget a result the server relayed
  prune                  keep the newest backups, never the ones named with --protect

Standard library only, Python 3.8 or later, never raises: every command prints one JSON line (`get` prints lines)
and exits 0. Nothing here prints a link, the install token or a key.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPORTS_FILE = "update-reports.json"
REPORTS_KEEP = 20
MAX_ANSWER = 64 * 1024
MAX_LOG_BYTES = 8 * 1024 * 1024  # as product_update_core's count-log
MAX_SCRIPT_BYTES = 4 * 1024 * 1024
KEYS_FILE = "agent-trusted-keys.json"
UPDATER_FILES = ("patronai_update.py", "product_update_core.py", "raven_ed25519.py")
# What a switch copies and backs up, per OS (design S5-1). The key file ships too, but is only merged (V6).
SWITCHED = {
    "unix": ("heartbeat.sh", "scan.sh", "hook_chain.sh", "pre_commit_hook.sh", "diagnose.sh", "apply_update.sh")
    + UPDATER_FILES,
    "windows": ("heartbeat.ps1", "scan.ps1", "hook_chain.ps1", "pre_commit_hook.ps1", "diagnose.ps1",
                "apply_update.ps1") + UPDATER_FILES,
}
REFUSED_IN_A_ROW = 12        # an hour of heartbeats (every 5 minutes) answered and refused
SCANS_WITHOUT_HEARTBEAT = 3  # scans (every 30 minutes) with no heartbeat since the first of them

_RELEASE_RE = re.compile(r"patronai-[A-Za-z0-9][A-Za-z0-9._-]{0,54}")
_VERSION_RE = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
_LINK_RE = re.compile(r"https?://[^\s\"'<>\\]{1,4096}")
_ID_RE = re.compile(r"[0-9a-f]{32}")
_PLACEHOLDER_RE = re.compile(r"\{\{ *[A-Z0-9_]+ *\}\}")
_SH_PYTHON_RE = re.compile(r"^python3 << 'PYEOF'\r?\n(.*?)\r?\n^PYEOF\r?$", re.DOTALL | re.MULTILINE)
_PS1_PYTHON_RE = re.compile(r"@'\r?\n(.*?)\r?\n'@", re.DOTALL)
_LINE_TYPE_RE = re.compile(r'"type"\s*:\s*"([A-Za-z_]{1,40})"')
_LINE_STATUS_RE = re.compile(r'"http_status"\s*:\s*([0-9]{1,3})\b')
_LINE_TS_RE = re.compile(r'"ts"\s*:\s*"([^"]{1,40})"')


# ── small helpers ────────────────────────────────────────────────────────────

def _read_json(path: Path) -> Any:
    try:
        with open(path, "rb") as handle:
            return json.loads(handle.read(MAX_ANSWER * 4).decode("utf-8"))
    except Exception:  # noqa: BLE001 - a missing or broken file reads as nothing
        return None


def _write_json(path: Path, doc: Any) -> bool:
    """Write beside the target, then rename over it: a reader never sees half a file."""
    temp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(doc, out, sort_keys=True)
        os.replace(temp, path)
        return True
    except Exception:  # noqa: BLE001 - the caller reports ok: false
        if temp:
            try:
                os.unlink(temp)
            except Exception:  # noqa: BLE001, S110 - nothing more to clean
                pass
        return False


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _time(value: Any) -> datetime | None:
    """An ISO-8601 time as UTC; one without a zone is read as UTC, as the log's `...Z` stamps are."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


# ── get ──────────────────────────────────────────────────────────────────────

def _lookup(doc: Any, path: str) -> Any:
    for part in path.split("."):
        if isinstance(doc, dict):
            doc = doc.get(part)
        elif isinstance(doc, list) and part.isdigit() and int(part) < len(doc):
            doc = doc[int(part)]
        else:
            return None
    return doc


def _line(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return " ".join(str(value).split())


def get(text: str, paths: list[str], marked: bool = False) -> list[str]:
    try:
        doc = json.loads(text) if text.strip() else None
    except ValueError:
        doc = None
    mark = "|" if marked else ""
    return [mark + _line(_lookup(doc, path)) for path in paths]


# ── offer ────────────────────────────────────────────────────────────────────

def offer(text: str) -> dict[str, Any]:
    """The server's `api=1` answer, read strictly. `act` is True only for a signed offer this machine may take:
    an old server (no `api`), a relay problem, no update, updates off, a halt or a missing link all say no."""
    try:
        answer = json.loads(text) if len(text) <= MAX_ANSWER else None
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        return {"ok": True, "act": False, "why": "unreadable"}
    if _int(answer.get("api")) != 1:  # True == 1 in Python: a bool is no API version
        return {"ok": True, "act": False, "why": "old_server"}
    relay = answer.get("relay")
    if relay != "ok":
        word = relay if isinstance(relay, str) and re.fullmatch(r"[a-z_]{1,40}", relay) else "unknown"
        return {"ok": True, "act": False, "why": f"relay:{word}"}
    plan = {"window": answer.get("window") if isinstance(answer.get("window"), dict) else None,
            "deadline": answer.get("deadline") if isinstance(answer.get("deadline"), str) else None,
            "past_deadline": answer.get("past_deadline") is True}
    if answer.get("update_available") is not True:
        return {"ok": True, "act": False, "why": "no_update", **plan}
    if answer.get("auto_update_enabled") is not True:
        return {"ok": True, "act": False, "why": "auto_update_off", **plan}
    if answer.get("halt") is True:
        return {"ok": True, "act": False, "why": "halted", **plan}
    release, version, build = answer.get("release"), answer.get("latest_version"), _int(answer.get("build"))
    if not (isinstance(release, str) and _RELEASE_RE.fullmatch(release)
            and isinstance(version, str) and _VERSION_RE.fullmatch(version) and build and build >= 1):
        return {"ok": True, "act": False, "why": "bad_offer", **plan}
    links = {name: answer.get(name) for name in ("release_json_url", "release_json_sig_url", "download_url")}
    if not all(isinstance(link, str) and _LINK_RE.fullmatch(link) for link in links.values()):
        return {"ok": True, "act": False, "why": "no_links", **plan}
    return {"ok": True, "act": True, "why": "offer", "release": release, "version": version, "build": build,
            **plan, **links}


# ── the bundle and the scan script ───────────────────────────────────────────

def check_bundle(folder: Path, os_name: str) -> dict[str, Any]:
    """Every file a switch copies is in the unpacked bundle as a plain file, with the key file; each Python file
    compiles and the key file is a JSON object. `files` is what to copy, space-separated."""
    names = SWITCHED.get(os_name)
    if names is None:
        return {"ok": False, "reason": "bad_arguments"}
    for name in (*names, KEYS_FILE):
        path = folder / name
        if path.is_symlink() or not path.is_file():
            return {"ok": False, "reason": "bundle_incomplete", "detail": name}
    for name in names:
        if not name.endswith(".py"):
            continue
        try:
            source = (folder / name).read_bytes()
            compile(source, name, "exec", dont_inherit=True)
        except Exception:  # noqa: BLE001 - any failure to read or compile is a refusal
            return {"ok": False, "reason": "syntax_check_failed", "detail": name}
    keys = _read_json(folder / KEYS_FILE)
    if not isinstance(keys, dict):
        return {"ok": False, "reason": "syntax_check_failed", "detail": KEYS_FILE}
    return {"ok": True, "reason": None, "files": " ".join(names), "keys": KEYS_FILE}


def smoke_scan(script: Path) -> dict[str, Any]:
    """The scan script carries no placeholder, and the Python it runs is there and compiles. The reasons are the
    probe names today's updater logs."""
    try:
        if not script.is_file():
            return {"ok": False, "reason": "scan_script_missing"}
        raw = script.read_bytes()[:MAX_SCRIPT_BYTES]
        text = raw.decode("utf-8-sig")
    except Exception:  # noqa: BLE001 - unreadable is missing
        return {"ok": False, "reason": "scan_script_missing"}
    if _PLACEHOLDER_RE.search(text):
        return {"ok": False, "reason": "placeholder_left"}
    found = (_PS1_PYTHON_RE if script.suffix.lower() == ".ps1" else _SH_PYTHON_RE).search(text)
    if found is None:
        return {"ok": False, "reason": "embedded_python_not_found"}
    body = found.group(1)
    if not body.strip():
        return {"ok": False, "reason": "embedded_python_invalid"}
    try:
        compile(body, "scan", "exec", dont_inherit=True)
    except Exception:  # noqa: BLE001 - a SyntaxError or anything else the compiler raises
        return {"ok": False, "reason": "embedded_python_invalid"}
    return {"ok": True, "reason": None}


# ── health (probation, design S5-2) ──────────────────────────────────────────

def _entry(line: str) -> tuple[str, datetime, int | None] | None:
    """(type, time, status) from one agent.log line. Unix heartbeats log `"http_status":000` with no connection,
    which isn't valid JSON, so a line that doesn't parse is read field by field."""
    try:
        doc = json.loads(line)
    except ValueError:
        doc = None
    if isinstance(doc, dict):
        kind, stamp, status = doc.get("type"), doc.get("ts"), _int(doc.get("http_status"))
    else:
        kind_match, ts_match = _LINE_TYPE_RE.search(line), _LINE_TS_RE.search(line)
        status_match = _LINE_STATUS_RE.search(line)
        kind = kind_match.group(1) if kind_match else None
        stamp = ts_match.group(1) if ts_match else None
        status = int(status_match.group(1)) if status_match else None
    moment = _time(stamp)
    if not isinstance(kind, str) or moment is None:
        return None
    return kind, moment, status


def _tail(log_path: Path) -> str:
    try:
        with open(log_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - MAX_LOG_BYTES))
            return handle.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - no log is no evidence
        return ""


def health(log_path: Path, since: datetime) -> dict[str, Any]:
    """Probation's verdict from the lines written since the switch. Only evidence that the new release itself is
    broken fails it: no network (status 0 or 000) and a machine that is off or asleep never do."""
    heartbeats: list[tuple[datetime, int | None]] = []
    scans: list[datetime] = []
    for line in _tail(log_path).splitlines():
        entry = _entry(line)
        if entry is None or entry[1] < since:
            continue
        kind, moment, status = entry
        if kind == "heartbeat":
            heartbeats.append((moment, status))
        elif kind == "scan":
            scans.append(moment)
    heartbeats.sort(key=lambda item: item[0])
    scans.sort()
    answered = [status for _, status in heartbeats if status]
    counts = {"heartbeats": len(heartbeats), "scans": len(scans)}
    newest = answered[-REFUSED_IN_A_ROW:]
    if len(newest) == REFUSED_IN_A_ROW and not any(200 <= status <= 299 for status in newest):
        return {"ok": True, "healthy": False, "signal": "heartbeat_refused", **counts}
    if len(scans) >= SCANS_WITHOUT_HEARTBEAT and not any(moment > scans[0] for moment, _ in heartbeats):
        return {"ok": True, "healthy": False, "signal": "heartbeat_missing", **counts}
    return {"ok": True, "healthy": True, "signal": None, **counts}


# ── reports ──────────────────────────────────────────────────────────────────

def _reports(state_dir: Path) -> dict[str, Any]:
    doc = _read_json(state_dir / REPORTS_FILE)
    doc = doc if isinstance(doc, dict) else {}
    pending = [entry for entry in doc.get("pending") or []
               if isinstance(entry, dict) and isinstance(entry.get("id"), str) and isinstance(entry.get("body"), dict)]
    refused = doc.get("refused") if isinstance(doc.get("refused"), dict) else None
    return {"v": 1, "pending": pending, "refused": refused}


def queue_report(state_dir: Path, device_id: str, text: str, once: bool) -> dict[str, Any]:
    """Keep one result for the server: {"api": 1, "device_id", "last_update"}. With `once`, a `failed` result for
    the same release and reason as the last one kept is not kept again."""
    try:
        last = json.loads(text)
    except ValueError:
        last = None
    if not isinstance(last, dict) or last.get("status") not in ("switched", "failed", "rolled_back") \
            or not device_id:
        return {"ok": False, "reason": "bad_arguments", "queued": False}
    doc = _reports(state_dir)
    if once and last.get("status") == "failed":
        key = {"release": last.get("release"), "reason": last.get("reason")}
        if doc["refused"] == key:
            return {"ok": True, "queued": False, "why": "already_reported"}
        doc["refused"] = key
    doc["pending"] = (doc["pending"] + [{"id": uuid.uuid4().hex,
                                          "body": {"api": 1, "device_id": device_id, "last_update": last}}])
    doc["pending"] = doc["pending"][-REPORTS_KEEP:]
    return {"ok": _write_json(state_dir / REPORTS_FILE, doc), "queued": True, "pending": len(doc["pending"])}


def next_report(state_dir: Path) -> dict[str, Any]:
    pending = _reports(state_dir)["pending"]
    if not pending:
        return {"ok": True, "id": None, "body": None, "pending": 0}
    return {"ok": True, "id": pending[0]["id"], "body": pending[0]["body"], "pending": len(pending)}


def drop_report(state_dir: Path, report_id: str) -> dict[str, Any]:
    if not _ID_RE.fullmatch(report_id or ""):
        return {"ok": False, "reason": "bad_arguments"}
    doc = _reports(state_dir)
    doc["pending"] = [entry for entry in doc["pending"] if entry["id"] != report_id]
    return {"ok": _write_json(state_dir / REPORTS_FILE, doc), "pending": len(doc["pending"])}


# ── prune ────────────────────────────────────────────────────────────────────

def prune(parent: Path, prefix: str, keep: int, protect: list[str]) -> dict[str, Any]:
    """Keep the `keep` newest folders named <prefix>*, by modification time, and every protected one."""
    if not prefix or "/" in prefix or "\\" in prefix or keep < 1:
        return {"ok": False, "reason": "bad_arguments", "removed": 0}
    try:
        kept = {os.path.normcase(os.path.realpath(path)) for path in protect if path}
        copies = [entry for entry in parent.iterdir() if entry.name.startswith(prefix) and entry.is_dir()
                  and not entry.is_symlink()]
        copies.sort(key=lambda entry: entry.stat().st_mtime, reverse=True)
    except Exception:  # noqa: BLE001 - an unreadable folder prunes nothing
        return {"ok": False, "reason": "unreadable", "removed": 0}
    removed, failed = 0, 0
    for entry in copies[keep:]:
        if os.path.normcase(os.path.realpath(str(entry))) in kept:
            continue
        try:
            shutil.rmtree(entry)
            removed += 1
        except Exception:  # noqa: BLE001 - the next update tries again
            failed += 1
    return {"ok": failed == 0, "removed": removed}


# ── command line ─────────────────────────────────────────────────────────────

class _ArgumentError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _ArgumentError(message)


COMMANDS = ("get", "offer", "check-bundle", "smoke-scan", "health", "queue-report", "next-report", "drop-report",
            "prune")


def _parser() -> _Parser:
    parser = _Parser(prog="patronai_update.py", add_help=False)
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--marked", action="store_true")
    parser.add_argument("--state-dir")
    parser.add_argument("--dir")
    parser.add_argument("--os", dest="os_name")
    parser.add_argument("--script")
    parser.add_argument("--log")
    parser.add_argument("--since")
    parser.add_argument("--device-id")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--id")
    parser.add_argument("--parent")
    parser.add_argument("--prefix")
    parser.add_argument("--keep", type=int, default=3)
    parser.add_argument("--protect", action="append", default=[])
    return parser


def _stdin() -> str:
    try:
        return sys.stdin.read(MAX_ANSWER + 1)
    except Exception:  # noqa: BLE001 - nothing to read is an empty answer
        return ""


def run(argv: list[str]) -> Any:
    try:
        args = _parser().parse_intermixed_args(argv)   # options may sit between positionals: get --marked a b
    except _ArgumentError:
        return {"ok": False, "reason": "bad_arguments"}
    command = args.command
    if command == "get":
        return get(_stdin(), args.paths, args.marked)
    if command == "offer":
        return offer(_stdin())
    if command == "check-bundle":
        if not args.dir:
            return {"ok": False, "reason": "bad_arguments"}
        return check_bundle(Path(args.dir), (args.os_name or "").strip().lower())
    if command == "smoke-scan":
        if not args.script:
            return {"ok": False, "reason": "bad_arguments"}
        return smoke_scan(Path(args.script))
    if command == "health":
        since = _time(args.since)
        if not args.log or since is None:
            return {"ok": False, "reason": "bad_arguments", "healthy": True, "signal": None}
        return health(Path(args.log), since)
    if command == "prune":
        if not (args.parent and args.prefix):
            return {"ok": False, "reason": "bad_arguments", "removed": 0}
        return prune(Path(args.parent), args.prefix, args.keep, args.protect)
    if not args.state_dir:
        return {"ok": False, "reason": "bad_arguments"}
    state_dir = Path(args.state_dir)
    if command == "queue-report":
        return queue_report(state_dir, args.device_id or "", _stdin(), args.once)
    if command == "next-report":
        return next_report(state_dir)
    return drop_report(state_dir, args.id or "")


def main(argv: list[str] | None = None) -> int:
    try:
        result = run(list(sys.argv[1:] if argv is None else argv))
    except Exception:  # noqa: BLE001 - never raise: the updater reads what is printed whatever happens
        result = {"ok": False, "reason": "internal_error"}
    try:
        if isinstance(result, list):
            sys.stdout.write("".join(f"{line}\n" for line in result))
        else:
            sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        sys.stdout.flush()
    except Exception:  # noqa: BLE001, S110 - a closed stdout leaves nothing to tell
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
