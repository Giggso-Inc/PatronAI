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
  bootstrap-stage        (auto-update Phase 8) run from today's unzipped bundle by the new heartbeat during today's
                         smoke test: copy the new updater files into ~/.patronai/_bootstrap_stage
  bootstrap-install      run from that stage by a later heartbeat, once today's updater has finished and kept the
                         update: save the pre-bootstrap copy, rename the new updater into place, write bootstrap.json
  bootstrap-state        what bootstrap.json says for the installed version; the release adopt won't try again
  bootstrap-end          forget bootstrap.json (with --drop-copy its copy too; with --skip record that release)
  drop-copy              delete one pre-bootstrap copy, and nothing else

The bootstrap (raven-enterprise design.md, Phase 8 slice 6): today's apply_update.* copies only five scripts, but it
unzips the whole bundle, which carries the new updater, and runs the new heartbeat as its smoke test before deleting
it. The new heartbeat stages the updater files then; a later heartbeat installs them, only once today's updater has
finished (no update.lock younger than 2 hours) and kept the update (agent_version.txt is the staged version), so a
rollback by today's updater never leaves the new updater over old scripts.

Standard library only, Python 3.8 or later, never raises: every command prints one JSON line (`get` prints lines)
and exits 0. Nothing here prints a link, the install token or a key.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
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
# The bootstrap (Phase 8 slice 6).
SIGNED_UPDATER_MARK = b"Signed releases only"   # in the first line of the signed apply_update.sh and .ps1
UPDATER_SCRIPT = {"unix": "apply_update.sh", "windows": "apply_update.ps1"}
TODAYS_FIVE = {"unix": ("heartbeat.sh", "scan.sh", "hook_chain.sh", "pre_commit_hook.sh", "diagnose.sh"),
               "windows": ("heartbeat.ps1", "scan.ps1", "hook_chain.ps1", "pre_commit_hook.ps1", "diagnose.ps1")}
VERSION_FILE = "agent_version.txt"
LOCK_NAME = "update.lock"
LOCK_STALE_S = 7200          # as both updaters: an older lock is from a run that died
STAGE_DIR = "_bootstrap_stage"
STAGE_FILE = "stage.json"
EXTRACT_PREFIX = "patronai-update-extract-"   # today's apply_update.* unzips the bundle into a folder named so
BOOTSTRAP_FILE = "bootstrap.json"
ADOPT_FILE = "adopt.json"
PRE_BOOTSTRAP_PREFIX = "_pre_bootstrap_"
RETRY_AFTER_S = 86400        # a failed install is tried again a day later
CHECK_TIMEOUT_S = 60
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
_TODAYS_BACKUP_RE = re.compile(r"_backup_([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})?_([0-9]{1,12})")
_PRE_BOOTSTRAP_RE = re.compile(PRE_BOOTSTRAP_PREFIX + r"[0-9]{1,12}")
_ISO_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})?")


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

def _current(value: Any) -> dict[str, Any] | None:
    """The machine's own release as the server passed it on, for its self-check; None unless every field is sound."""
    if not isinstance(value, dict):
        return None
    release, version, build = value.get("release"), value.get("version"), _int(value.get("build"))
    if not (isinstance(release, str) and _RELEASE_RE.fullmatch(release)
            and isinstance(version, str) and _VERSION_RE.fullmatch(version) and build and build >= 1):
        return None
    links = {name: value.get(name) for name in ("release_json_url", "release_json_sig_url", "download_url")}
    if not all(isinstance(link, str) and _LINK_RE.fullmatch(link) for link in links.values()):
        return None
    return {"release": release, "version": version, "build": build, **links}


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
    current = _current(answer.get("current"))
    if current:
        plan["current"] = current   # passed on whenever the server answered, offer or not (Phase 8 D6)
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


# ── the bootstrap (auto-update Phase 8, slice 6) ─────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _version_in(path: Path) -> str | None:
    """X.Y.Z from a version file, with or without a byte-order mark (Windows PowerShell 5.1 writes one)."""
    try:
        text = path.read_bytes()[:64].decode("utf-8-sig").strip()
    except Exception:  # noqa: BLE001 - unreadable is no version
        return None
    return text if _VERSION_RE.fullmatch(text) else None


def _updater_kind(agent_dir: Path, os_name: str) -> str:
    """`signed` when the installed apply_update.* is the signed updater, `todays` when it is today's, else `none`."""
    path = agent_dir / UPDATER_SCRIPT[os_name]
    try:
        if path.is_symlink() or not path.is_file():
            return "none"
        with open(path, "rb") as handle:
            head = handle.read(400)
    except Exception:  # noqa: BLE001
        return "none"
    return "signed" if SIGNED_UPDATER_MARK in head else "todays"


def _bootstrap_files(os_name: str) -> tuple[str, ...]:
    """What the bootstrap stages: what it installs, in order (the modules first, the updater script last), and the
    bundle's key file, whose keys it merges into trusted_keys.json as a fresh install does."""
    return (*reversed(UPDATER_FILES), UPDATER_SCRIPT[os_name], KEYS_FILE)


def _same_bytes(one: Path, other: Path) -> bool:
    try:
        return one.is_file() and other.is_file() and one.read_bytes() == other.read_bytes()
    except Exception:  # noqa: BLE001
        return False


def _owned_folder(path: Path) -> bool:
    """A real folder (not a link), and on macOS and Linux one this user owns."""
    try:
        if path.is_symlink() or not path.is_dir():
            return False
        return not hasattr(os, "getuid") or path.stat().st_uid == os.getuid()
    except Exception:  # noqa: BLE001
        return False


def _remove_folder(path: Path) -> None:
    """Remove a folder this code made, or the link standing where it should be."""
    try:
        if path.is_symlink():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
    except Exception:  # noqa: BLE001, S110 - left for the next run
        pass


def _agent_log(agent_dir: Path, kind: str, **fields: str) -> None:
    """One line in agent.log, as the updaters write them. Never a link or a token."""
    line = {"ts": _iso(_now()), "type": kind, **{k: " ".join(str(v).split())[:160] for k, v in fields.items()}}
    try:
        with open(agent_dir / "agent.log", "a", encoding="utf-8") as log:
            log.write(json.dumps(line, separators=(",", ":")) + "\n")
    except Exception:  # noqa: BLE001, S110 - no log is no reason to stop
        pass


def bootstrap_stage(bundle: Path, agent_dir: Path, os_name: str) -> dict[str, Any]:
    """Copy the new updater from today's unzipped bundle into the stage. Only while today's updater is installed,
    only from a folder named as today's updater names it, owned by this user, whose heartbeat is the one running."""
    if os_name not in UPDATER_SCRIPT:
        return {"ok": False, "reason": "bad_arguments", "staged": False}
    kind = _updater_kind(agent_dir, os_name)
    if kind != "todays":
        return {"ok": True, "staged": False, "why": f"{kind}_updater"}
    heartbeat = TODAYS_FIVE[os_name][0]
    if not bundle.name.startswith(EXTRACT_PREFIX) or not _owned_folder(bundle) \
            or not _same_bytes(bundle / heartbeat, agent_dir / heartbeat):
        return {"ok": True, "staged": False, "why": "not_this_bundle"}
    version = _version_in(agent_dir / VERSION_FILE)
    if version is None:
        return {"ok": True, "staged": False, "why": "no_version"}
    names = _bootstrap_files(os_name)
    for name in names:
        source = bundle / name
        if source.is_symlink() or not source.is_file():
            return {"ok": True, "staged": False, "why": "bundle_incomplete", "detail": name}
        if name.endswith(".py"):
            try:
                compile(source.read_bytes(), name, "exec", dont_inherit=True)
            except Exception:  # noqa: BLE001
                return {"ok": True, "staged": False, "why": "syntax_check_failed", "detail": name}
    if not isinstance(_read_json(bundle / KEYS_FILE), dict):
        return {"ok": True, "staged": False, "why": "syntax_check_failed", "detail": KEYS_FILE}
    stage = agent_dir / STAGE_DIR
    temp = agent_dir / f"{STAGE_DIR}.new.{os.getpid()}"
    try:
        _remove_folder(temp)
        temp.mkdir()
        for name in names:
            shutil.copyfile(str(bundle / name), str(temp / name))
        if not _write_json(temp / STAGE_FILE, {"v": 1, "version": version, "os": os_name, "at": _iso(_now())}):
            raise OSError("stage.json")
        _remove_folder(stage)
        os.replace(str(temp), str(stage))
    except Exception:  # noqa: BLE001 - a half stage is removed; the next attempt stages again
        _remove_folder(temp)
        return {"ok": False, "reason": "stage_failed", "staged": False}
    _agent_log(agent_dir, "bootstrap_staged", version=version)
    return {"ok": True, "staged": True, "version": version}


def _lock_started(path: Path) -> float | None:
    """When the run holding update.lock started: its `started_at` (seconds, or an ISO time as today's Windows
    updater writes it), else the file's own time. None when there is no lock."""
    try:
        if not path.exists() and not path.is_symlink():
            return None
        mtime = path.lstat().st_mtime
    except Exception:  # noqa: BLE001
        return None
    doc = None
    try:
        doc = json.loads(path.read_bytes()[:4096].decode("utf-8-sig"))
    except Exception:  # noqa: BLE001 - unreadable: the file's own time
        doc = None
    started = doc.get("started_at") if isinstance(doc, dict) else None
    if isinstance(started, (int, float)) and not isinstance(started, bool):
        return float(started)
    if isinstance(started, str):
        text = started.strip()
        if re.fullmatch(r"[0-9]{1,12}(\.[0-9]+)?", text):
            return float(text)
        found = _ISO_RE.fullmatch(text)
        if found:   # .NET's "o" format has seven fraction digits; Python reads at most six
            fraction = (found.group(2) or "")[:7]
            moment = _time(found.group(1) + fraction + (found.group(3) or "Z"))
            if moment is not None:
                return moment.timestamp()
    return mtime


def _take_lock(agent_dir: Path, now: float) -> bool:
    path = agent_dir / LOCK_NAME
    started = _lock_started(path)
    if started is not None:
        if now - started < LOCK_STALE_S:
            return False
        try:
            path.unlink()
        except Exception:  # noqa: BLE001
            return False
    try:
        handle = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except Exception:  # noqa: BLE001 - another run took it first
        return False
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        out.write(json.dumps({"pid": os.getpid(), "started_at": int(now)}) + "\n")
    return True


def _drop_lock(agent_dir: Path) -> None:
    path = agent_dir / LOCK_NAME
    doc = _read_json(path)
    if isinstance(doc, dict) and doc.get("pid") == os.getpid():
        try:
            path.unlink()
        except Exception:  # noqa: BLE001, S110 - a lock left behind goes stale in 2 hours
            pass


def _todays_backup(agent_dir: Path, os_name: str, version: str) -> tuple[Path, str] | None:
    """Today's newest backup of another version than `version` (the old scripts), and that version."""
    found: list[tuple[int, Path, str]] = []
    try:
        entries = list(agent_dir.iterdir())
    except Exception:  # noqa: BLE001
        return None
    heartbeat = TODAYS_FIVE[os_name][0]
    for entry in entries:
        match = _TODAYS_BACKUP_RE.fullmatch(entry.name)
        if not match or entry.is_symlink() or not entry.is_dir() or not (entry / heartbeat).is_file():
            continue
        old = _version_in(entry / VERSION_FILE) or match.group(1) or ""
        if old != version:
            found.append((int(match.group(2)), entry, old))
    if not found:
        return None
    _, path, old = max(found, key=lambda item: item[0])
    return path, old


def _install(source: Path, target: Path) -> None:
    """Copy beside the target, then rename over it: anything starting now reads the whole old file or the new."""
    temp = target.with_name(f"{target.name}.new.{os.getpid()}")
    try:
        shutil.copyfile(str(source), str(temp))
        os.chmod(str(temp), 0o755 if target.suffix == ".sh" else 0o644)
        os.replace(str(temp), str(target))
    except BaseException:
        try:
            os.unlink(str(temp))
        except Exception:  # noqa: BLE001, S110
            pass
        raise


def _core(agent_dir: Path, *args: str) -> dict[str, Any] | None:
    """One command of the installed module; its JSON answer, or None."""
    try:
        done = subprocess.run([sys.executable, str(agent_dir / "product_update_core.py"), args[0], "--state-dir",
                               str(agent_dir), "--product", "patronai", *args[1:]], capture_output=True, text=True,
                              timeout=CHECK_TIMEOUT_S, check=False)
        lines = done.stdout.strip().splitlines()
        doc = json.loads(lines[-1]) if lines else None
    except Exception:  # noqa: BLE001 - anything else is no answer
        return None
    return doc if isinstance(doc, dict) else None


def _updater_answers(agent_dir: Path) -> bool:
    """The installed module and helper run and answer, as the signed updater's own updater_ok asks."""
    state = _core(agent_dir, "state")
    try:
        got = subprocess.run([sys.executable, str(agent_dir / "patronai_update.py"), "get", "a"], input='{"a":1}',
                             capture_output=True, text=True, timeout=CHECK_TIMEOUT_S, check=False)
    except Exception:  # noqa: BLE001 - anything else is no answer
        return False
    return state is not None and state.get("ok") is True and got.stdout.strip() == "1"


def _failed(agent_dir: Path, why: str, version: str, now: datetime) -> dict[str, Any]:
    _write_json(agent_dir / BOOTSTRAP_FILE, {"v": 1, "failed": why, "at": _iso(now), "version": version})
    _agent_log(agent_dir, "bootstrap_install_failed", reason=why, version=version)
    return {"ok": True, "installed": False, "why": why}


def bootstrap_install(agent_dir: Path, os_name: str, now: datetime | None = None) -> dict[str, Any]:
    """Put the staged updater in place of today's, once today's updater has finished and kept the update."""
    if os_name not in UPDATER_SCRIPT:
        return {"ok": False, "reason": "bad_arguments", "installed": False}
    now = now or _now()
    stage = agent_dir / STAGE_DIR
    staged = _read_json(stage / STAGE_FILE) if not stage.is_symlink() else None
    if not isinstance(staged, dict) or staged.get("os") != os_name \
            or not (isinstance(staged.get("version"), str) and _VERSION_RE.fullmatch(staged["version"])):
        _remove_folder(stage)
        return {"ok": True, "installed": False, "why": "no_stage"}
    version = staged["version"]
    kind = _updater_kind(agent_dir, os_name)
    if kind != "todays":
        if kind == "signed":
            _remove_folder(stage)   # already done
        return {"ok": True, "installed": False, "why": f"{kind}_updater"}
    if _version_in(agent_dir / VERSION_FILE) != version:
        _remove_folder(stage)       # today's updater put the old scripts back, or moved on
        return {"ok": True, "installed": False, "why": "version_changed"}
    earlier = _read_json(agent_dir / BOOTSTRAP_FILE)
    if isinstance(earlier, dict) and earlier.get("failed") and earlier.get("version") == version:
        last = _time(earlier.get("at"))
        if last is not None and (now - last).total_seconds() < RETRY_AFTER_S:
            return {"ok": True, "installed": False, "why": "retry_later"}
    if not _take_lock(agent_dir, now.timestamp()):
        return {"ok": True, "installed": False, "why": "locked"}
    try:
        return _install_bootstrap(agent_dir, stage, os_name, version, now)
    finally:
        _drop_lock(agent_dir)


def _install_bootstrap(agent_dir: Path, stage: Path, os_name: str, version: str, now: datetime) -> dict[str, Any]:
    names = _bootstrap_files(os_name)
    if any((stage / name).is_symlink() or not (stage / name).is_file() for name in names):
        _remove_folder(stage)
        return {"ok": True, "installed": False, "why": "no_stage"}
    old = _todays_backup(agent_dir, os_name, version)
    if old is None:
        return _failed(agent_dir, "no_backup", version, now)
    old_backup, old_version = old
    updater = UPDATER_SCRIPT[os_name]
    copy = agent_dir / f"{PRE_BOOTSTRAP_PREFIX}{int(now.timestamp())}"
    try:
        copy.mkdir()
    except Exception:  # noqa: BLE001 - one already named so (same second) or no room
        return _failed(agent_dir, "backup_failed", version, now)
    try:
        for name in (*TODAYS_FIVE[os_name], VERSION_FILE):
            if (old_backup / name).is_file():
                shutil.copyfile(str(old_backup / name), str(copy / name))
        shutil.copyfile(str(agent_dir / updater), str(copy / updater))
    except Exception:  # noqa: BLE001
        _remove_folder(copy)
        return _failed(agent_dir, "backup_failed", version, now)
    try:
        for name in UPDATER_FILES[::-1]:
            _install(stage / name, agent_dir / name)
    except Exception:  # noqa: BLE001 - today's updater script is not replaced yet
        _remove_folder(copy)
        return _failed(agent_dir, "install_failed", version, now)
    merged = _core(agent_dir, "merge-keys", "--incoming", str(stage / KEYS_FILE))   # never removes a key (V6)
    if merged is None or merged.get("ok") is not True:
        _remove_folder(copy)
        return _failed(agent_dir, "keys_not_merged", version, now)
    try:
        _install(stage / updater, agent_dir / updater)
    except Exception:  # noqa: BLE001
        _remove_folder(copy)
        return _failed(agent_dir, "install_failed", version, now)
    if not _updater_answers(agent_dir):
        try:
            _install(copy / updater, agent_dir / updater)
        except Exception:  # noqa: BLE001, S110 - logged below; the signed updater then says updater_files_missing
            pass
        _remove_folder(copy)
        return _failed(agent_dir, "updater_check_failed", version, now)
    marker = {"v": 1, "version": version, "from": old_version, "backup": str(copy), "since": _iso(now)}
    if not _write_json(agent_dir / BOOTSTRAP_FILE, marker):
        _agent_log(agent_dir, "bootstrap_install_failed", reason="marker_not_written", version=version)
    _remove_folder(stage)
    _agent_log(agent_dir, "bootstrap_installed", **{"from": old_version, "to": version})
    return {"ok": True, "installed": True, "version": version, "from": old_version, "backup": str(copy)}


def _is_copy(agent_dir: Path, path: Any) -> bool:
    """A pre-bootstrap copy: a folder named _pre_bootstrap_<seconds> right in ~/.patronai, not a link."""
    if not isinstance(path, str) or not path:
        return False
    candidate = Path(path)
    try:
        return (_PRE_BOOTSTRAP_RE.fullmatch(candidate.name) is not None and not candidate.is_symlink()
                and os.path.normcase(os.path.realpath(str(candidate.parent)))
                == os.path.normcase(os.path.realpath(str(agent_dir))))
    except Exception:  # noqa: BLE001
        return False


def bootstrap_state(agent_dir: Path, version: str) -> dict[str, Any]:
    """What bootstrap.json says for the installed `version`: its copy (when still there), when it was installed
    and the version before it; `stale` when it names another version. `skip` is a release adopt won't try again."""
    adopt = _read_json(agent_dir / ADOPT_FILE)
    skip = adopt.get("skip") if isinstance(adopt, dict) else None
    out: dict[str, Any] = {"ok": True, "marker": False, "backup": "", "since": "", "from": "", "stale": False,
                           "skip": skip if isinstance(skip, str) and _RELEASE_RE.fullmatch(skip) else ""}
    doc = _read_json(agent_dir / BOOTSTRAP_FILE)
    if not isinstance(doc, dict) or doc.get("failed"):
        return out
    out["marker"] = True
    if doc.get("version") != version:
        out["stale"] = True
        return out
    old, since = doc.get("from"), doc.get("since")
    out["from"] = old if isinstance(old, str) and _VERSION_RE.fullmatch(old) else ""
    out["since"] = since if _time(since) is not None else ""
    backup = doc.get("backup")
    if out["since"] and _is_copy(agent_dir, backup) and Path(backup).is_dir():
        out["backup"] = backup
    return out


def drop_copy(agent_dir: Path, path: str) -> dict[str, Any]:
    """Delete a pre-bootstrap copy, and nothing else."""
    if not _is_copy(agent_dir, path):
        return {"ok": False, "reason": "not_a_copy", "removed": False}
    if not Path(path).is_dir():
        return {"ok": True, "removed": False}
    shutil.rmtree(path, ignore_errors=True)
    return {"ok": not Path(path).exists(), "removed": not Path(path).exists()}


def bootstrap_end(agent_dir: Path, *, drop: bool, skip: str | None) -> dict[str, Any]:
    """Forget bootstrap.json and any stage left behind; with `drop` its copy too; with `skip` record a release
    adopt won't try again."""
    if skip is not None and not _RELEASE_RE.fullmatch(skip):
        return {"ok": False, "reason": "bad_arguments"}
    doc = _read_json(agent_dir / BOOTSTRAP_FILE)
    dropped = False
    if drop and isinstance(doc, dict) and isinstance(doc.get("backup"), str):
        dropped = drop_copy(agent_dir, doc["backup"]).get("removed") is True
    ok = True
    try:
        (agent_dir / BOOTSTRAP_FILE).unlink()
    except FileNotFoundError:
        pass
    except OSError:
        ok = False
    _remove_folder(agent_dir / STAGE_DIR)
    if skip:
        ok = _write_json(agent_dir / ADOPT_FILE, {"v": 1, "skip": skip}) and ok
    return {"ok": ok, "dropped": dropped}


# ── command line ─────────────────────────────────────────────────────────────

class _ArgumentError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _ArgumentError(message)


COMMANDS = ("get", "offer", "check-bundle", "smoke-scan", "health", "queue-report", "next-report", "drop-report",
            "prune", "bootstrap-stage", "bootstrap-install", "bootstrap-state", "bootstrap-end", "drop-copy")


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
    parser.add_argument("--bundle")
    parser.add_argument("--version")
    parser.add_argument("--now")
    parser.add_argument("--skip")
    parser.add_argument("--drop-copy", action="store_true")
    parser.add_argument("--path")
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
    if command.startswith("bootstrap-") or command == "drop-copy":
        return _bootstrap_command(command, state_dir, args)
    if command == "queue-report":
        return queue_report(state_dir, args.device_id or "", _stdin(), args.once)
    if command == "next-report":
        return next_report(state_dir)
    return drop_report(state_dir, args.id or "")


def _bootstrap_command(command: str, agent_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    os_name = (args.os_name or "").strip().lower()
    if command == "bootstrap-stage":
        if not args.bundle:
            return {"ok": False, "reason": "bad_arguments", "staged": False}
        return bootstrap_stage(Path(args.bundle), agent_dir, os_name)
    if command == "bootstrap-install":
        now = _time(args.now) if args.now else None
        if args.now and now is None:
            return {"ok": False, "reason": "bad_arguments", "installed": False}
        return bootstrap_install(agent_dir, os_name, now)
    if command == "bootstrap-state":
        if not args.version:
            return {"ok": False, "reason": "bad_arguments"}
        return bootstrap_state(agent_dir, args.version)
    if command == "bootstrap-end":
        return bootstrap_end(agent_dir, drop=args.drop_copy, skip=args.skip)
    if not args.path:
        return {"ok": False, "reason": "bad_arguments", "removed": False}
    return drop_copy(agent_dir, args.path)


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
