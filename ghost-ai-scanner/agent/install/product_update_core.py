"""product_update_core.py — the machine-side update rules PatronAI and Cowork DLP share.

Auto-update Phases 6 and 7 (Odoo task 20138, TDD-raven-auto-update.md revision 4, section E5),
design.md decision D1. Standard library only, Python 3.8 or later, never raises.

Both products' updaters (Cowork's check_for_update.sh and .ps1, PatronAI's apply_update.sh and .ps1)
keep their own download, install, backup and health steps and call this file for the rest:

    python3 product_update_core.py <command> --state-dir DIR --product cowork|patronai [options]

Every command prints exactly one JSON object on one line and exits 0; a problem is a field in that
object, never an exception or an exit code. Commands:

    device-id        the machine's random ID, made once and never changed by an update (DEC-42)
    merge-keys       add a release's key file to the machine's, never removing a key (rule V6)
    check            the check order of E5 step 2 on a downloaded release.json, .sig and files
    window           whether to switch now: inside the update window, or past the deadline
    journal-begin    written just before a switch; journal-end removes it afterwards
    journal-pending  a switch that never finished (decision D5: the updater restores and reports)
    switched         record a switch: the new highest build, and probation from now
    probation        each run after a switch: wait, pass (known-good) or fail (DEC-49)
    block            never take this release again
    report           the last_update the updater sends, cleaned of links and line breaks (AC-9)
    count-log        PatronAI's health counts from agent.log since the switch
    adopt            check the installed files against the signed release of this version (Phase 8)
    state            the state, for the updater and for support

It makes no network call and changes no install: the updaters do both. The canonical copy lives in
raven-enterprise (agent/product/); each product carries it and raven_ed25519.py verbatim, and
PINS.json holds both SHA-256s (DEC-47, D1).

Phase 8 (TDD E7, design.md D6 to D8): `adopt` is the self-check of a machine whose state holds no
signed release yet, the bootstrap that came through the old path or a fresh install. It checks the
signed release of the installed version and its packages, then compares the installed files with the
packages' members, and records the release and its build (the floor from then on). A bootstrap adopted
with its pre-bootstrap copy goes through probation marked as the bootstrap: a failure is reported as
`bootstrap:health:<signal>`, which the Hub reads as an undone bootstrap.
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

STATE_SCHEMA = 1
PRODUCTS = ("cowork", "patronai")
PATRONAI_FILES = frozenset({"bundle-unix.zip", "bundle-windows.zip"})
KEY_STATUSES = ("active", "standby", "retired")
REPORT_STATUSES = ("switched", "failed", "rolled_back")
PROBATION = timedelta(hours=24)
PATRONAI_MIN_HEARTBEATS = 12  # answered 2xx during probation (DEC-49)
PATRONAI_MIN_SCANS = 1
REASON_MAX = 120
BLOCKED_KEEP = 50
CHUNK_BYTES = 1024 * 1024
MAX_SMALL_FILE = 1024 * 1024  # release.json, signatures, keys and state are small
MAX_LOG_BYTES = 8 * 1024 * 1024  # count-log reads at most the last 8 MB of agent.log

STATE_FILE = "update-state.json"
JOURNAL_FILE = "update-journal.json"
DEVICE_ID_FILE = "device_id"
KEYS_FILE = "trusted_keys.json"
BOOTSTRAP_PREFIX = "bootstrap:"
UNVERIFIED = "bootstrap_unverified"

_POSIX = os.name != "nt"
_REPLACE_RETRIES = 5
_REPLACE_PAUSE = 0.4
_RELEASE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_KEY_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_VERSION_RE = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
_HHMM_RE = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_LINK_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S*")


# ── small helpers ────────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: Any) -> Optional[datetime]:
    """An aware UTC datetime for an ISO 8601 string ("Z" allowed), or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def parse_version(value: Any) -> Optional[tuple]:
    """(2, 6, 0) for "2.6.0"; None for anything but X.Y.Z, the products' version format."""
    if not isinstance(value, str) or _VERSION_RE.fullmatch(value.strip()) is None:
        return None
    return tuple(int(part) for part in value.strip().split("."))


def _is_int(value: Any, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _valid_release_id(value: Any, product: Optional[str] = None) -> bool:
    if not isinstance(value, str) or _RELEASE_ID_RE.fullmatch(value) is None:
        return False
    return product is None or value.startswith(product + "-")


def _read_small(path: Any) -> Optional[bytes]:
    try:
        target = Path(path)
        if not target.is_file() or target.stat().st_size > MAX_SMALL_FILE:
            return None
        return target.read_bytes()
    except Exception:  # noqa: BLE001
        return None


def _read_json(path: Any) -> Any:
    raw = _read_small(path)
    if raw is None:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _ensure_dir(folder: Path) -> bool:
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if _POSIX:
            os.chmod(folder, 0o700)
        return True
    except Exception:  # noqa: BLE001
        return folder.is_dir()


def _atomic_write(path: Path, data: bytes) -> bool:
    """Write through a temp file in the same folder and os.replace it in, 0600 on POSIX. A Windows
    replace refused while something reads the file is retried a few times."""
    try:
        if not _ensure_dir(path.parent):
            return False
        handle, temp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            if _POSIX:
                os.chmod(temp, 0o600)
            for attempt in range(_REPLACE_RETRIES):
                try:
                    os.replace(temp, str(path))
                    return True
                except PermissionError:
                    if attempt == _REPLACE_RETRIES - 1:
                        raise
                    time.sleep(_REPLACE_PAUSE)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
    except Exception:  # noqa: BLE001
        return False
    return False


def _write_json(path: Path, doc: Any) -> bool:
    return _atomic_write(path, (json.dumps(doc, sort_keys=True, indent=1) + "\n").encode("utf-8"))


# ── state (rule V3: only gains fields; unknown fields are kept) ──────────────

def read_state(state_dir: Path) -> dict[str, Any]:
    doc = _read_json(state_dir / STATE_FILE)
    return doc if isinstance(doc, dict) else {}


def _write_state(state_dir: Path, state: dict[str, Any]) -> bool:
    state["v"] = max(STATE_SCHEMA, state.get("v") if _is_int(state.get("v"), 1) else STATE_SCHEMA)
    return _write_json(state_dir / STATE_FILE, state)


def _max_build(state: dict[str, Any]) -> int:
    value = state.get("max_build")
    return value if _is_int(value, 0) else 0


def _blocked(state: dict[str, Any]) -> list[str]:
    value = state.get("blocked_releases")
    return [r for r in value if isinstance(r, str)] if isinstance(value, list) else []


# ── device_id (DEC-42) ───────────────────────────────────────────────────────

def device_id(state_dir: Path) -> dict[str, Any]:
    path = state_dir / DEVICE_ID_FILE
    raw = _read_small(path)
    current = raw.decode("utf-8", "replace").strip().lower() if raw is not None else ""
    if _UUID_RE.fullmatch(current):
        return {"ok": True, "device_id": current, "created": False}
    fresh = str(uuid.uuid4())
    if not _atomic_write(path, (fresh + "\n").encode("ascii")):
        return {"ok": False, "reason": "write_failed", "device_id": None}
    return {"ok": True, "device_id": fresh, "created": True}


# ── trusted keys (FR-13, V6), the same rules as raven_update_core ────────────

def _public_key(entry: Any) -> Optional[bytes]:
    try:
        raw = base64.b64decode(entry["public_key"], validate=True)
    except Exception:  # noqa: BLE001
        return None
    return raw if len(raw) == 32 else None


def _valid_key(entry: Any) -> bool:
    return (isinstance(entry, dict)
            and isinstance(entry.get("key_id"), str) and _KEY_ID_RE.fullmatch(entry["key_id"]) is not None
            and entry.get("status") in KEY_STATUSES
            and entry.get("algorithm") == "Ed25519"
            and isinstance(entry.get("public_key"), str) and _public_key(entry) is not None)


def parse_keys(doc: Any) -> dict[str, dict[str, Any]]:
    """key_id -> entry for every valid entry. A key ID listed twice keeps its strictest status;
    listed twice with different public keys, it is dropped as ambiguous."""
    if not isinstance(doc, dict) or not _is_int(doc.get("version"), 1) or not isinstance(doc.get("keys"), list):
        return {}
    keys: dict[str, dict[str, Any]] = {}
    ambiguous = set()
    for entry in doc["keys"]:
        if not _valid_key(entry):
            continue
        key_id = entry["key_id"]
        if key_id not in keys:
            keys[key_id] = dict(entry)
        elif _public_key(keys[key_id]) != _public_key(entry):
            ambiguous.add(key_id)
        elif KEY_STATUSES.index(entry["status"]) > KEY_STATUSES.index(keys[key_id]["status"]):
            keys[key_id]["status"] = entry["status"]
    for key_id in ambiguous:
        keys.pop(key_id, None)
    return keys


def merge_keys(installed: Any, incoming: Any) -> dict[str, Any]:
    """New keys are added; a trusted key may move between active and standby or be retired; a
    retired key stays retired; no key is removed; a known key ID never gets a new public key."""
    inst_doc = installed if isinstance(installed, dict) else {}
    inc_doc = incoming if isinstance(incoming, dict) else {}
    have, offered = parse_keys(inst_doc), parse_keys(inc_doc)
    merged = []
    for key_id, entry in have.items():
        new = offered.get(key_id)
        if new is None or entry["status"] == "retired" or _public_key(new) != _public_key(entry):
            merged.append(dict(entry))
            continue
        both = {**new, **entry}
        both["status"] = new["status"]
        merged.append(both)
    merged.extend(dict(entry) for key_id, entry in offered.items() if key_id not in have)
    version = max(inst_doc.get("version") if _is_int(inst_doc.get("version"), 1) else 1,
                  inc_doc.get("version") if _is_int(inc_doc.get("version"), 1) else 1)
    return {"version": version, "keys": merged}


def merge_keys_command(state_dir: Path, incoming_path: Any) -> dict[str, Any]:
    incoming = _read_json(incoming_path)
    if not parse_keys(incoming):
        return {"ok": False, "reason": "keys_unreadable"}
    path = state_dir / KEYS_FILE
    merged = merge_keys(_read_json(path), incoming)
    if not _write_json(path, merged):
        return {"ok": False, "reason": "write_failed"}
    return {"ok": True, "keys": len(merged["keys"])}


# ── the check (E5 step 2) ────────────────────────────────────────────────────

_VERIFIER: Any = None


def _verifier() -> Any:
    """raven_ed25519 from this file's own folder, loaded once."""
    global _VERIFIER
    if _VERIFIER is None:
        try:
            path = Path(__file__).resolve().parent / "raven_ed25519.py"
            spec = importlib.util.spec_from_file_location("raven_ed25519_for_product_update", str(path))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _VERIFIER = module
        except Exception:  # noqa: BLE001
            return None
    return _VERIFIER


def _signature_problem(raw: bytes, signature_text: Any, key_id: Any, keys: dict[str, Any]) -> Optional[str]:
    if not isinstance(key_id, str) or key_id not in keys:
        return "unknown_key"
    entry = keys[key_id]
    if entry["status"] == "retired":
        return "key_retired"
    if not isinstance(signature_text, str):
        return "bad_signature"
    try:
        signature = base64.b64decode(signature_text.strip(), validate=True)
    except Exception:  # noqa: BLE001
        return "bad_signature"
    if len(signature) != 64:
        return "bad_signature"
    verifier = _verifier()
    if verifier is None:
        return "verifier_unavailable"
    return None if verifier.verify(_public_key(entry), bytes(raw), signature) else "bad_signature"


def _package_names_ok(product: str, version: str, names: list[str]) -> bool:
    if not names or len(set(names)) != len(names):
        return False
    if product == "cowork":
        return names == [f"coworkdlp_v{version}.zip"]
    return set(names) <= PATRONAI_FILES


def release_problem(doc: Any) -> Optional[str]:
    """The first field of a PatronAI or Cowork release.json that breaks the rules Phase 5's CI and
    Super Admin apply (tools/agent_release_ci.product_release_problem), or None."""
    if not isinstance(doc, dict):
        return "not_object"
    product = doc.get("product")
    if product not in PRODUCTS:
        return "product"
    if not _valid_release_id(doc.get("release"), product):
        return "release"
    if not _is_int(doc.get("build"), 1):
        return "build"
    for field in ("version", "min_from"):
        if parse_version(doc.get(field)) is None:
            return field
    if not isinstance(doc.get("is_rollback"), bool):
        return "is_rollback"
    rollback_of = doc.get("rollback_of")
    if (not isinstance(rollback_of, list) or doc["is_rollback"] != bool(rollback_of)
            or not all(_valid_release_id(r, product) for r in rollback_of)):
        return "rollback_of"
    reads = doc.get("reads_state_schema")
    if not (isinstance(reads, list) and len(reads) == 2 and all(_is_int(r, 1) for r in reads)
            and reads[0] <= reads[1]):
        return "reads_state_schema"
    if not _is_int(doc.get("state_schema"), 1) or not reads[0] <= doc["state_schema"] <= reads[1]:
        return "state_schema"
    for field in ("installer", "plugin", "launcher_api", "contents"):
        if field in doc:
            return field
    if not isinstance(doc.get("key_id"), str):
        return "key_id"
    files = doc.get("files")
    if not isinstance(files, list) or not files:
        return "files"
    for entry in files:
        if (not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
                or not _is_int(entry.get("size"), 0)
                or not isinstance(entry.get("sha256"), str) or _SHA256_RE.fullmatch(entry["sha256"]) is None):
            return "files"
    if not _package_names_ok(product, doc["version"], [entry["name"] for entry in files]):
        return "files"
    return None


def check_file(path: Any, size: int, sha256: str) -> Optional[str]:
    """None when the file has this size and SHA-256 (read in chunks); else the reason."""
    try:
        target = Path(path)
        if not target.is_file() or target.stat().st_size != size:
            return "size_mismatch"
        digest = hashlib.sha256()
        total = 0
        with open(str(target), "rb") as handle:
            while True:
                chunk = handle.read(CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > size:
                    return "size_mismatch"
                digest.update(chunk)
        if total != size:
            return "size_mismatch"
        return None if digest.hexdigest() == sha256 else "sha256_mismatch"
    except Exception:  # noqa: BLE001
        return "size_mismatch"


def _verdict(ok: bool, reason: Optional[str] = None, detail: Optional[str] = None,
             doc: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    result: dict[str, Any] = {"ok": ok, "reason": reason, "detail": detail,
                              "report_reason": (reason if not detail else f"{reason}:{detail}")
                              if reason else None}
    if doc is not None:
        result.update({"release": doc.get("release"), "build": doc.get("build"), "version": doc.get("version"),
                       "min_from": doc.get("min_from"), "is_rollback": doc.get("is_rollback"),
                       "files": [{"name": f["name"], "size": f["size"], "sha256": f["sha256"]}
                                 for f in doc.get("files") or [] if isinstance(f, dict)]})
    return result


def check(state_dir: Path, product: str, release_json: Any, signature: Any, installed_version: Any,
          files: Optional[dict[str, str]] = None) -> dict[str, Any]:
    """The check order of TDD E5 step 2, first failure wins:

    1. the signature on release.json by an installed, unretired key  (signature_invalid:<detail>)
    2. release.json follows the product rules                        (release_json_invalid:<field>)
    3. it is this product's release                                  (wrong_product)
    4. its build is above any installed before                       (build_not_newer)
    5. it isn't blocked on this machine                              (release_blocked)
    6. the installed version is at or above min_from                 (below_min_from)
    7. each given file: listed, then its size, then its SHA-256      (size_mismatch, sha256_mismatch)

    Call it once with no files, before downloading a package, and again with the downloaded files.
    """
    raw = _read_small(release_json)
    if raw is None:
        return _verdict(False, "release_json_invalid", "unreadable")
    sig_raw = _read_small(signature)
    try:
        claimed = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        claimed = None
    key_id = claimed.get("key_id") if isinstance(claimed, dict) else None
    keys = parse_keys(_read_json(state_dir / KEYS_FILE))
    problem = _signature_problem(raw, sig_raw.decode("ascii", "replace") if sig_raw is not None else None,
                                 key_id, keys)
    if problem:
        return _verdict(False, "signature_invalid", problem)
    doc = claimed
    problem = release_problem(doc)
    if problem:
        return _verdict(False, "release_json_invalid", problem)
    if doc["product"] != product:
        return _verdict(False, "wrong_product", doc=doc)
    state = read_state(state_dir)
    if doc["build"] <= _max_build(state):
        return _verdict(False, "build_not_newer", doc=doc)
    if doc["release"] in _blocked(state):
        return _verdict(False, "release_blocked", doc=doc)
    installed = parse_version(installed_version)
    if installed is None:
        return _verdict(False, "below_min_from", "installed_unknown", doc)
    if installed < parse_version(doc["min_from"]):
        return _verdict(False, "below_min_from", doc=doc)
    listed = {entry["name"]: entry for entry in doc["files"]}
    for name, path in (files or {}).items():
        entry = listed.get(name)
        if entry is None:
            return _verdict(False, "size_mismatch", "not_listed", doc)
        problem = check_file(path, entry["size"], entry["sha256"])
        if problem:
            return _verdict(False, problem, doc=doc)
    return _verdict(True, doc=doc)


# ── the window (E5 step 4) ───────────────────────────────────────────────────

def _local_time(moment: datetime, tz_name: Any) -> datetime:
    """`moment` in the window's time zone: the device's for "device", and for a zone this machine
    can't load (no zoneinfo before Python 3.9, or no time zone data on Windows)."""
    if isinstance(tz_name, str) and tz_name and tz_name != "device":
        try:
            from zoneinfo import ZoneInfo  # Python 3.9+
            return moment.astimezone(ZoneInfo(tz_name))
        except Exception:  # noqa: BLE001, S110 - an unknown zone means the device's own
            pass
    return moment.astimezone()


def window(window_doc: Any, deadline: Any, past_deadline: bool, now: Optional[datetime] = None) -> dict[str, Any]:
    """Switch inside the window, or once past the deadline. No window means any time. A window
    that doesn't parse means not now, until the deadline."""
    now = now or _now()
    due = parse_time(deadline)
    if past_deadline or (due is not None and now >= due):
        return {"ok": True, "switch": True, "why": "past_deadline"}
    if window_doc is None or window_doc == {}:
        return {"ok": True, "switch": True, "why": "no_window"}
    if not isinstance(window_doc, dict):
        return {"ok": True, "switch": False, "why": "bad_window"}
    start, end = _HHMM_RE.fullmatch(str(window_doc.get("start"))), _HHMM_RE.fullmatch(str(window_doc.get("end")))
    if start is None or end is None:
        return {"ok": True, "switch": False, "why": "bad_window"}
    begin = int(start.group(1)) * 60 + int(start.group(2))
    finish = int(end.group(1)) * 60 + int(end.group(2))
    local = _local_time(now, window_doc.get("tz"))
    minute = local.hour * 60 + local.minute
    if begin == finish:
        inside = True
    elif begin < finish:
        inside = begin <= minute < finish
    else:  # across midnight, such as 20:00 to 06:00
        inside = minute >= begin or minute < finish
    return {"ok": True, "switch": inside, "why": "inside" if inside else "outside"}


# ── journal (section D, decision D5) ─────────────────────────────────────────

def journal_begin(state_dir: Path, release: str, from_version: str, to_version: str, backup: str,
                  now: Optional[datetime] = None) -> dict[str, Any]:
    doc = {"v": STATE_SCHEMA, "release": release, "from": from_version, "to": to_version, "backup": backup,
           "started_at": _iso(now or _now())}
    return {"ok": _write_json(state_dir / JOURNAL_FILE, doc)}


def journal_end(state_dir: Path) -> dict[str, Any]:
    try:
        (state_dir / JOURNAL_FILE).unlink()
    except FileNotFoundError:
        pass
    except Exception:  # noqa: BLE001
        return {"ok": False, "reason": "remove_failed"}
    return {"ok": True}


def journal_pending(state_dir: Path) -> dict[str, Any]:
    path = state_dir / JOURNAL_FILE
    if not path.exists():
        return {"ok": True, "pending": False, "journal": None}
    doc = _read_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("backup"), str):
        return {"ok": True, "pending": True, "journal": None, "reason": "journal_unreadable"}
    return {"ok": True, "pending": True, "journal": doc}


# ── switch, probation and blocking (DEC-49) ──────────────────────────────────

def switched(state_dir: Path, release: str, build: int, version: str, backup: str,
             now: Optional[datetime] = None) -> dict[str, Any]:
    if not _valid_release_id(release) or not _is_int(build, 1) or parse_version(version) is None:
        return {"ok": False, "reason": "bad_arguments"}
    state = read_state(state_dir)
    state["max_build"] = max(_max_build(state), build)
    state["release"], state["version"] = release, version
    state["probation"] = {"release": release, "build": build, "version": version, "since": _iso(now or _now()),
                          "restore": backup, "checks": 0}
    return {"ok": _write_state(state_dir, state)}


def _clean_reason(value: Any) -> Optional[str]:
    """At most 120 characters, no links and no line breaks: what the Hub accepts (AC-9)."""
    if value is None:
        return None
    text = _LINK_RE.sub("[link]", str(value))
    text = " ".join(text.split())
    return text[:REASON_MAX] or None


def block(state_dir: Path, release: str) -> dict[str, Any]:
    if not _valid_release_id(release):
        return {"ok": False, "reason": "bad_arguments"}
    state = read_state(state_dir)
    blocked = [r for r in _blocked(state) if r != release] + [release]
    state["blocked_releases"] = blocked[-BLOCKED_KEEP:]
    return {"ok": _write_state(state_dir, state), "blocked_releases": state["blocked_releases"]}


def probation(state_dir: Path, product: str, healthy: bool, signal: Optional[str] = None,
              heartbeats_ok: int = 0, scans: int = 0, now: Optional[datetime] = None) -> dict[str, Any]:
    """`wait` while the release is in probation, `pass` once it is known-good, `fail` on any
    unhealthy check: the release is then blocked and the result names the backup to restore."""
    now = now or _now()
    state = read_state(state_dir)
    current = state.get("probation")
    if not isinstance(current, dict) or not _valid_release_id(current.get("release")):
        return {"ok": True, "verdict": "none", "in_probation": False}
    release = current["release"]
    if not healthy:
        prefix = BOOTSTRAP_PREFIX if current.get("bootstrap") is True else ""
        reason = _clean_reason(f"{prefix}health:{signal or 'unknown'}")
        state["probation"] = None
        state["blocked_releases"] = ([r for r in _blocked(state) if r != release] + [release])[-BLOCKED_KEEP:]
        known = state.get("known_good") if isinstance(state.get("known_good"), dict) else {}
        state["release"], state["version"] = known.get("release"), known.get("version")
        ok = _write_state(state_dir, state)
        return {"ok": ok, "verdict": "fail", "in_probation": False, "release": release,
                "version": current.get("version"), "restore": current.get("restore"), "reason": reason}
    current["checks"] = (current.get("checks") if _is_int(current.get("checks"), 0) else 0) + 1
    since = parse_time(current.get("since")) or now
    passed = now - since >= PROBATION
    if product == "patronai":
        passed = passed and heartbeats_ok >= PATRONAI_MIN_HEARTBEATS and scans >= PATRONAI_MIN_SCANS
    if not passed:
        state["probation"] = current
        return {"ok": _write_state(state_dir, state), "verdict": "wait", "in_probation": True,
                "release": release, "since": current.get("since")}
    state["probation"] = None
    state["known_good"] = {"release": release, "version": current.get("version"), "since": _iso(now)}
    ok = _write_state(state_dir, state)
    result = {"ok": ok, "verdict": "pass", "in_probation": False, "release": release,
              "spare": current.get("restore")}
    if current.get("bootstrap") is True:
        result["bootstrap"] = True  # the pre-bootstrap copy can go: below the bootstrap is a reinstall
    return result


# ── adopt: the self-check of a machine with no signed release yet (Phase 8) ──

def _member_path(name: str) -> Optional[tuple]:
    """The parts of a zip member's relative path, or None when it is absolute or climbs out."""
    text = name.replace("\\", "/")
    if text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return None
    parts = tuple(part for part in text.split("/") if part not in ("", "."))
    if not parts or ".." in parts:
        return None
    return parts


def _sha256_of(path: Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(CHUNK_BYTES), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _member_sha256(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    digest = hashlib.sha256()
    with archive.open(info) as handle:
        for chunk in iter(lambda: handle.read(CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _installed_problem(package: Any, root: Path, prefix: str, skip: list[str]) -> Optional[str]:
    """None when every member of the package (under `prefix`) is installed under `root` unchanged;
    else the first member that isn't, as `<file>` (or `unsafe_member`, `unreadable_package`)."""
    prefix_parts = _member_path(prefix) if prefix else ()
    if prefix and prefix_parts is None:
        return "unsafe_member"
    try:
        with zipfile.ZipFile(str(package)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                parts = _member_path(info.filename)
                if parts is None:
                    return "unsafe_member"
                if parts[:len(prefix_parts)] != prefix_parts:
                    continue
                parts = parts[len(prefix_parts):]
                if not parts:
                    continue
                relative = "/".join(parts)
                if any(fnmatch.fnmatchcase(relative, pattern) for pattern in skip):
                    continue
                if _sha256_of(root.joinpath(*parts)) != _member_sha256(archive, info):
                    return relative
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError, EOFError):
        return "unreadable_package"
    return None


def adopt(state_dir: Path, product: str, release_json: Any, signature: Any, installed_version: Any,
          files: dict[str, str], root: Any, prefix: str = "", skip: Optional[list[str]] = None,
          backup: Optional[str] = None, since: Optional[datetime] = None,
          now: Optional[datetime] = None) -> dict[str, Any]:
    """`already` when the state holds a release; `refused` with a check reason when the release or a
    package fails its check; `unverified` with `bootstrap_unverified:<file>` when an installed file
    differs from the package; else `adopted`, in probation as the bootstrap when `backup` is given."""
    state = read_state(state_dir)
    if _valid_release_id(state.get("release")):
        return {"ok": True, "verdict": "already", "release": state["release"]}
    raw = _read_small(release_json)
    if raw is None:
        return {"ok": True, "verdict": "refused", "reason": "release_json_invalid:unreadable"}
    sig_raw = _read_small(signature)
    try:
        claimed = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        claimed = None
    key_id = claimed.get("key_id") if isinstance(claimed, dict) else None
    problem = _signature_problem(raw, sig_raw.decode("ascii", "replace") if sig_raw is not None else None,
                                 key_id, parse_keys(_read_json(state_dir / KEYS_FILE)))
    if problem:
        return {"ok": True, "verdict": "refused", "reason": f"signature_invalid:{problem}"}
    doc = claimed
    problem = release_problem(doc)
    if problem:
        return {"ok": True, "verdict": "refused", "reason": f"release_json_invalid:{problem}"}
    if doc["product"] != product:
        return {"ok": True, "verdict": "refused", "reason": "wrong_product", "release": doc["release"]}
    if doc["version"] != installed_version:
        return {"ok": True, "verdict": "refused", "reason": "version_mismatch", "release": doc["release"]}
    listed = {entry["name"]: entry for entry in doc["files"]}
    if not files:
        return {"ok": True, "verdict": "refused", "reason": "size_mismatch:no_package", "release": doc["release"]}
    for name, path in files.items():
        entry = listed.get(name)
        problem = "size_mismatch" if entry is None else check_file(path, entry["size"], entry["sha256"])
        if problem:
            return {"ok": True, "verdict": "refused", "reason": problem, "release": doc["release"]}
    root_path = Path(str(root))
    for path in files.values():
        problem = _installed_problem(path, root_path, prefix, list(skip or []))
        if problem:
            return {"ok": True, "verdict": "unverified", "release": doc["release"], "version": doc["version"],
                    "reason": _clean_reason(f"{UNVERIFIED}:{problem}")}
    now = now or _now()
    state["max_build"] = max(_max_build(state), doc["build"])
    state["release"], state["version"] = doc["release"], doc["version"]
    if backup:
        state["probation"] = {"release": doc["release"], "build": doc["build"], "version": doc["version"],
                              "since": _iso(since or now), "restore": backup, "checks": 0, "bootstrap": True}
    else:
        state["probation"] = None
        state["known_good"] = {"release": doc["release"], "version": doc["version"], "since": _iso(now)}
    return {"ok": _write_state(state_dir, state), "verdict": "adopted", "release": doc["release"],
            "build": doc["build"], "version": doc["version"], "in_probation": bool(backup)}


# ── report and PatronAI's log counts ─────────────────────────────────────────

def report(state_dir: Path, product: str, status: str, release: Any, from_version: Any, to_version: Any,
           reason: Any, now: Optional[datetime] = None) -> dict[str, Any]:
    """The last_update to send. A release that isn't this product's is left out (the Hub refuses
    one), and so are versions that aren't X.Y.Z."""
    if status not in REPORT_STATUSES:
        return {"ok": False, "reason": "bad_status"}
    last = {"status": status,
            "release": release if _valid_release_id(release, product) else None,
            "from": from_version if parse_version(from_version) else None,
            "to": to_version if parse_version(to_version) else None,
            "at": _iso(now or _now()),
            "reason": _clean_reason(reason)}
    state = read_state(state_dir)
    state["last_update"] = last
    return {"ok": _write_state(state_dir, state), "last_update": last}


def _status_2xx(value: Any) -> bool:
    return _is_int(value, 200) and value <= 299


def count_log(log_path: Any, since: Any) -> dict[str, Any]:
    """Heartbeats answered 2xx and scan uploads answered 2xx in agent.log at or after `since`.
    Lines look like {"ts": "...", "type": "heartbeat"|"scan", "http_status": 200}: heartbeat.* and the
    scan runners (run_scan.sh, scan.ps1) write them."""
    start = parse_time(since)
    if start is None:
        return {"ok": False, "reason": "bad_since", "heartbeats_ok": 0, "scans": 0}
    heartbeats = scans = 0
    try:
        with open(str(log_path), "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - MAX_LOG_BYTES))
            data = handle.read()
    except Exception:  # noqa: BLE001
        return {"ok": True, "heartbeats_ok": 0, "scans": 0}
    for line in data.decode("utf-8", "replace").splitlines():
        try:
            entry = json.loads(line)
        except Exception:  # noqa: BLE001, S112 - a line that isn't JSON isn't a heartbeat
            continue
        if not isinstance(entry, dict):
            continue
        moment = parse_time(entry.get("ts"))
        if moment is None or moment < start or not _status_2xx(entry.get("http_status")):
            continue
        if entry.get("type") == "heartbeat":
            heartbeats += 1
        elif entry.get("type") == "scan":
            scans += 1
    return {"ok": True, "heartbeats_ok": heartbeats, "scans": scans}


# ── command line ─────────────────────────────────────────────────────────────

class _ArgumentError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # never exit 2: the caller reads one JSON line
        raise _ArgumentError(message)


def _parser() -> _Parser:
    parser = _Parser(prog="product_update_core.py", add_help=False)
    parser.add_argument("command", choices=("device-id", "merge-keys", "check", "window", "journal-begin",
                                            "journal-end", "journal-pending", "switched", "probation", "block",
                                            "report", "count-log", "adopt", "state"))
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--product", required=True, choices=PRODUCTS)
    parser.add_argument("--incoming")
    parser.add_argument("--release-json")
    parser.add_argument("--sig")
    parser.add_argument("--file", action="append", default=[])
    parser.add_argument("--version")
    parser.add_argument("--window")
    parser.add_argument("--deadline")
    parser.add_argument("--past-deadline", action="store_true")
    parser.add_argument("--release")
    parser.add_argument("--build", type=int)
    parser.add_argument("--from", dest="from_version")
    parser.add_argument("--to", dest="to_version")
    parser.add_argument("--backup")
    parser.add_argument("--healthy", type=int, choices=(0, 1))
    parser.add_argument("--signal")
    parser.add_argument("--heartbeats-ok", type=int, default=0)
    parser.add_argument("--scans", type=int, default=0)
    parser.add_argument("--status")
    parser.add_argument("--reason")
    parser.add_argument("--log")
    parser.add_argument("--since")
    parser.add_argument("--now")
    parser.add_argument("--root")
    parser.add_argument("--prefix", default="")
    parser.add_argument("--skip", action="append", default=[])
    return parser


def _files(values: list[str]) -> Optional[dict[str, str]]:
    files: dict[str, str] = {}
    for value in values:
        name, sep, path = value.partition("=")
        if not sep or not name or not path or name in files:
            return None
        files[name] = path
    return files


def run(argv: list[str]) -> dict[str, Any]:
    try:
        args = _parser().parse_args(argv)
    except _ArgumentError:
        return {"ok": False, "reason": "bad_arguments"}
    now = parse_time(args.now) if args.now else None
    if args.now and now is None:
        return {"ok": False, "reason": "bad_arguments"}
    state_dir = Path(args.state_dir)
    command = args.command
    if command == "device-id":
        return device_id(state_dir)
    if command == "merge-keys":
        return merge_keys_command(state_dir, args.incoming) if args.incoming else {"ok": False, "reason": "bad_arguments"}
    if command == "check":
        files = _files(args.file)
        if files is None or not args.release_json or not args.sig:
            return {"ok": False, "reason": "bad_arguments"}
        return check(state_dir, args.product, args.release_json, args.sig, args.version, files)
    if command == "window":
        if args.window is None or args.window.strip() in ("", "null"):
            window_doc = None
        else:
            try:
                window_doc = json.loads(args.window)
            except ValueError:
                window_doc = "unreadable"
        return window(window_doc, args.deadline, args.past_deadline, now)
    if command == "journal-begin":
        if not (args.release and args.backup):
            return {"ok": False, "reason": "bad_arguments"}
        return journal_begin(state_dir, args.release, args.from_version or "", args.to_version or "", args.backup, now)
    if command == "journal-end":
        return journal_end(state_dir)
    if command == "journal-pending":
        return journal_pending(state_dir)
    if command == "switched":
        if not (args.release and args.version and args.backup) or args.build is None:
            return {"ok": False, "reason": "bad_arguments"}
        return switched(state_dir, args.release, args.build, args.version, args.backup, now)
    if command == "probation":
        if args.healthy is None:
            return {"ok": False, "reason": "bad_arguments"}
        return probation(state_dir, args.product, bool(args.healthy), args.signal, args.heartbeats_ok, args.scans, now)
    if command == "block":
        return block(state_dir, args.release or "")
    if command == "report":
        return report(state_dir, args.product, args.status or "", args.release, args.from_version, args.to_version,
                      args.reason, now)
    if command == "count-log":
        if not args.log:
            return {"ok": False, "reason": "bad_arguments"}
        return count_log(args.log, args.since)
    if command == "adopt":
        files = _files(args.file)
        since = parse_time(args.since) if args.since else None
        if files is None or not (args.release_json and args.sig and args.root) or (args.since and since is None):
            return {"ok": False, "reason": "bad_arguments"}
        return adopt(state_dir, args.product, args.release_json, args.sig, args.version, files, args.root,
                     args.prefix, args.skip, args.backup, since, now)
    return {"ok": True, "state": read_state(state_dir)}


def main(argv: Optional[list[str]] = None) -> int:
    try:
        result = run(list(sys.argv[1:] if argv is None else argv))
    except Exception:  # noqa: BLE001 - never raise: the updater reads one JSON line whatever happens
        result = {"ok": False, "reason": "internal_error"}
    try:
        sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        sys.stdout.flush()
    except Exception:  # noqa: BLE001, S110 - a closed stdout leaves nothing to tell
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
