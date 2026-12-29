# =============================================================
# FILE: src/agent_update_relay.py
# VERSION: 1.3.2
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: Relay a PatronAI machine's signed-update check and its update
#          results to the Raven Hub (auto-update Phase 7, slice 4; Odoo task
#          20138, TDD-raven-auto-update.md revision 4 section E, DEC-40,
#          DEC-41, DEC-42). routers/agent_update.py is the HTTP glue.
#
#            machine --install token--> this server --X-Raven-Server-Token-->
#              Hub /api/v1/agent/relay/heartbeat and /api/v1/agent/relay/report
#
#          - WHO IS ASKING. The machine's install token (a UUID whose
#            config/HOOK_AGENTS/<token>/meta.json exists) names the person:
#            meta.json's recipient_email is the Hub's `user`. The machine is
#            the device_id its updater keeps in ~/.patronai/. The token is
#            bound to the first device_id that uses it, so a leaked token
#            can't speak for other machines or report fake rollbacks toward
#            the Hub's automatic halt. The binding is its own object,
#            config/HOOK_AGENTS/<token>/device.json, created only if absent:
#            two first calls at once can't both win, and the other writers
#            of meta.json (hub token link, authorized domains) can't undo it.
#          - THE OFFER comes only from the Hub. This server turns the Hub's
#            storage keys into 15-minute links in its own bucket, where the
#            Hub mirrors signed PatronAI releases, and never passes a key
#            on. Any problem means no offer and a `relay` code: never an
#            unsigned bundle. The machine trusts only the signed
#            release.json, not these links.
#          - THE CALL. One try, 10 seconds, no redirects (a redirect would
#            carry the server token to another host), through the server's
#            own proxy settings. At most one check per token per minute
#            reaches the Hub (per server process): a cheap throttle, like
#            /agent/url-refresh's, not a rate limit. Reports: at most 25 per
#            token per minute, as many as one updater run sends; the rest
#            wait on the machine (`too_soon`).
#          - LOGS carry the token's first 8 characters, the device ID, the
#            outcome and the Hub's HTTP status: never the install token,
#            the server token, a link or a storage key.
#          - THE OLD PATH (auto-update Phase 8, raven-enterprise design.md
#            slice 5). Today's updater takes the update fields of urls.json.
#            legacy_offer() decides them for AgentStore.write_url_bundle:
#            with Hub settings it asks /api/v1/agent/relay/legacy and offers
#            only what the Hub allows (the bootstrap only as the Hub's own
#            mirrored bundle key), with the Hub's opt-in; without them,
#            today's rule, or nothing in signed mode (PATRONAI_SIGNED_MODE).
#            fetch_settings()/hub_settings() read /api/v1/agent/relay/settings
#            for the 15-minute re-mint (agent_url_refresh) and the Deploy
#            Agents tab's read-only view. A relayed bootstrap undo re-mints
#            that token's urls.json at once (D5, decision D-797).
#          - `current` (Phase 8 D6): a machine with no signed release yet
#            gets the Hub's mirrored release of exactly its version, with
#            15-minute links for its bundle, to check itself against.
# ENV:
#   RAVEN_HUB_BASE_URL  the Hub's root; else RAVEN_HUB_URL (both name it)
#   RAVEN_SERVER_TOKEN  the Hub's server token for this org's PatronAI
# AUDIT LOG:
#   v1.0.0  2026-12-28  Initial — update check and report relay.
#   v1.1.0  2026-12-29  The old path asks the Hub; the Hub's settings (Phase 8).
#   v1.2.0  2026-12-29  The check passes the Hub's `current` on, with links (Phase 8 D6).
#   v1.3.0  2026-12-29  A relayed bootstrap undo re-mints the token's urls.json (D-797).
#   v1.3.1  2026-12-29  The binding is claimed in device.json, not written into meta.json (PR #117 review).
#   v1.3.2  2026-12-29  Reports are throttled too (PR #118 review).
# =============================================================
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import requests

log = logging.getLogger("patronai.agent_update_relay")

PRODUCT = "patronai"
RELAY_API = 1
TIMEOUT_SECONDS = 10
LINK_TTL_SECONDS = 900
THROTTLE_SECONDS = 60
REPORTS_PER_WINDOW = 25     # apply_update.* sends at most this many in one run
# store.agent_store.HOOK_AGENTS_PREFIX, kept here because importing the store package loads polars
# (tests/unit/test_agent_update_relay.py checks the two agree).
HOOK_AGENTS_PREFIX = "config/HOOK_AGENTS"
RELEASE_FOLDER = f"{HOOK_AGENTS_PREFIX}/_updates/agent-releases"  # the Hub's agent_mirror.PRODUCT_PREFIX
RELEASE_JSON = "release.json"
SIGNATURE = "release.json.sig"
WINDOWS_BUNDLE = "bundle-windows.zip"
UNIX_BUNDLE = "bundle-unix.zip"
HEARTBEAT_PATH = "/api/v1/agent/relay/heartbeat"
REPORT_PATH = "/api/v1/agent/relay/report"
LEGACY_PATH = "/api/v1/agent/relay/legacy"
SETTINGS_PATH = "/api/v1/agent/relay/settings"
SETTINGS_TTL_SECONDS = 300
SETTINGS_RETRY_SECONDS = 60
OLD_PATH_OFFERS = ("unsigned", "bootstrap")  # the Hub's reasons that come with offer: true
# scripts/build_agent_update_bundle.SIGNED_MODE_ENV (tests/unit/test_agent_old_path.py checks the two agree).
SIGNED_MODE_ENV = "PATRONAI_SIGNED_MODE"
SERVER_TOKEN_HEADER = "X-Raven-Server-Token"
REPORT_STATUSES = ("switched", "failed", "rolled_back")  # never `staged`: products don't stage (D6)

_TOKEN_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_VERSION_RE = re.compile(r"^\d{1,6}\.\d{1,6}\.\d{1,6}$")
_RELEASE_RE = re.compile(r"^patronai-[A-Za-z0-9][A-Za-z0-9._-]{0,54}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,128}@[^@\s]{1,253}$")  # the Hub's own rule for `user`
_OS_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_HHMM_RE = re.compile(r"^\d{2}:\d{2}$")
_NEXT_CHECK_RANGE = (60, 7 * 24 * 3600)
_WINDOWS_NAMES = ("windows",)
_UNIX_NAMES = ("linux", "macos", "mac", "darwin")
_THROTTLE_KEEP = 10000
_REASON_RE = re.compile(r"^[a-z_]{1,40}$")
_COHORT_RE = re.compile(r"^[a-z_]{1,20}$")

_last_check: dict[str, float] = {}
_reports: dict[str, tuple[float, int]] = {}     # token -> (when its window began, reports in it)
_last_check_lock = threading.Lock()
_settings_cache: dict[str, tuple[float, dict | None]] = {}


class RelayProblem(Exception):
    """Why a machine gets no offer, or why its report wasn't relayed: a short code it can log."""

    def __init__(self, code: str, http_status: Optional[int] = None):
        super().__init__(code)
        self.code = code
        self.http_status = http_status


# ── identity ─────────────────────────────────────────────────────────────────

def canonical_token(value: Any) -> Optional[str]:
    """The install token when it looks like one (a UUID, as create_package makes), else None.
    Checked before it goes into a storage key."""
    if not isinstance(value, str) or not _TOKEN_RE.match(value.strip()):
        return None
    return value.strip().lower()


def canonical_device_id(value: Any) -> Optional[str]:
    """The lower-case UUID the Hub expects, or None (the Hub's device_auth.canonical_device_id)."""
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        return None
    try:
        return str(uuid.UUID(value.strip()))
    except ValueError:
        return None


def _meta_key(token: str) -> str:
    return f"{HOOK_AGENTS_PREFIX}/{token}/meta.json"


def read_meta(store, token: str) -> Optional[dict]:
    """The token's meta.json, or None when the token is unknown or its file unreadable."""
    try:
        raw = store._get(_meta_key(token))
        meta = json.loads(raw) if raw else None
    except Exception:  # noqa: BLE001 — unreadable is unknown
        return None
    return meta if isinstance(meta, dict) else None


def _binding_key(token: str) -> str:
    return f"{HOOK_AGENTS_PREFIX}/{token}/device.json"


def bound_device(store, token: str) -> Optional[str]:
    """The device_id this token is bound to, or None when no device has claimed it. A binding that
    can't be read is a refusal, never "unbound"."""
    try:
        raw = store._get_strict(_binding_key(token))
        binding = json.loads(raw) if raw else None
    except Exception as exc:  # noqa: BLE001 — a storage error or a damaged object
        log.warning("agent_update_relay token=%s... binding unreadable: %s", token[:8], type(exc).__name__)
        raise RelayProblem("bind_failed") from exc
    if binding is None and not raw:
        return None
    device_id = canonical_device_id(binding.get("device_id")) if isinstance(binding, dict) else None
    if device_id is None:
        raise RelayProblem("bind_failed")
    return device_id


def _bind(store, token: str, device_id: str) -> None:
    """The token speaks for one machine: the first device_id that uses it (S4-2). The binding is
    created only if absent and then read back, so the object that is there decides, not this call."""
    bound = bound_device(store, token)
    if bound is None:
        binding = {"device_id": device_id, "bound_at": datetime.now(timezone.utc).isoformat()}
        try:
            created = store._put_if_absent(_binding_key(token), json.dumps(binding).encode(), "application/json")
        except Exception:  # noqa: BLE001 — a storage error is a refusal, retried at the next check
            created = False
        bound = bound_device(store, token)
        if bound is None:
            raise RelayProblem("bind_failed")
        if created and bound == device_id:
            log.info("agent_update_relay token=%s... bound to device_id=%s", token[:8], device_id)
    if bound != device_id:
        raise RelayProblem("device_mismatch")


def _throttle(token: str, now: Optional[float] = None) -> None:
    """At most one check per token per THROTTLE_SECONDS reaches the Hub, per server process (S4-3)."""
    now = time.monotonic() if now is None else now
    with _last_check_lock:
        last = _last_check.get(token)
        if last is not None and now - last < THROTTLE_SECONDS:
            raise RelayProblem("too_soon")
        if len(_last_check) >= _THROTTLE_KEEP:
            for old in [key for key, at in _last_check.items() if now - at >= THROTTLE_SECONDS]:
                del _last_check[old]
        _last_check[token] = now


def _throttle_reports(token: str, now: Optional[float] = None) -> None:
    """At most REPORTS_PER_WINDOW reports per token per THROTTLE_SECONDS reach the Hub, per server process.
    The updater keeps a refused one and sends it again."""
    now = time.monotonic() if now is None else now
    with _last_check_lock:
        began, count = _reports.get(token, (now, 0))
        if now - began >= THROTTLE_SECONDS:
            began, count = now, 0
        if count >= REPORTS_PER_WINDOW:
            raise RelayProblem("too_soon")
        if len(_reports) >= _THROTTLE_KEEP:
            for old in [key for key, (at, _count) in _reports.items() if now - at >= THROTTLE_SECONDS]:
                del _reports[old]
        _reports[token] = (began, count + 1)


def hub_configured() -> bool:
    """The Hub's root and this server's token are both set."""
    hub = (os.environ.get("RAVEN_HUB_BASE_URL") or os.environ.get("RAVEN_HUB_URL") or "").strip()
    return bool(hub and (os.environ.get("RAVEN_SERVER_TOKEN") or "").strip())


def signed_mode() -> bool:
    """True unless PATRONAI_SIGNED_MODE is unset, empty or "legacy", as build_agent_update_bundle reads it."""
    return (os.environ.get(SIGNED_MODE_ENV) or "").strip().lower() not in ("", "legacy")


def _hub_settings() -> tuple[str, str]:
    """The Hub's root (RAVEN_HUB_BASE_URL, else RAVEN_HUB_URL, S4-1) and the server token."""
    hub = (os.environ.get("RAVEN_HUB_BASE_URL") or os.environ.get("RAVEN_HUB_URL") or "").strip().rstrip("/")
    server_token = (os.environ.get("RAVEN_SERVER_TOKEN") or "").strip()
    if not hub or not server_token:
        raise RelayProblem("not_configured")
    return hub, server_token


def _email(meta: dict) -> str:
    email = meta.get("recipient_email")
    email = email.strip() if isinstance(email, str) else ""
    if not _EMAIL_RE.match(email):
        raise RelayProblem("no_email")
    return email


# ── the Hub call ─────────────────────────────────────────────────────────────

def _post(hub: str, server_token: str, path: str, body: dict[str, Any]) -> requests.Response:
    """The Hub's 2xx answer; otherwise a RelayProblem."""
    try:
        resp = requests.post(f"{hub}{path}", json=body, headers={SERVER_TOKEN_HEADER: server_token},
                             timeout=TIMEOUT_SECONDS, allow_redirects=False)
    except requests.RequestException:
        raise RelayProblem("hub_unreachable") from None
    status = resp.status_code
    if status == 409:
        raise RelayProblem("device_conflict", status)
    if 400 <= status < 500:
        raise RelayProblem("hub_refused", status)
    if not 200 <= status < 300:
        raise RelayProblem("hub_unreachable", status)
    return resp


def _get(hub: str, server_token: str, path: str) -> requests.Response:
    """The Hub's 2xx answer to a GET; otherwise a RelayProblem. Same rules as _post."""
    try:
        resp = requests.get(f"{hub}{path}", headers={SERVER_TOKEN_HEADER: server_token},
                            timeout=TIMEOUT_SECONDS, allow_redirects=False)
    except requests.RequestException:
        raise RelayProblem("hub_unreachable") from None
    status = resp.status_code
    if 400 <= status < 500:
        raise RelayProblem("hub_refused", status)
    if not 200 <= status < 300:
        raise RelayProblem("hub_unreachable", status)
    return resp


def _json_object(resp: requests.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except ValueError:
        raise RelayProblem("bad_reply", resp.status_code) from None
    if not isinstance(data, dict):
        raise RelayProblem("bad_reply", resp.status_code)
    return data


# ── the check ────────────────────────────────────────────────────────────────

def heartbeat_body(device_id: str, user: str, version: Any, build: Any, os_name: Any,
                   release: Any) -> dict[str, Any]:
    """What the Hub hears of a machine. A field the Hub would refuse is left out instead, so a
    machine with odd state still gets its offer."""
    body: dict[str, Any] = {"product": PRODUCT, "api": RELAY_API, "device_id": device_id, "user": user}
    if isinstance(version, str) and _VERSION_RE.match(version.strip()):
        body["version"] = version.strip()
    if isinstance(build, int) and not isinstance(build, bool) and build >= 1:
        body["build"] = build
    if isinstance(os_name, str) and _OS_RE.match(os_name):
        body["os"] = os_name
    if isinstance(release, str) and _RELEASE_RE.match(release):
        body["release"] = release
    return body


def bundle_for(os_name: Any, meta: dict) -> str:
    """The machine's own bundle: by the OS it names, else by the OS its token was provisioned for."""
    named = os_name.strip().lower() if isinstance(os_name, str) else ""
    if named in _WINDOWS_NAMES:
        return WINDOWS_BUNDLE
    if named in _UNIX_NAMES:
        return UNIX_BUNDLE
    return WINDOWS_BUNDLE if str(meta.get("os_type") or "").strip().lower() == "windows" else UNIX_BUNDLE


def _window(value: Any) -> Optional[dict[str, str]]:
    if value is None:
        return None
    if (not isinstance(value, dict) or not isinstance(value.get("start"), str)
            or not isinstance(value.get("end"), str) or not _HHMM_RE.match(value["start"])
            or not _HHMM_RE.match(value["end"])):
        raise RelayProblem("bad_reply")
    tz = value.get("tz")
    if tz is not None and (not isinstance(tz, str) or not 0 < len(tz) <= 64):
        raise RelayProblem("bad_reply")
    return {"start": value["start"], "end": value["end"], **({"tz": tz} if tz else {})}


def _short_text(value: Any, limit: int) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise RelayProblem("bad_reply")
    return value


def _next_check(value: Any) -> Optional[int]:
    low, high = _NEXT_CHECK_RANGE
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
        return value
    return None  # the updater keeps its own cycle


def _sign(store, key: str) -> str:
    try:
        url = store._sign_get(key, LINK_TTL_SECONDS)
    except Exception:  # noqa: BLE001 — any signing error is link_failed
        url = ""
    if not isinstance(url, str) or not url:
        raise RelayProblem("link_failed")
    return url


def _links(target: Any, store, bundle: str) -> dict[str, Any]:
    """15-minute links for the target's release.json, its signature and the machine's bundle, each
    only for the key the Hub's mirror uses for that file."""
    if not isinstance(target, dict):
        raise RelayProblem("bad_reply")
    release, version, build = target.get("release"), target.get("version"), target.get("build")
    if (not isinstance(release, str) or not _RELEASE_RE.match(release)
            or not isinstance(version, str) or not _VERSION_RE.match(version)
            or not isinstance(build, int) or isinstance(build, bool) or build < 1):
        raise RelayProblem("bad_reply")
    files = target.get("files")
    if not isinstance(files, list):
        raise RelayProblem("bad_reply")
    package = [entry for entry in files if isinstance(entry, dict) and entry.get("name") == bundle]
    if len(package) != 1:
        raise RelayProblem("bad_reply")
    folder = f"{RELEASE_FOLDER}/{release}/"
    wanted = {"release_json_url": (target.get("release_json_key"), RELEASE_JSON),
              "release_json_sig_url": (target.get("signature_key"), SIGNATURE),
              "download_url": (package[0].get("storage_key"), bundle)}
    for key, name in wanted.values():
        if key != folder + name:
            raise RelayProblem("bad_reply")
    links = {field: _sign(store, key) for field, (key, _) in wanted.items()}
    return {"release": release, "build": build, "latest_version": version, "update_available": True, **links}


def _offer(answer: dict[str, Any], store, bundle: str) -> dict[str, Any]:
    halt = answer.get("halt") is True
    reply: dict[str, Any] = {
        "api": RELAY_API, "relay": "ok", "update_available": False, "pinned": False,
        "auto_update_enabled": answer.get("auto_update") is True,
        "window": _window(answer.get("window")),
        "deadline": _short_text(answer.get("deadline"), 40),
        "halt": halt,
        "past_deadline": answer.get("past_deadline") is True,
        "compliance": _short_text(answer.get("compliance"), 32),
        "next_check_sec": _next_check(answer.get("next_check_sec")),
    }
    target = answer.get("target")
    if target is not None and not halt:
        reply.update(_links(target, store, bundle))
    return {key: value for key, value in reply.items() if value is not None}


def _current(answer: dict[str, Any], store, bundle: str) -> dict[str, Any] | None:
    """The mirrored release of the machine's own version, with links, for its self-check (D6)."""
    current = answer.get("current")
    if current is None:
        return None
    links = _links(current, store, bundle)
    return {"release": links["release"], "build": links["build"], "version": links["latest_version"],
            "release_json_url": links["release_json_url"], "release_json_sig_url": links["release_json_sig_url"],
            "download_url": links["download_url"]}


def check(store, token: str, meta: dict, *, device_id: Any, version: Any, build: Any, os_name: Any,
          release: Any) -> dict[str, Any]:
    """The update-check answer for an `api=1` updater whose token is known. Never raises; a problem
    is `relay`."""
    canonical = canonical_device_id(device_id)
    try:
        if canonical is None:
            raise RelayProblem("bad_device_id")
        _bind(store, token, canonical)
        _throttle(token)
        hub, server_token = _hub_settings()
        user = _email(meta)
        answer = _json_object(_post(hub, server_token, HEARTBEAT_PATH,
                                    heartbeat_body(canonical, user, version, build, os_name, release)))
        bundle = bundle_for(os_name, meta)
        reply = _offer(answer, store, bundle)
        current = _current(answer, store, bundle)
        if current is not None:
            reply["current"] = current
        log.info("agent_update_relay check token=%s... device_id=%s outcome=ok offer=%s current=%s",
                 token[:8], canonical, reply["update_available"], current is not None)
        return reply
    except RelayProblem as problem:
        log.warning("agent_update_relay check token=%s... device_id=%s outcome=%s hub_status=%s",
                    token[:8], canonical, problem.code, problem.http_status)
        return {"api": RELAY_API, "relay": problem.code, "update_available": False, "pinned": False,
                "auto_update_enabled": False}


# ── the report ───────────────────────────────────────────────────────────────

def clean_last_update(value: Any) -> dict[str, Any]:
    """The result as the Hub's RelayUpdate accepts it, or ValueError (the caller answers 422 and
    the Hub isn't called)."""
    if not isinstance(value, dict):
        raise ValueError("last_update must be an object")
    status = value.get("status")
    if status not in REPORT_STATUSES:
        raise ValueError("status must be switched, failed or rolled_back")
    release = value.get("release")
    if release not in (None, "") and not (isinstance(release, str) and _RELEASE_RE.match(release)):
        raise ValueError("release must be one of PatronAI's")
    clean: dict[str, Any] = {"status": status, "release": release or None}
    for name, limit in (("from", 40), ("to", 40), ("at", 40), ("reason", 120)):
        item = value.get(name)
        if item is not None and (not isinstance(item, str) or len(item) > limit):
            raise ValueError(f"{name} must be text of at most {limit} characters")
        clean[name] = item
    reason = clean["reason"]
    if reason is not None and ("://" in reason or "\n" in reason or "\r" in reason):
        raise ValueError("reason must be a short code")
    return clean


def report(store, token: str, meta: dict, *, device_id: Any, last_update: dict[str, Any]) -> dict[str, Any]:
    """Relay one result, already cleaned. `relayed: false` tells the updater to keep it and send it
    again. Any 2xx means the Hub has it, whatever its body, so a result is never recorded twice."""
    canonical = canonical_device_id(device_id)
    try:
        if canonical is None:
            raise RelayProblem("bad_device_id")
        _bind(store, token, canonical)
        _throttle_reports(token)
        hub, server_token = _hub_settings()
        user = _email(meta)
        _post(hub, server_token, REPORT_PATH,
              {"product": PRODUCT, "device_id": canonical, "user": user, "last_update": last_update})
        log.info("agent_update_relay report token=%s... device_id=%s status=%s outcome=ok",
                 token[:8], canonical, last_update.get("status"))
        if last_update.get("status") == "rolled_back" and str(last_update.get("reason") or "").startswith("bootstrap:"):
            _remint_after_undo(store, token, meta)
        return {"api": RELAY_API, "relayed": True, "reason": None}
    except RelayProblem as problem:
        log.warning("agent_update_relay report token=%s... device_id=%s status=%s outcome=%s hub_status=%s",
                    token[:8], canonical, last_update.get("status"), problem.code, problem.http_status)
        return {"api": RELAY_API, "relayed": False, "reason": problem.code}


def _remint_after_undo(store, token: str, meta: dict) -> None:
    """A machine's own bootstrap undo is no old-path state change, so the urls.json minted ahead for it
    would still offer the bootstrap it undid, and today's updater would install it again. The Hub has
    just recorded the undo, so a bundle written now carries no offer (`undone`, D5). Never raises: the
    report is relayed whatever happens here."""
    try:
        written = store.write_url_bundle(token, str(meta.get("os_type") or "mac")) is True
    except Exception:  # noqa: BLE001 - the daily re-mint tries again
        written = False
    if written:
        log.info("agent_update_relay report token=%s... urls.json re-minted after a bootstrap undo", token[:8])
    else:
        log.warning("agent_update_relay report token=%s... urls.json not re-minted after a bootstrap undo",
                    token[:8])


# ── the old path (auto-update Phase 8) ───────────────────────────────────────

def _no(reason: str) -> dict[str, Any]:
    return {"offer": False, "reason": reason, "version": None, "bundle_key": None, "sha256": ""}


def _names_the_bundle(bootstrap: Any, key: str, platform: str) -> bool:
    """`key` is the mirrored bundle the Hub recorded as the bootstrap's, for this platform (D2)."""
    if not isinstance(bootstrap, dict) or not isinstance(bootstrap.get("release"), str) \
            or not _RELEASE_RE.match(bootstrap["release"]):
        return False
    package = bootstrap.get("package")
    name = WINDOWS_BUNDLE if platform == "windows" else UNIX_BUNDLE
    return (isinstance(package, dict) and package.get(platform) == key
            and key == f"{RELEASE_FOLDER}/{bootstrap['release']}/{name}")


def legacy_offer(store, token: str, *, os_type: Any, settings: dict[str, Any], heartbeat_version: Any,
                 newer: bool) -> dict[str, Any]:
    """Whether this token's urls.json carries the old path's update, and which: `{offer, reason, version,
    bundle_key, sha256}`. `settings` is _updates/settings.json; `newer` says its version is above the
    token's last heartbeat. Never raises: a problem is no offer, with the problem as `reason`."""
    platform = "windows" if str(os_type or "").strip().lower() == "windows" else "unix"
    latest = settings.get("latest_agent_version") if isinstance(settings, dict) else None
    key = settings.get(f"bundle_key_{platform}") if isinstance(settings, dict) else None
    if not isinstance(latest, str) or not latest or not isinstance(key, str) or not key:
        return _no("nothing_published")
    if not newer:
        return _no("current")
    sha = settings.get(f"bundle_sha256_{platform}")
    yes = {"offer": True, "version": latest, "bundle_key": key, "sha256": sha if isinstance(sha, str) else ""}
    if not hub_configured():
        if signed_mode():
            return _no("signed_mode")  # D3: no Hub, no old path in signed mode
        if settings.get("auto_update_enabled") is not True:
            return _no("auto_update_off")
        return {**yes, "reason": "no_hub"}  # today's rule
    short = token[:8]
    try:
        meta = read_meta(store, token)
        if meta is None:
            raise RelayProblem("unknown_token")
        hub, server_token = _hub_settings()
        body: dict[str, Any] = {"product": PRODUCT, "user": _email(meta), "offered": latest}
        if isinstance(heartbeat_version, str) and _VERSION_RE.match(heartbeat_version.strip()):
            body["version"] = heartbeat_version.strip()
        device_id = bound_device(store, token)  # unreadable: no offer, as it may have moved already
        if device_id:
            body["device_id"] = device_id  # bound: this machine has used the signed path (D5)
        answer = _json_object(_post(hub, server_token, LEGACY_PATH, body))
        reason = answer.get("reason")
        if not isinstance(reason, str) or not _REASON_RE.match(reason):
            raise RelayProblem("bad_reply")
        offer = answer.get("offer") is True
        if offer and reason not in OLD_PATH_OFFERS:
            raise RelayProblem("bad_reply")
        if offer and answer.get("auto_update") is not True:
            offer, reason = False, "auto_update_off"
        if offer and reason == "unsigned" and signed_mode():
            offer, reason = False, "signed_mode"
        if offer and reason == "bootstrap" and not _names_the_bundle(answer.get("bootstrap"), key, platform):
            offer, reason = False, "package_mismatch"
    except RelayProblem as problem:
        log.warning("agent_update_relay legacy token=%s... outcome=%s hub_status=%s", short, problem.code,
                    problem.http_status)
        return _no(problem.code)
    log.info("agent_update_relay legacy token=%s... outcome=ok reason=%s offer=%s", short, reason, offer)
    return {**yes, "reason": reason} if offer else _no(reason)


# ── the Hub's settings, read-only (D10) ──────────────────────────────────────

def _view(data: dict[str, Any]) -> dict[str, Any]:
    """The settings as the Deploy Agents tab shows them; a field of the wrong kind is a bad reply."""
    if not isinstance(data.get("auto_update"), bool):
        raise RelayProblem("bad_reply")
    hours = data.get("deadline_hours")
    if hours is not None and (not isinstance(hours, int) or isinstance(hours, bool) or hours < 0):
        raise RelayProblem("bad_reply")
    cohort = data.get("cohort")
    if cohort is not None and (not isinstance(cohort, str) or not _COHORT_RE.match(cohort)):
        raise RelayProblem("bad_reply")
    old = data.get("old_path")
    if not isinstance(old, dict):
        raise RelayProblem("bad_reply")
    bootstrap = old.get("bootstrap")
    if bootstrap is not None:
        if not isinstance(bootstrap, dict) or not isinstance(bootstrap.get("release"), str) \
                or not _RELEASE_RE.match(bootstrap["release"]):
            raise RelayProblem("bad_reply")
        bootstrap = {"release": bootstrap["release"], "version": _short_text(bootstrap.get("version"), 40)}
    stage = old.get("stage")
    if stage is not None and (not isinstance(stage, int) or isinstance(stage, bool)):
        raise RelayProblem("bad_reply")
    return {"auto_update": data["auto_update"], "window": _window(data.get("window")), "deadline_hours": hours,
            "cohort": cohort,
            "old_path": {"bootstrap": bootstrap, "stage": stage, "halted": old.get("halted") is True,
                         "stops_at": _short_text(old.get("stops_at"), 40), "closed": old.get("closed") is True}}


def fetch_settings() -> dict[str, Any]:
    """The Hub's update settings for PatronAI, read now; a RelayProblem when there are none to read."""
    hub, server_token = _hub_settings()
    return _view(_json_object(_get(hub, server_token, SETTINGS_PATH)))


def hub_settings() -> dict[str, Any] | None:
    """fetch_settings() kept for 5 minutes (1 minute after a failure); None without Hub settings or an
    answer."""
    if not hub_configured():
        return None
    now = time.monotonic()
    cached = _settings_cache.get(PRODUCT)
    if cached and now < cached[0]:
        return cached[1]
    try:
        value: dict[str, Any] | None = fetch_settings()
        ttl = SETTINGS_TTL_SECONDS
    except RelayProblem as problem:
        log.warning("agent_update_relay settings outcome=%s hub_status=%s", problem.code, problem.http_status)
        value, ttl = None, SETTINGS_RETRY_SECONDS
    _settings_cache[PRODUCT] = (now + ttl, value)
    return value


def old_path_fingerprint(view: dict[str, Any]) -> str:
    """What a change of re-mints every urls.json for (D13): the opt-in and the old path's state."""
    old = view.get("old_path") or {}
    bootstrap = old.get("bootstrap") or {}
    return json.dumps({"auto_update": view.get("auto_update"), "bootstrap": bootstrap.get("release"),
                       "stage": old.get("stage"), "halted": old.get("halted"), "closed": old.get("closed")},
                      sort_keys=True)
