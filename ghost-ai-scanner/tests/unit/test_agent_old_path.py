# =============================================================
# FILE: tests/unit/test_agent_old_path.py
# VERSION: 1.0.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: The old update path asks the Raven Hub (auto-update Phase 8,
#          raven-enterprise design.md slice 5; Odoo task 20138, T-66):
#          agent_update_relay.legacy_offer decides urls.json's update fields
#          for AgentStore.write_url_bundle (the daily loop, the 15-minute
#          re-mint and /agent/url-refresh/{token}); fetch_settings and
#          hub_settings read the Hub's settings; agent_url_refresh's watch
#          re-mints every token when the Hub's old-path state changes
#          (the Deploy Agents tab: test_hub_update_settings_ui.py). A fake store and
#          a fake Hub (requests.post / requests.get); the store package
#          (which loads polars) only for write_url_bundle's own tests.
# =============================================================
from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import pytest
import requests

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT / "scripts"))
sys.path.insert(0, str(_ROOT / "dashboard"))

import agent_update_relay as relay  # must follow the sys.path setup above
import agent_url_refresh

TOKEN = "3f2b8c1e-5a7d-4e9f-8b6c-1d2e3f4a5b6c"
DEVICE = "0b7e2f4a-9c1d-4e8b-a6f3-5d2c7e9b1a40"
SERVER_TOKEN = "srv-token-never-logged-5f1c"
EMAIL = "priya@acme.com"
BOOTSTRAP = "patronai-2027.01.1"
FOLDER = f"config/HOOK_AGENTS/_updates/agent-releases/{BOOTSTRAP}/"
UNIX_KEY = FOLDER + "bundle-unix.zip"
WINDOWS_KEY = FOLDER + "bundle-windows.zip"
OLD_UNIX_KEY = "config/HOOK_AGENTS/_updates/bundle-2.3.0-unix.zip"
SETTINGS = {"auto_update_enabled": True, "latest_agent_version": "2.3.0", "bundle_key_unix": UNIX_KEY,
            "bundle_key_windows": WINDOWS_KEY, "bundle_sha256_unix": "a" * 64, "bundle_sha256_windows": "b" * 64}


def _legacy_answer(**changes):
    answer = {"api": 1, "offer": True, "reason": "bootstrap", "auto_update": True,
              "bootstrap": {"release": BOOTSTRAP, "version": "2.3.0",
                            "package": {"unix": UNIX_KEY, "windows": WINDOWS_KEY}},
              "stops_at": None}
    answer.update(changes)
    return answer


def _settings_answer(**old_path):
    return {"api": 1, "product": "patronai", "auto_update": True,
            "window": {"start": "20:00", "end": "06:00", "tz": "device"}, "deadline_hours": 72, "cohort": "all",
            "old_path": {"bootstrap": {"release": BOOTSTRAP, "version": "2.3.0"}, "stage": 1, "halted": False,
                         "stops_at": None, "closed": False, **old_path}}


class FakeStore:
    bucket = "patron-bucket"

    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.unreadable: set[str] = set()

    def _get(self, key):
        return self.objects.get(key, b"")

    def _get_strict(self, key):
        if key in self.unreadable:
            raise OSError("storage is down")
        return self._get(key)

    def bind(self, device_id, token=TOKEN):
        self.objects[f"config/HOOK_AGENTS/{token}/device.json"] = json.dumps({"device_id": device_id}).encode()

    def add_token(self, token=TOKEN, **meta):
        meta = {"token": token, "recipient_email": EMAIL, "os_type": "linux", **meta}
        self.objects[f"config/HOOK_AGENTS/{token}/meta.json"] = json.dumps(meta).encode()


class FakeResponse:
    def __init__(self, status, body=None, not_json=False):
        self.status_code, self.body, self.not_json = status, body, not_json

    def json(self):
        if self.not_json:
            raise ValueError("not json")
        return self.body


class Hub:
    """The Hub's relay/legacy (POST) and relay/settings (GET)."""

    def __init__(self, monkeypatch):
        self.posts: list[dict] = []
        self.gets: list[dict] = []
        self.legacy = _legacy_answer()
        self.settings = _settings_answer()
        self.status = 200
        self.not_json = False
        self.raises: Exception | None = None

        def post(url, json=None, headers=None, timeout=None, allow_redirects=True):
            self.posts.append({"url": url, "json": json, "headers": headers, "timeout": timeout,
                               "allow_redirects": allow_redirects})
            if self.raises is not None:
                raise self.raises
            return FakeResponse(self.status, self.legacy, self.not_json)

        def get(url, headers=None, timeout=None, allow_redirects=True):
            self.gets.append({"url": url, "headers": headers, "timeout": timeout, "allow_redirects": allow_redirects})
            if self.raises is not None:
                raise self.raises
            return FakeResponse(self.status, self.settings, self.not_json)

        monkeypatch.setattr(relay.requests, "post", post)
        monkeypatch.setattr(relay.requests, "get", get)


@pytest.fixture
def hub(monkeypatch):
    monkeypatch.setenv("RAVEN_HUB_BASE_URL", "https://hub.test/")
    monkeypatch.delenv("RAVEN_HUB_URL", raising=False)
    monkeypatch.setenv("RAVEN_SERVER_TOKEN", SERVER_TOKEN)
    monkeypatch.delenv(relay.SIGNED_MODE_ENV, raising=False)
    relay._settings_cache.clear()
    yield Hub(monkeypatch)
    relay._settings_cache.clear()


@pytest.fixture
def no_hub(monkeypatch):
    for name in ("RAVEN_HUB_BASE_URL", "RAVEN_HUB_URL", "RAVEN_SERVER_TOKEN", relay.SIGNED_MODE_ENV):
        monkeypatch.delenv(name, raising=False)
    relay._settings_cache.clear()

    def no_call(*_a, **_kw):
        raise AssertionError("no Hub settings: the Hub is never called")
    monkeypatch.setattr(relay.requests, "post", no_call)
    monkeypatch.setattr(relay.requests, "get", no_call)


@pytest.fixture
def store():
    made = FakeStore()
    made.add_token()
    return made


def _offer(store, *, os_type="mac", settings=None, version="2.2.4", newer=True):
    return relay.legacy_offer(store, TOKEN, os_type=os_type, settings=SETTINGS if settings is None else settings,
                              heartbeat_version=version, newer=newer)


def _no(reason):
    return {"offer": False, "reason": reason, "version": None, "bundle_key": None, "sha256": ""}


# ── with the Hub ─────────────────────────────────────────────────────────────

def test_the_bootstrap_is_offered_when_the_hub_allows_it(hub, store):
    assert _offer(store) == {"offer": True, "reason": "bootstrap", "version": "2.3.0", "bundle_key": UNIX_KEY,
                             "sha256": "a" * 64}
    assert hub.posts == [{"url": "https://hub.test/api/v1/agent/relay/legacy",
                          "json": {"product": "patronai", "user": EMAIL, "offered": "2.3.0", "version": "2.2.4"},
                          "headers": {"X-Raven-Server-Token": SERVER_TOKEN}, "timeout": 10,
                          "allow_redirects": False}]


def test_a_windows_token_gets_the_windows_bundle(hub, store):
    assert _offer(store, os_type="windows")["bundle_key"] == WINDOWS_KEY
    assert _offer(store, os_type="Windows")["sha256"] == "b" * 64


@pytest.mark.parametrize("reason", ["closed", "no_bootstrap", "not_bootstrap", "moved", "undone", "not_offerable",
                                    "halted", "ring"])
def test_each_refusal_of_the_hub_is_no_offer(hub, store, reason):
    hub.legacy = _legacy_answer(offer=False, reason=reason)
    assert _offer(store) == _no(reason)


@pytest.mark.parametrize("offer", [1, "true", "yes", None, "missing"])
def test_only_offer_true_is_an_offer(hub, store, offer):
    hub.legacy = _legacy_answer(offer=offer)
    if offer == "missing":
        del hub.legacy["offer"]
    assert _offer(store) == _no("bootstrap")


def test_after_the_sunset_urls_json_carries_no_update(hub, store):
    """T-66: 30 days after the bootstrap reached everyone the Hub answers `closed`, for every machine."""
    hub.legacy = _legacy_answer(offer=False, reason="closed", stops_at="2027-03-01T00:00:00Z")
    assert _offer(store)["offer"] is False and _offer(store, os_type="windows")["offer"] is False


def test_the_hubs_opt_in_decides_not_the_servers(hub, store):
    assert _offer(store, settings={**SETTINGS, "auto_update_enabled": False})["offer"] is True
    hub.legacy = _legacy_answer(auto_update=False)
    assert _offer(store) == _no("auto_update_off")
    hub.legacy = _legacy_answer(auto_update="true")
    assert _offer(store) == _no("auto_update_off")


def test_before_any_signed_release_todays_rule_holds_with_the_hubs_opt_in(hub, store):
    hub.legacy = _legacy_answer(reason="unsigned", bootstrap=None)
    old = {**SETTINGS, "bundle_key_unix": OLD_UNIX_KEY}
    assert _offer(store, settings=old) == {"offer": True, "reason": "unsigned", "version": "2.3.0",
                                           "bundle_key": OLD_UNIX_KEY, "sha256": "a" * 64}


def test_signed_mode_refuses_an_unsigned_offer(hub, store, monkeypatch):
    monkeypatch.setenv(relay.SIGNED_MODE_ENV, "signed")
    hub.legacy = _legacy_answer(reason="unsigned", bootstrap=None)
    assert _offer(store) == _no("signed_mode")
    hub.legacy = _legacy_answer()
    assert _offer(store)["offer"] is True, "the bootstrap is the one release signed mode lets through"


@pytest.mark.parametrize("bootstrap", [
    {"release": BOOTSTRAP, "version": "2.3.0", "package": {"unix": OLD_UNIX_KEY, "windows": WINDOWS_KEY}},
    {"release": BOOTSTRAP, "version": "2.3.0", "package": {"windows": WINDOWS_KEY}},
    {"release": BOOTSTRAP, "version": "2.3.0", "package": None},
    {"release": "patronai-2027.02.1", "version": "2.3.0", "package": {"unix": UNIX_KEY}},
    {"release": "cowork-2027.01.1", "version": "2.3.0", "package": {"unix": UNIX_KEY}},
    {"release": None, "version": "2.3.0", "package": {"unix": UNIX_KEY}},
    None,
])
def test_the_bootstrap_is_offered_only_as_the_bundle_the_hub_named(hub, store, bootstrap):
    hub.legacy = _legacy_answer(bootstrap=bootstrap)
    assert _offer(store) == _no("package_mismatch")


def test_a_key_outside_the_mirrored_release_is_refused_even_if_the_hub_names_it(hub, store):
    hub.legacy = _legacy_answer(bootstrap={"release": BOOTSTRAP, "version": "2.3.0", "package": {"unix": OLD_UNIX_KEY}})
    assert _offer(store, settings={**SETTINGS, "bundle_key_unix": OLD_UNIX_KEY}) == _no("package_mismatch")
    swapped = FOLDER + "bundle-windows.zip"
    hub.legacy = _legacy_answer(bootstrap={"release": BOOTSTRAP, "version": "2.3.0", "package": {"unix": swapped}})
    assert _offer(store, settings={**SETTINGS, "bundle_key_unix": swapped}) == _no("package_mismatch")


def test_the_bound_device_id_is_sent(hub, store):
    _offer(store)
    assert "device_id" not in hub.posts[-1]["json"]
    store.bind(DEVICE)
    _offer(store)
    assert hub.posts[-1]["json"]["device_id"] == DEVICE


def test_an_unreadable_binding_is_no_offer(hub, store):
    """Without its device_id the Hub can't tell that a machine has moved to signed updates."""
    store.bind("not-a-uuid")
    assert _offer(store) == _no("bind_failed")
    store.unreadable.add(f"config/HOOK_AGENTS/{TOKEN}/device.json")
    assert _offer(store) == _no("bind_failed")
    assert hub.posts == []


@pytest.mark.parametrize("version", ["", None, "2.2", "v2.2.4", 224])
def test_a_heartbeat_version_the_hub_would_refuse_is_left_out(hub, store, version):
    assert _offer(store, version=version)["offer"] is True
    assert "version" not in hub.posts[-1]["json"]


def test_an_unknown_token_or_one_without_an_email_is_no_offer(hub, store):
    assert relay.legacy_offer(store, "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", os_type="mac", settings=SETTINGS,
                              heartbeat_version="2.2.4", newer=True) == _no("unknown_token")
    store.add_token(recipient_email="")
    assert _offer(store) == _no("no_email")
    assert hub.posts == []


@pytest.mark.parametrize("change, code", [
    ({"raises": requests.ConnectionError("down")}, "hub_unreachable"),
    ({"status": 500}, "hub_unreachable"),
    ({"status": 302}, "hub_unreachable"),
    ({"status": 403}, "hub_refused"),
    ({"status": 409}, "device_conflict"),
    ({"not_json": True}, "bad_reply"),
    ({"legacy": ["no"]}, "bad_reply"),
    ({"legacy": _legacy_answer(reason="Weird!")}, "bad_reply"),
    ({"legacy": _legacy_answer(reason=None)}, "bad_reply"),
    ({"legacy": _legacy_answer(offer=True, reason="ring")}, "bad_reply"),
])
def test_no_answer_is_no_offer(hub, store, change, code):
    for name, value in change.items():
        setattr(hub, name, value)
    assert _offer(store) == _no(code)


def test_nothing_newer_or_nothing_published_never_asks_the_hub(hub, store):
    assert _offer(store, newer=False) == _no("current")
    for broken in ({**SETTINGS, "latest_agent_version": ""}, {**SETTINGS, "bundle_key_unix": None},
                   {**SETTINGS, "bundle_key_unix": ""}, {}):
        assert _offer(store, settings=broken) == _no("nothing_published")
    assert hub.posts == []


def test_a_missing_sha_is_carried_as_empty(hub, store):
    assert _offer(store, settings={**SETTINGS, "bundle_sha256_unix": None})["sha256"] == ""


def test_the_logs_carry_no_token_key_or_email(hub, store, caplog):
    caplog.set_level(logging.INFO, logger="patronai.agent_update_relay")
    _offer(store)
    hub.status = 403
    _offer(store)
    text = caplog.text
    assert TOKEN[:8] in text and "reason=bootstrap" in text and "outcome=hub_refused" in text
    for secret in (TOKEN, SERVER_TOKEN, UNIX_KEY, EMAIL):
        assert secret not in text


# ── without the Hub ──────────────────────────────────────────────────────────

def test_without_the_hub_todays_rule_holds(no_hub, store):
    assert _offer(store) == {"offer": True, "reason": "no_hub", "version": "2.3.0", "bundle_key": UNIX_KEY,
                             "sha256": "a" * 64}
    assert _offer(store, settings={**SETTINGS, "auto_update_enabled": False}) == _no("auto_update_off")
    assert _offer(store, settings={**SETTINGS, "auto_update_enabled": "yes"}) == _no("auto_update_off")


@pytest.mark.parametrize("value", ["signed", "1", "SIGNED", "anything"])
def test_without_the_hub_signed_mode_offers_nothing(no_hub, store, monkeypatch, value):
    monkeypatch.setenv(relay.SIGNED_MODE_ENV, value)
    assert _offer(store) == _no("signed_mode")


@pytest.mark.parametrize("value", ["", "legacy", " Legacy "])
def test_legacy_mode_is_todays(no_hub, store, monkeypatch, value):
    monkeypatch.setenv(relay.SIGNED_MODE_ENV, value)
    assert _offer(store)["offer"] is True


@pytest.mark.parametrize("hub_url, token", [("https://hub.test", ""), ("", SERVER_TOKEN), (" ", " ")])
def test_half_the_hub_settings_is_no_hub(no_hub, store, monkeypatch, hub_url, token):
    monkeypatch.setenv("RAVEN_HUB_BASE_URL", hub_url)
    monkeypatch.setenv("RAVEN_SERVER_TOKEN", token)
    assert relay.hub_configured() is False and _offer(store)["reason"] == "no_hub"


def test_the_hub_url_may_come_from_raven_hub_url(no_hub, monkeypatch):
    monkeypatch.setenv("RAVEN_HUB_URL", "https://hub.test")
    monkeypatch.setenv("RAVEN_SERVER_TOKEN", SERVER_TOKEN)
    assert relay.hub_configured() is True


@pytest.mark.parametrize("value", [None, "", "legacy", "LEGACY", "signed", "x"])
def test_signed_mode_reads_as_the_publish_script_reads_it(monkeypatch, value):
    import build_agent_update_bundle as bundle
    assert bundle.SIGNED_MODE_ENV == relay.SIGNED_MODE_ENV
    if value is None:
        monkeypatch.delenv(relay.SIGNED_MODE_ENV, raising=False)
    else:
        monkeypatch.setenv(relay.SIGNED_MODE_ENV, value)
    assert relay.signed_mode() is bundle.signed_mode()


# ── the Hub's settings ───────────────────────────────────────────────────────

def test_the_settings_are_read_into_the_view(hub):
    assert relay.fetch_settings() == {
        "auto_update": True, "window": {"start": "20:00", "end": "06:00", "tz": "device"}, "deadline_hours": 72,
        "cohort": "all", "old_path": {"bootstrap": {"release": BOOTSTRAP, "version": "2.3.0"}, "stage": 1,
                                      "halted": False, "stops_at": None, "closed": False}}
    assert hub.gets == [{"url": "https://hub.test/api/v1/agent/relay/settings",
                         "headers": {"X-Raven-Server-Token": SERVER_TOKEN}, "timeout": 10,
                         "allow_redirects": False}]


@pytest.mark.parametrize("change", [
    {"auto_update": "yes"}, {"deadline_hours": -1}, {"deadline_hours": True}, {"deadline_hours": "72"},
    {"cohort": "Everyone!"}, {"cohort": 3}, {"old_path": None}, {"old_path": "open"},
    {"old_path": {"bootstrap": {"release": "cowork-2027.01.1"}}}, {"old_path": {"bootstrap": "patronai-2027.01.1"}},
    {"old_path": {"bootstrap": None, "stage": "1"}}, {"window": {"start": "8pm", "end": "06:00"}},
])
def test_a_settings_answer_of_the_wrong_kind_is_a_bad_reply(hub, change):
    hub.settings = {**_settings_answer(), **change}
    with pytest.raises(relay.RelayProblem) as problem:
        relay.fetch_settings()
    assert problem.value.code == "bad_reply"


@pytest.mark.parametrize("change, code", [({"status": 401}, "hub_refused"), ({"status": 503}, "hub_unreachable"),
                                          ({"raises": requests.Timeout("slow")}, "hub_unreachable"),
                                          ({"not_json": True}, "bad_reply")])
def test_a_settings_call_that_fails_is_a_relay_problem(hub, change, code):
    for name, value in change.items():
        setattr(hub, name, value)
    with pytest.raises(relay.RelayProblem) as problem:
        relay.fetch_settings()
    assert problem.value.code == code


def test_hub_settings_are_kept_five_minutes_and_a_failure_one(hub, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(relay.time, "monotonic", lambda: clock[0])
    assert relay.hub_settings()["auto_update"] is True
    clock[0] += relay.SETTINGS_TTL_SECONDS - 1
    assert relay.hub_settings() is not None and len(hub.gets) == 1
    clock[0] += 2
    hub.status = 503
    assert relay.hub_settings() is None and len(hub.gets) == 2
    clock[0] += relay.SETTINGS_RETRY_SECONDS - 1
    assert relay.hub_settings() is None and len(hub.gets) == 2
    clock[0] += 2
    hub.status = 200
    assert relay.hub_settings() is not None and len(hub.gets) == 3


def test_without_the_hub_there_are_no_hub_settings(no_hub):
    assert relay.hub_settings() is None


def test_the_fingerprint_follows_the_opt_in_and_the_old_path_only():
    view = relay._view(_settings_answer())
    same = relay._view({**_settings_answer(), "window": None, "deadline_hours": 1, "cohort": "early"})
    assert relay.old_path_fingerprint(view) == relay.old_path_fingerprint(same)
    for changed in (_settings_answer(stage=2), _settings_answer(halted=True), _settings_answer(closed=True),
                    _settings_answer(bootstrap={"release": "patronai-2027.02.1", "version": "2.4.0"}),
                    _settings_answer(bootstrap=None), {**_settings_answer(), "auto_update": False}):
        assert relay.old_path_fingerprint(relay._view(changed)) != relay.old_path_fingerprint(view), changed


# ── the 15-minute re-mint (D13) ──────────────────────────────────────────────

class Fleet:
    def __init__(self):
        self.minted: list[str] = []
        self.agent = self

    def list_catalog(self):
        return [{"token": TOKEN, "os_type": "mac"}, {"token": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
                                                      "os_type": "windows"}]

    def write_url_bundle(self, token, os_type):
        self.minted.append(token)
        return True


def test_a_change_of_the_old_path_re_mints_every_token(hub):
    fleet = Fleet()
    last, minted = agent_url_refresh.watch_old_path_once(fleet, None)
    assert minted is False and fleet.minted == [], "the first look only records the state"
    last, minted = agent_url_refresh.watch_old_path_once(fleet, last)
    assert minted is False and fleet.minted == []
    hub.settings = _settings_answer(halted=True)
    last, minted = agent_url_refresh.watch_old_path_once(fleet, last)
    assert minted is True and len(fleet.minted) == 2
    hub.settings = _settings_answer(halted=True, window=None)
    assert agent_url_refresh.watch_old_path_once(fleet, last) == (last, False)


def test_a_failed_read_changes_nothing(hub):
    fleet = Fleet()
    last, _ = agent_url_refresh.watch_old_path_once(fleet, None)
    hub.status = 503
    assert agent_url_refresh.watch_old_path_once(fleet, last) == (last, False)
    hub.status = 200
    hub.settings = _settings_answer(closed=True)
    assert agent_url_refresh.watch_old_path_once(fleet, last)[1] is True


def test_the_watch_reads_the_hub_each_time_not_the_cache(hub):
    fleet = Fleet()
    relay.hub_settings()
    last, _ = agent_url_refresh.watch_old_path_once(fleet, None)
    hub.settings = _settings_answer(stage=2)
    assert agent_url_refresh.watch_old_path_once(fleet, last)[1] is True and len(hub.gets) == 3


def test_without_the_hub_the_watch_does_nothing(no_hub):
    fleet = Fleet()
    assert agent_url_refresh.watch_old_path_once(fleet, None) == (None, False)
    assert fleet.minted == []


def test_the_watch_runs_every_fifteen_minutes_in_its_own_thread():
    assert agent_url_refresh.OLD_PATH_WATCH_SECS == 900
    threads = (_ROOT / "src" / "threads.py").read_text(encoding="utf-8")
    main = (_ROOT / "main.py").read_text(encoding="utf-8")
    assert "from agent_url_refresh import old_path_watch_loop as _loop" in threads
    assert "threading.Thread(target=old_path_watch_loop, args=(store, stop)" in main


def test_the_loop_stops_when_told(hub, monkeypatch):
    import threading
    monkeypatch.setattr(agent_url_refresh, "REFRESH_STARTUP_DELAY", 0)
    monkeypatch.setattr(agent_url_refresh, "OLD_PATH_WATCH_SECS", 0.01)
    stop = threading.Event()
    seen = []
    monkeypatch.setattr(agent_url_refresh, "watch_old_path_once",
                        lambda store, last: (seen.append(last) or stop.set() or "state", False))
    agent_url_refresh.old_path_watch_loop(Fleet(), stop)
    assert seen == [None]


# ── write_url_bundle (the store package, which loads polars) ────────────────

@pytest.fixture
def agent_store(monkeypatch):
    pytest.importorskip("polars")
    from unittest.mock import MagicMock

    from store.agent_store import AgentStore
    made = AgentStore.__new__(AgentStore)
    made.bucket = "patron-bucket"
    made.s3 = MagicMock()
    made.s3.generate_presigned_url.side_effect = lambda op, Params, ExpiresIn: f"https://s3.test/{Params['Key']}?sig"
    made.objects = {}
    made._get = made._get_strict = lambda key: made.objects.get(key, b"")
    made._put = lambda key, body, content_type: made.objects.__setitem__(key, body) or True
    made.get_update_settings = lambda: dict(SETTINGS)
    made.get_heartbeat = lambda token: {"agent_version": "2.2.4"}
    made.objects[f"config/HOOK_AGENTS/{TOKEN}/meta.json"] = json.dumps(
        {"token": TOKEN, "recipient_email": EMAIL, "os_type": "mac"}).encode()
    return made


def _urls(agent_store):
    return json.loads(agent_store.objects[f"config/HOOK_AGENTS/{TOKEN}/urls.json"])


def test_urls_json_carries_the_bootstrap_the_hub_allows(hub, agent_store):
    assert agent_store.write_url_bundle(TOKEN, "mac") is True
    urls = _urls(agent_store)
    assert (urls["update_available"], urls["latest_agent_version"], urls["update_bundle_sha256"]) == \
        (True, "2.3.0", "a" * 64)
    assert urls["update_bundle_url"].startswith(f"https://s3.test/{UNIX_KEY}")
    assert urls["heartbeat_put_url"]


@pytest.mark.parametrize("answer", [_legacy_answer(offer=False, reason="halted"),
                                    _legacy_answer(offer=False, reason="closed"),
                                    _legacy_answer(auto_update=False)])
def test_urls_json_carries_no_update_the_hub_refuses(hub, agent_store, answer):
    hub.legacy = answer
    assert agent_store.write_url_bundle(TOKEN, "mac") is True
    urls = _urls(agent_store)
    assert "update_available" not in urls and "update_bundle_url" not in urls and urls["heartbeat_put_url"]


def test_a_hub_that_doesnt_answer_still_refreshes_the_urls(hub, agent_store):
    hub.raises = requests.ConnectionError("down")
    assert agent_store.write_url_bundle(TOKEN, "mac") is True
    assert "update_available" not in _urls(agent_store) and _urls(agent_store)["scan_put_url"]


def test_an_up_to_date_agent_never_asks(hub, agent_store):
    agent_store.get_heartbeat = lambda token: {"agent_version": "2.3.0"}
    agent_store.write_url_bundle(TOKEN, "mac")
    assert hub.posts == [] and "update_available" not in _urls(agent_store)


def test_without_the_hub_urls_json_is_todays(no_hub, agent_store, monkeypatch):
    agent_store.write_url_bundle(TOKEN, "mac")
    assert _urls(agent_store)["update_available"] is True
    monkeypatch.setenv(relay.SIGNED_MODE_ENV, "signed")
    agent_store.write_url_bundle(TOKEN, "mac")
    assert "update_available" not in _urls(agent_store)


def test_url_refresh_serves_the_same_decision(hub, agent_store):
    hub.legacy = _legacy_answer(offer=False, reason="moved")
    bundle = agent_store.get_url_bundle(TOKEN)
    assert bundle is not None and "update_available" not in bundle and len(hub.posts) == 1
