# =============================================================
# FILE: tests/unit/test_agent_update_relay.py
# VERSION: 1.1.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: GET /agent/update-check and POST /agent/update-report
#          (routers/agent_update.py, src/agent_update_relay.py): the signed
#          updater's relay to the Raven Hub, auto-update Phase 7 slice 4
#          (Odoo task 20138). The router runs on a small FastAPI app with a
#          fake store and a fake Hub (requests.post), so api.py (and polars)
#          isn't needed; test_api_auth.py covers the routes inside api.py.
# =============================================================
from __future__ import annotations

import json
import logging
import sys
import threading
from pathlib import Path

import pytest
import requests
from fastapi import FastAPI
from fastapi.testclient import TestClient

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT))

import agent_update_relay as relay  # noqa: E402 — must follow the sys.path setup above
from routers import agent_update  # noqa: E402

CHECK = "/agent/update-check"
REPORT = "/agent/update-report"
TOKEN = "3f2b8c1e-5a7d-4e9f-8b6c-1d2e3f4a5b6c"
OTHER_TOKEN = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
DEVICE = "0b7e2f4a-9c1d-4e8b-a6f3-5d2c7e9b1a40"
OTHER_DEVICE = "6c1f9e2a-3b4d-4c5e-8f7a-9b0c1d2e3f4a"
SERVER_TOKEN = "srv-token-never-logged-5f1c"
LINK_SECRET = "X-Amz-Signature=never-in-a-log-77aa"
EMAIL = "priya@acme.com"
RELEASE = "patronai-2027.01.1"
FOLDER = f"config/HOOK_AGENTS/_updates/agent-releases/{RELEASE}/"
META_KEY = f"config/HOOK_AGENTS/{TOKEN}/meta.json"
DEVICE_KEY = f"config/HOOK_AGENTS/{TOKEN}/device.json"
HEADERS = {"X-PatronAI-Token": TOKEN}
QUERY = {"api": "1", "device_id": DEVICE, "current_version": "2.2.4", "release": "patronai-2026.12.1",
         "os": "linux"}


def _target(**changes):
    target = {"release": RELEASE, "build": 23, "version": "2.3.0",
              "release_json_key": FOLDER + "release.json", "signature_key": FOLDER + "release.json.sig",
              "files": [{"name": "bundle-unix.zip", "size": 10, "sha256": "a" * 64,
                         "storage_key": FOLDER + "bundle-unix.zip"},
                        {"name": "bundle-windows.zip", "size": 11, "sha256": "b" * 64,
                         "storage_key": FOLDER + "bundle-windows.zip"}]}
    target.update(changes)
    return target


def _answer(**changes):
    answer = {"api": 1, "compliance": "outdated", "auto_update": True, "halt": False, "target": _target(),
              "window": {"start": "20:00", "end": "06:00", "tz": "device"},
              "deadline": "2027-01-21T10:00:00Z", "next_check_sec": 3600, "past_deadline": False}
    answer.update(changes)
    return answer


class FakeStore:
    bucket = "patron-bucket"

    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.gets: list[str] = []
        self.links: dict[str, str] = {}
        self.signed: list[tuple[str, int]] = []
        self.put_ok = True
        self.lock = threading.Lock()
        self.unreadable = set()
        self.before_create = None  # runs between the binding's read and its create
        self.sign_error = False
        self.minted: list[tuple[str, str]] = []
        self.mint_result: object = True

    def write_url_bundle(self, token, os_type):
        self.minted.append((token, os_type))
        if isinstance(self.mint_result, Exception):
            raise self.mint_result
        return self.mint_result

    def _get(self, key):
        self.gets.append(key)
        return self.objects.get(key, b"")

    def _get_strict(self, key):
        if key in self.unreadable:
            raise OSError("storage is down")
        return self._get(key)

    def _put(self, key, body, content_type="application/json"):
        if not self.put_ok:
            return False
        self.objects[key] = body
        return True

    def _put_if_absent(self, key, body, content_type="application/json"):
        if self.before_create is not None:
            self.before_create()
        with self.lock:
            if not self.put_ok or key in self.objects:
                return False
            self.objects[key] = body
            return True

    def _sign_get(self, key, ttl):
        if self.sign_error:
            raise RuntimeError("cannot sign")
        self.signed.append((key, ttl))
        link = f"https://objects.example/s/{len(self.signed)}?{LINK_SECRET}"
        self.links[key] = link
        return link

    def meta(self, token=TOKEN):
        raw = self.objects.get(f"config/HOOK_AGENTS/{token}/meta.json")
        return json.loads(raw) if raw else None

    def binding(self, token=TOKEN):
        raw = self.objects.get(f"config/HOOK_AGENTS/{token}/device.json")
        return json.loads(raw) if raw else None


class FakeResponse:
    def __init__(self, status, body=None, not_json=False):
        self.status_code, self.body, self.not_json = status, body, not_json

    def json(self):
        if self.not_json:
            raise ValueError("not json")
        return self.body


class Server:
    def __init__(self, monkeypatch):
        self.store = FakeStore()
        self.calls: list[dict] = []
        self.answer = _answer()
        self.status = 200
        self.not_json = False
        self.raises: Exception | None = None
        self.add_token(TOKEN, {"recipient_email": EMAIL, "os_type": "linux"})

        def post(url, json=None, headers=None, timeout=None, allow_redirects=True):
            self.calls.append({"url": url, "json": json, "headers": headers, "timeout": timeout,
                               "allow_redirects": allow_redirects})
            if self.raises is not None:
                raise self.raises
            return FakeResponse(self.status, self.answer, self.not_json)

        monkeypatch.setattr(relay.requests, "post", post)
        app = FastAPI()
        app.include_router(agent_update.router)
        app.dependency_overrides[agent_update.get_store] = lambda: self.store
        self.client = TestClient(app)

    def add_token(self, token, meta):
        self.store.objects[f"config/HOOK_AGENTS/{token}/meta.json"] = json.dumps({"token": token, **meta}).encode()

    def check(self, headers=HEADERS, **query):
        resp = self.client.get(CHECK, params={**QUERY, **query}, headers=headers)
        return resp

    def report(self, body=None, headers=HEADERS, **last_update):
        body = body if body is not None else {
            "api": 1, "device_id": DEVICE,
            "last_update": {"status": "switched", "release": RELEASE, "from": "2.2.4", "to": "2.3.0",
                            "at": "2027-01-20T21:04:00Z", "reason": "", **last_update}}
        return self.client.post(REPORT, json=body, headers=headers)


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setenv("RAVEN_HUB_BASE_URL", "https://hub.test/")
    monkeypatch.delenv("RAVEN_HUB_URL", raising=False)
    monkeypatch.setenv("RAVEN_SERVER_TOKEN", SERVER_TOKEN)
    relay._last_check.clear()
    relay._reports.clear()
    yield Server(monkeypatch)
    relay._last_check.clear()
    relay._reports.clear()


def _problem(resp, code):
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"api": 1, "relay": code, "update_available": False, "pinned": False,
                           "auto_update_enabled": False}


# ── the check ────────────────────────────────────────────────────────────────

def test_a_check_is_relayed_and_answered_with_three_links(server):
    resp = server.check()
    assert resp.status_code == 200, resp.text
    links = server.store.links
    assert resp.json() == {
        "api": 1, "relay": "ok", "update_available": True, "auto_update_enabled": True, "pinned": False,
        "latest_version": "2.3.0", "release": RELEASE, "build": 23,
        "download_url": links[FOLDER + "bundle-unix.zip"],
        "release_json_url": links[FOLDER + "release.json"],
        "release_json_sig_url": links[FOLDER + "release.json.sig"],
        "window": {"start": "20:00", "end": "06:00", "tz": "device"}, "deadline": "2027-01-21T10:00:00Z",
        "halt": False, "past_deadline": False, "compliance": "outdated", "next_check_sec": 3600}
    assert server.calls == [{
        "url": "https://hub.test/api/v1/agent/relay/heartbeat",
        "json": {"product": "patronai", "api": 1, "device_id": DEVICE, "user": EMAIL, "version": "2.2.4",
                 "os": "linux", "release": "patronai-2026.12.1"},
        "headers": {"X-Raven-Server-Token": SERVER_TOKEN}, "timeout": 10, "allow_redirects": False}]
    assert sorted(ttl for _, ttl in server.store.signed) == [900, 900, 900]


def test_build_is_passed_on_when_sent(server):
    server.check(build="57")
    assert server.calls[0]["json"]["build"] == 57


@pytest.mark.parametrize("os_name, os_type, bundle", [
    ("windows", "linux", "bundle-windows.zip"),
    ("linux", "windows", "bundle-unix.zip"),
    ("macos", "windows", "bundle-unix.zip"),
    ("darwin", "windows", "bundle-unix.zip"),
    ("", "windows", "bundle-windows.zip"),
    ("plan9", "mac", "bundle-unix.zip"),
    (None, "windows", "bundle-windows.zip"),
])
def test_the_link_is_for_the_machines_own_bundle(server, os_name, os_type, bundle):
    server.add_token(TOKEN, {"recipient_email": EMAIL, "os_type": os_type})
    query = {**QUERY, "os": os_name} if os_name is not None else {k: v for k, v in QUERY.items() if k != "os"}
    resp = server.client.get(CHECK, params=query, headers=HEADERS)
    assert resp.json()["download_url"] == server.store.links[FOLDER + bundle]
    assert FOLDER + ("bundle-unix.zip" if bundle == "bundle-windows.zip" else "bundle-windows.zip") \
        not in server.store.links


def test_no_storage_key_or_server_token_reaches_the_machine(server):
    text = server.check().text
    assert "storage_key" not in text and "config/HOOK_AGENTS" not in text and SERVER_TOKEN not in text


def test_no_target_means_no_links(server):
    server.answer = _answer(target=None, compliance="current")
    reply = server.check().json()
    assert reply["relay"] == "ok" and reply["update_available"] is False and reply["compliance"] == "current"
    assert not {"download_url", "release_json_url", "release_json_sig_url", "release"} & set(reply)
    assert server.store.signed == []


def test_a_halt_means_no_links(server):
    server.answer = _answer(halt=True)
    reply = server.check().json()
    assert reply["halt"] is True and reply["update_available"] is False and "download_url" not in reply


def test_the_hubs_opt_in_window_and_deadline_pass_through(server):
    server.answer = _answer(auto_update=False, window=None, deadline=None, past_deadline=True,
                            next_check_sec=None)
    reply = server.check().json()
    assert reply["auto_update_enabled"] is False and reply["past_deadline"] is True
    assert not {"window", "deadline", "next_check_sec"} & set(reply), "the updater keeps its own cycle"


@pytest.mark.parametrize("value", [0, 59, 7 * 24 * 3600 + 1, "3600", True])
def test_an_odd_next_check_is_left_out(server, value):
    server.answer = _answer(next_check_sec=value)
    assert "next_check_sec" not in server.check().json()


@pytest.mark.parametrize("build", ["x", "0", "-1", "²"])
def test_odd_machine_fields_are_left_out_not_refused(server, build):
    server.check(current_version="2.2", release="cowork-2027.01.1", os="bad os!", build=build)
    body = server.calls[0]["json"]
    assert body == {"product": "patronai", "api": 1, "device_id": DEVICE, "user": EMAIL}


def test_overlong_machine_fields_are_left_out_not_refused(server):
    resp = server.check(current_version="1" * 41, release="patronai-" + "a" * 60, os="o" * 41, build="9" * 13)
    assert resp.status_code == 200 and resp.json()["relay"] == "ok"
    assert server.calls[0]["json"] == {"product": "patronai", "api": 1, "device_id": DEVICE, "user": EMAIL}


def test_an_overlong_device_id_is_a_relay_code(server):
    _problem(server.check(device_id=DEVICE + "0" * 40), "bad_device_id")


@pytest.mark.parametrize("value", [60, 7 * 24 * 3600])
def test_next_check_at_its_limits_is_kept(server, value):
    server.answer = _answer(next_check_sec=value)
    assert server.check().json()["next_check_sec"] == value


def test_the_device_id_is_sent_in_its_canonical_form(server):
    server.check(device_id=DEVICE.upper())
    assert server.calls[0]["json"]["device_id"] == DEVICE


# ── the credential and api ───────────────────────────────────────────────────

@pytest.mark.parametrize("headers", [{}, {"X-PatronAI-Token": ""}, {"X-PatronAI-Token": "not-a-uuid"},
                                     {"X-PatronAI-Token": "../" + TOKEN}, {"X-PatronAI-Token": OTHER_TOKEN}])
def test_no_known_token_is_401(server, headers):
    resp = server.check(headers=headers)
    assert resp.status_code == 401 and server.calls == []
    assert server.report(headers=headers).status_code == 401 and server.calls == []


@pytest.mark.parametrize("token", ["", "not-a-uuid", "../" + TOKEN, TOKEN + "/../x", TOKEN.replace("-", "")])
def test_a_malformed_token_never_reaches_a_storage_key(server, token):
    assert server.check(headers={"X-PatronAI-Token": token}).status_code == 401
    assert server.report(headers={"X-PatronAI-Token": token}).status_code == 401
    assert server.store.gets == [] and server.calls == []


def test_a_token_in_the_url_isnt_accepted(server):
    resp = server.client.get(CHECK, params={**QUERY, "token": TOKEN})
    assert resp.status_code == 401 and server.calls == []


@pytest.mark.parametrize("api", [None, "0", "2", "true", "1.0"])
def test_a_check_without_api_1_is_400(server, api):
    query = {k: v for k, v in QUERY.items() if k != "api"}
    if api is not None:
        query["api"] = api
    resp = server.client.get(CHECK, params=query, headers=HEADERS)
    assert resp.status_code == 400 and server.calls == []


@pytest.mark.parametrize("api", [None, 0, 2, True, "true"])
def test_a_report_without_api_1_is_400(server, api):
    body = {"device_id": DEVICE, "last_update": {"status": "switched", "release": RELEASE}}
    if api is not None:
        body["api"] = api
    assert server.report(body=body).status_code == 400 and server.calls == []


def test_no_bucket_is_503(monkeypatch):
    monkeypatch.delenv("MARAUDER_SCAN_BUCKET", raising=False)
    app = FastAPI()
    app.include_router(agent_update.router)
    resp = TestClient(app).get(CHECK, params=QUERY, headers=HEADERS)
    assert resp.status_code == 503


def test_an_unreadable_meta_is_an_unknown_token(server):
    server.store.objects[META_KEY] = b"{not json"
    assert server.check().status_code == 401
    server.store.objects[META_KEY] = b"[1, 2]"
    assert server.check().status_code == 401


# ── problems: no offer, a relay code ─────────────────────────────────────────

@pytest.mark.parametrize("device_id", ["", "not-a-uuid", "1234"])
def test_a_bad_device_id(server, device_id):
    _problem(server.check(device_id=device_id), "bad_device_id")
    assert server.calls == [] and server.store.meta()["token"] == TOKEN and "device_id" not in server.store.meta()


def test_no_hub_settings(server, monkeypatch):
    monkeypatch.delenv("RAVEN_HUB_BASE_URL")
    _problem(server.check(), "not_configured")
    assert server.calls == []


def test_no_server_token(server, monkeypatch):
    monkeypatch.setenv("RAVEN_SERVER_TOKEN", "  ")
    _problem(server.check(), "not_configured")
    assert server.calls == []


def test_raven_hub_url_is_the_fallback(server, monkeypatch):
    monkeypatch.delenv("RAVEN_HUB_BASE_URL")
    monkeypatch.setenv("RAVEN_HUB_URL", "https://other-hub.test")
    assert server.check().json()["relay"] == "ok"
    assert server.calls[0]["url"] == "https://other-hub.test/api/v1/agent/relay/heartbeat"


def test_raven_hub_base_url_wins(server, monkeypatch):
    monkeypatch.setenv("RAVEN_HUB_URL", "https://other-hub.test")
    server.check()
    assert server.calls[0]["url"].startswith("https://hub.test/")


@pytest.mark.parametrize("email", ["", "not an email", None])
def test_no_email(server, email):
    meta = {"os_type": "linux"} if email is None else {"recipient_email": email, "os_type": "linux"}
    server.add_token(TOKEN, meta)
    _problem(server.check(), "no_email")
    assert server.calls == []


@pytest.mark.parametrize("status, code", [(500, "hub_unreachable"), (503, "hub_unreachable"),
                                          (302, "hub_unreachable"), (401, "hub_refused"),
                                          (403, "hub_refused"), (422, "hub_refused"), (409, "device_conflict")])
def test_hub_statuses(server, status, code):
    server.status = status
    _problem(server.check(), code)


@pytest.mark.parametrize("error", [requests.Timeout("slow"), requests.ConnectionError("down")])
def test_hub_unreachable(server, error):
    server.raises = error
    _problem(server.check(), "hub_unreachable")


@pytest.mark.parametrize("answer, not_json", [
    (None, True), ([1, 2], False), ("text", False),
])
def test_a_reply_that_isnt_an_object(server, answer, not_json):
    server.answer, server.not_json = answer, not_json
    _problem(server.check(), "bad_reply")


@pytest.mark.parametrize("changes", [
    {"release": "cowork-2027.01.1"},
    {"release": "patronai-../x"},
    {"version": "2.3"},
    {"build": 0},
    {"build": True},
    {"build": "23"},
    {"files": None},
    {"files": []},
    {"files": [{"name": "bundle-windows.zip", "storage_key": FOLDER + "bundle-windows.zip"}]},
    {"files": [{"name": "bundle-unix.zip", "storage_key": FOLDER + "bundle-unix.zip"}] * 2},
    {"release_json_key": "config/HOOK_AGENTS/_updates/agent-releases/patronai-other/release.json"},
    {"release_json_key": FOLDER + "release.json.sig"},
    {"signature_key": FOLDER + "release.json"},
    {"signature_key": None},
    {"files": [{"name": "bundle-unix.zip", "storage_key": "config/HOOK_AGENTS/_updates/2.3.0/bundle-unix.zip"}]},
    {"files": [{"name": "bundle-unix.zip", "storage_key": FOLDER + "bundle-windows.zip"}]},
])
def test_a_target_outside_its_release_folder_is_bad_reply(server, changes):
    server.answer = _answer(target=_target(**changes))
    _problem(server.check(), "bad_reply")
    assert server.store.signed == [] or len(server.store.signed) < 3


@pytest.mark.parametrize("changes", [
    {"window": {"start": "8pm", "end": "06:00"}}, {"window": "always"}, {"window": {"start": "20:00"}},
    {"window": {"start": "20:00", "end": "06:00", "tz": ""}}, {"deadline": 5}, {"compliance": "x" * 33},
    {"target": "patronai-2027.01.1"},
])
def test_a_reply_of_the_wrong_shape_is_bad_reply(server, changes):
    server.answer = _answer(**changes)
    _problem(server.check(), "bad_reply")


def test_a_signing_error_is_link_failed(server):
    server.store.sign_error = True
    _problem(server.check(), "link_failed")


# ── current (Phase 8 D6): the machine's own release, for its self-check ──────

CURRENT = "patronai-2026.12.1"
CURRENT_FOLDER = f"config/HOOK_AGENTS/_updates/agent-releases/{CURRENT}/"


def _current(**changes):
    own = {"release": CURRENT, "build": 17, "version": "2.2.4", "release_json_key": CURRENT_FOLDER + "release.json",
           "signature_key": CURRENT_FOLDER + "release.json.sig",
           "files": [{"name": "bundle-unix.zip", "size": 9, "sha256": "c" * 64,
                      "storage_key": CURRENT_FOLDER + "bundle-unix.zip"},
                     {"name": "bundle-windows.zip", "size": 8, "sha256": "d" * 64,
                      "storage_key": CURRENT_FOLDER + "bundle-windows.zip"}]}
    return _target(**{**own, **changes})


@pytest.mark.parametrize("os_name, bundle", [("linux", "bundle-unix.zip"), ("windows", "bundle-windows.zip")])
def test_current_comes_with_links_for_the_machines_bundle(server, os_name, bundle):
    server.answer = _answer(target=None, current=_current())
    resp = server.check(os=os_name)
    links = server.store.links
    assert resp.json()["update_available"] is False
    assert resp.json()["current"] == {
        "release": CURRENT, "build": 17, "version": "2.2.4",
        "release_json_url": links[CURRENT_FOLDER + "release.json"],
        "release_json_sig_url": links[CURRENT_FOLDER + "release.json.sig"],
        "download_url": links[CURRENT_FOLDER + bundle]}
    assert sorted(ttl for _, ttl in server.store.signed) == [900, 900, 900]


def test_current_and_an_offer_come_together(server):
    server.answer = _answer(current=_current())
    body = server.check().json()
    assert body["update_available"] is True and body["release"] == RELEASE and body["current"]["release"] == CURRENT


def test_current_is_passed_on_during_a_halt(server):
    server.answer = _answer(halt=True, current=_current())
    body = server.check().json()
    assert body["update_available"] is False and body["current"]["release"] == CURRENT


def test_no_current_no_field(server):
    assert "current" not in server.check().json()


@pytest.mark.parametrize("changes", [
    {"release": "cowork-2026.12.1"}, {"version": "2.2"}, {"build": 0}, {"build": True},
    {"release_json_key": FOLDER + "release.json"}, {"signature_key": CURRENT_FOLDER + "release.sig"},
    {"files": [{"name": "bundle-unix.zip", "storage_key": FOLDER + "bundle-unix.zip"}]},
    {"files": []}, {"files": "bundle-unix.zip"},
])
def test_a_current_of_the_wrong_shape_is_bad_reply(server, changes):
    server.answer = _answer(target=None, current=_current(**changes))
    _problem(server.check(), "bad_reply")


def test_a_current_that_isnt_an_object_is_bad_reply(server):
    server.answer = _answer(target=None, current="patronai-2026.12.1")
    _problem(server.check(), "bad_reply")


# ── binding (S4-2) ───────────────────────────────────────────────────────────

def test_the_first_device_binds_the_token_and_leaves_meta_alone(server):
    server.add_token(TOKEN, {"recipient_email": EMAIL, "os_type": "linux", "authorized_domains": ["a.com"],
                             "raven_hub_token_id": "hub-1"})
    before = server.store.objects[META_KEY]
    assert server.check().json()["relay"] == "ok"
    binding = server.store.binding()
    assert set(binding) == {"device_id", "bound_at"} and binding["device_id"] == DEVICE and binding["bound_at"]
    assert server.store.objects[META_KEY] == before


def test_another_device_on_a_bound_token_is_refused(server):
    server.check()
    relay._last_check.clear()
    server.calls.clear()
    _problem(server.check(device_id=OTHER_DEVICE), "device_mismatch")
    assert server.calls == [] and server.store.binding()["device_id"] == DEVICE
    resp = server.report(body={"api": 1, "device_id": OTHER_DEVICE,
                               "last_update": {"status": "rolled_back", "release": RELEASE, "reason": "health:x"}})
    assert resp.json() == {"api": 1, "relayed": False, "reason": "device_mismatch"} and server.calls == []


def test_the_bound_device_keeps_working(server):
    server.check()
    relay._last_check.clear()
    assert server.check(device_id=DEVICE.upper()).json()["relay"] == "ok"
    assert len(server.calls) == 2


def test_a_bind_that_cant_be_written_is_refused(server):
    server.store.put_ok = False
    _problem(server.check(), "bind_failed")
    assert server.calls == []


def test_a_report_binds_too(server):
    assert server.report().json()["relayed"] is True
    assert server.store.binding()["device_id"] == DEVICE


def test_a_first_call_that_loses_the_race_is_refused(server):
    """PR #117 review: both devices read "unbound", then the other one binds first."""
    server.store.before_create = lambda: server.store.objects.setdefault(
        DEVICE_KEY, json.dumps({"device_id": OTHER_DEVICE}).encode())
    _problem(server.check(), "device_mismatch")
    assert server.calls == [] and server.store.binding()["device_id"] == OTHER_DEVICE


def test_two_first_calls_at_once_bind_only_one_device(server):
    barrier = threading.Barrier(2, timeout=10)
    server.store.before_create = barrier.wait  # both have read "unbound" before either creates
    outcome = {}

    def first_call(device_id):
        try:
            relay._bind(server.store, TOKEN, device_id)
            outcome[device_id] = "bound"
        except relay.RelayProblem as problem:
            outcome[device_id] = problem.code

    threads = [threading.Thread(target=first_call, args=(d,)) for d in (DEVICE, OTHER_DEVICE)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert sorted(outcome.values()) == ["bound", "device_mismatch"]
    assert outcome[server.store.binding()["device_id"]] == "bound"


def test_a_backend_that_overwrites_still_leaves_one_device_bound(server):
    """OCI: no conditional create, so the other device's write can land last. The read-back decides."""
    def overwritten(key, body, content_type="application/json"):
        server.store.objects[key] = json.dumps({"device_id": OTHER_DEVICE}).encode()
        return True
    server.store._put_if_absent = overwritten
    _problem(server.check(), "device_mismatch")
    assert server.calls == []


def test_a_storage_error_is_not_taken_for_an_unbound_token(server):
    server.store.unreadable.add(DEVICE_KEY)
    _problem(server.check(), "bind_failed")
    assert server.calls == [] and DEVICE_KEY not in server.store.objects


@pytest.mark.parametrize("content", [b"not json", b"null", b"[]", b"{}", b'{"device_id": "laptop-1"}'])
def test_an_unreadable_binding_is_refused_and_kept(server, content):
    server.store.objects[DEVICE_KEY] = content
    _problem(server.check(), "bind_failed")
    assert server.calls == [] and server.store.objects[DEVICE_KEY] == content


# ── throttle (S4-3) ──────────────────────────────────────────────────────────

def test_a_second_check_within_a_minute_is_too_soon(server):
    assert server.check().json()["relay"] == "ok"
    _problem(server.check(), "too_soon")
    assert len(server.calls) == 1


def test_the_throttle_is_per_token(server):
    server.add_token(OTHER_TOKEN, {"recipient_email": "b@acme.com", "os_type": "linux"})
    server.check()
    assert server.check(headers={"X-PatronAI-Token": OTHER_TOKEN}, device_id=OTHER_DEVICE).json()["relay"] == "ok"


def test_the_throttle_ends_after_a_minute(server):
    relay._throttle(TOKEN, now=1000.0)
    with pytest.raises(relay.RelayProblem):
        relay._throttle(TOKEN, now=1059.9)
    relay._throttle(TOKEN, now=1060.0)


def test_reports_arent_throttled(server):
    server.check()
    assert [server.report().json()["relayed"] for _ in range(3)] == [True, True, True]


def test_more_reports_than_one_run_sends_are_too_soon(server, monkeypatch):
    """PR #118 review: each report is a call to the Hub, and a bootstrap undo also re-mints urls.json."""
    answers = [server.report().json() for _ in range(relay.REPORTS_PER_WINDOW + 1)]
    assert all(answer["relayed"] for answer in answers[:-1]) and len(server.calls) == relay.REPORTS_PER_WINDOW
    assert answers[-1] == {"api": 1, "relayed": False, "reason": "too_soon"}, "kept and sent again next run"
    server.add_token(OTHER_TOKEN, {"recipient_email": "b@acme.com", "os_type": "linux"})
    other = {"api": 1, "device_id": OTHER_DEVICE, "last_update": {"status": "switched", "release": RELEASE}}
    assert server.report(body=other, headers={"X-PatronAI-Token": OTHER_TOKEN}).json()["relayed"] is True
    monkeypatch.setattr(relay, "_reports", {token: (began - relay.THROTTLE_SECONDS, count)
                                            for token, (began, count) in relay._reports.items()})
    assert server.report().json()["relayed"] is True


def test_the_report_throttle_forgets_old_tokens(monkeypatch):
    monkeypatch.setattr(relay, "_THROTTLE_KEEP", 3)
    monkeypatch.setattr(relay, "_reports", {})
    for n in range(3):
        relay._throttle_reports(f"t{n}", now=0.0)
    relay._throttle_reports("fresh", now=100.0)
    assert set(relay._reports) == {"fresh"}


def test_the_updaters_send_no_more_reports_than_a_window_takes():
    for name in ("apply_update.sh", "apply_update.ps1"):
        text = (Path(__file__).resolve().parents[2] / "agent" / "install" / name).read_text(encoding="utf-8")
        assert f"-lt {relay.REPORTS_PER_WINDOW}" in text, name


def test_the_throttle_forgets_old_tokens(server, monkeypatch):
    monkeypatch.setattr(relay, "_THROTTLE_KEEP", 3)
    for n in range(3):
        relay._throttle(f"t{n}", now=0.0)
    relay._throttle("fresh", now=100.0)
    assert set(relay._last_check) == {"fresh"}


# ── the report ───────────────────────────────────────────────────────────────

def test_a_report_is_relayed(server):
    resp = server.report(status="rolled_back", reason="health:heartbeat", **{"from": "2.3.0", "to": "2.2.4"})
    assert resp.status_code == 200 and resp.json() == {"api": 1, "relayed": True, "reason": None}
    assert server.calls == [{
        "url": "https://hub.test/api/v1/agent/relay/report",
        "json": {"product": "patronai", "device_id": DEVICE, "user": EMAIL,
                 "last_update": {"status": "rolled_back", "release": RELEASE, "from": "2.3.0", "to": "2.2.4",
                                 "at": "2027-01-20T21:04:00Z", "reason": "health:heartbeat"}},
        "headers": {"X-Raven-Server-Token": SERVER_TOKEN}, "timeout": 10, "allow_redirects": False}]


def test_a_reports_device_id_is_sent_in_its_canonical_form(server):
    body = {"api": 1, "device_id": DEVICE.upper(), "last_update": {"status": "failed", "release": RELEASE}}
    assert server.report(body=body).json()["relayed"] is True
    assert server.calls[0]["json"]["device_id"] == DEVICE


def test_extra_fields_in_a_report_are_dropped(server):
    server.report(extra="x", link="https://evil.example")
    assert set(server.calls[0]["json"]["last_update"]) == {"status", "release", "from", "to", "at", "reason"}


def test_an_empty_release_is_sent_as_none(server):
    server.report(release="")
    assert server.calls[0]["json"]["last_update"]["release"] is None


@pytest.mark.parametrize("status, code", [(500, "hub_unreachable"), (409, "device_conflict"), (403, "hub_refused")])
def test_a_report_the_hub_didnt_take_is_kept(server, status, code):
    server.status = status
    assert server.report().json() == {"api": 1, "relayed": False, "reason": code}


def test_a_report_with_hub_down_is_kept(server):
    server.raises = requests.ConnectionError("down")
    assert server.report().json() == {"api": 1, "relayed": False, "reason": "hub_unreachable"}


def test_any_2xx_means_the_hub_has_it(server):
    server.status, server.answer, server.not_json = 202, None, True
    assert server.report().json()["relayed"] is True


# ── a bootstrap undo re-mints the machine's urls.json (D-797) ────────────────

@pytest.mark.parametrize("reason", ["bootstrap:selfcheck", "bootstrap:health:heartbeat_refused"])
def test_a_relayed_bootstrap_undo_re_mints_that_tokens_urls_json(server, reason, caplog):
    caplog.set_level(logging.INFO, logger=relay.log.name)
    resp = server.report(status="rolled_back", reason=reason, **{"from": "2.3.0", "to": "2.2.4"})
    assert resp.json() == {"api": 1, "relayed": True, "reason": None}
    assert server.store.minted == [(TOKEN, "linux")]
    assert f"token={TOKEN[:8]}... urls.json re-minted after a bootstrap undo" in caplog.text
    assert TOKEN not in caplog.text


def test_the_re_mint_is_for_the_tokens_own_os(server):
    server.add_token(TOKEN, {"recipient_email": EMAIL, "os_type": "windows"})
    server.report(status="rolled_back", reason="bootstrap:selfcheck")
    assert server.store.minted == [(TOKEN, "windows")]


@pytest.mark.parametrize("status, reason", [
    ("switched", ""),
    ("rolled_back", "health:heartbeat_refused"),     # an ordinary release's rollback: the Hub's state decides
    ("rolled_back", "switch_interrupted"),
    ("failed", "bootstrap:selfcheck"),               # the copy couldn't go back: nothing was undone
    ("failed", "bootstrap_unverified:scan.sh"),
])
def test_other_reports_re_mint_nothing(server, status, reason):
    assert server.report(status=status, reason=reason).json()["relayed"] is True
    assert server.store.minted == []


def test_undos_beyond_the_throttle_re_mint_nothing(server):
    """PR #118 review: a token that keeps reporting undos can't keep the server writing urls.json."""
    for _ in range(relay.REPORTS_PER_WINDOW + 5):
        server.report(status="rolled_back", reason="bootstrap:health:heartbeat_missing")
    assert len(server.store.minted) == len(server.calls) == relay.REPORTS_PER_WINDOW


def test_an_undo_the_hub_didnt_take_re_mints_nothing(server):
    server.status = 500
    assert server.report(status="rolled_back", reason="bootstrap:selfcheck").json()["relayed"] is False
    assert server.store.minted == []


@pytest.mark.parametrize("result", [False, None, "yes", RuntimeError("bucket down")])   # only True is a write
def test_a_failed_re_mint_still_counts_the_report_relayed(server, result, caplog):
    server.store.mint_result = result
    resp = server.report(status="rolled_back", reason="bootstrap:selfcheck")
    assert resp.json() == {"api": 1, "relayed": True, "reason": None}
    assert "urls.json not re-minted after a bootstrap undo" in caplog.text


def test_a_report_with_a_bad_device_id_is_kept(server):
    body = {"api": 1, "device_id": "nope", "last_update": {"status": "failed", "release": RELEASE}}
    assert server.report(body=body).json() == {"api": 1, "relayed": False, "reason": "bad_device_id"}


@pytest.mark.parametrize("changes", [
    {"status": "staged"}, {"status": "success"}, {"status": None},
    {"release": "cowork-2027.01.1"}, {"release": 5},
    {"reason": "see https://evil.example"}, {"reason": "two\nlines"}, {"reason": "cr\rhere"},
    {"reason": "x" * 121}, {"from": "x" * 41}, {"to": "x" * 41}, {"to": 5}, {"at": "x" * 41},
])
def test_a_report_the_hub_would_refuse_is_422(server, changes):
    assert server.report(**changes).status_code == 422 and server.calls == []


@pytest.mark.parametrize("last_update", [None, "switched", [1]])
def test_a_report_without_a_result_is_422(server, last_update):
    resp = server.report(body={"api": 1, "device_id": DEVICE, "last_update": last_update})
    assert resp.status_code == 422 and server.calls == []


def test_a_reason_of_120_characters_is_fine(server):
    assert server.report(reason="x" * 120).json()["relayed"] is True


# ── logs ─────────────────────────────────────────────────────────────────────

def test_logs_carry_no_token_link_or_key(server, caplog):
    caplog.set_level(logging.DEBUG)
    server.check()
    relay._last_check.clear()
    server.status = 500
    server.check()
    server.report()
    server.store.sign_error = True
    server.status = 200
    relay._last_check.clear()
    server.check()
    text = caplog.text
    assert TOKEN not in text and SERVER_TOKEN not in text and LINK_SECRET not in text
    assert "config/HOOK_AGENTS" not in text and "objects.example" not in text
    assert TOKEN[:8] in text and DEVICE in text


# ── the module alone ─────────────────────────────────────────────────────────

def test_canonical_token():
    assert relay.canonical_token(TOKEN.upper()) == TOKEN
    for bad in (None, 5, "", "x", TOKEN + "x", "../" + TOKEN, TOKEN.replace("-", "")):
        assert relay.canonical_token(bad) is None


def test_the_release_folder_matches_the_hubs_mirror():
    assert relay.RELEASE_FOLDER == "config/HOOK_AGENTS/_updates/agent-releases"


def test_the_prefix_matches_the_agent_store():
    source = (_ROOT / "src" / "store" / "agent_store.py").read_text(encoding="utf-8")
    assert f'HOOK_AGENTS_PREFIX = "{relay.HOOK_AGENTS_PREFIX}"' in source
