# =============================================================
# FILE: tests/unit/test_signed_apply_update.py
# VERSION: 1.0.0
# UPDATED: 2026-12-28
# OWNER: Giggso Inc
# PURPOSE: Runs the real agent/install/apply_update.sh (auto-update Phase 7
#          slice 5, Odoo task 20138) in a throwaway home against a fake
#          PatronAI server (signed_patronai.py): signed releases only, the
#          token in a header on standard input, the module's check order,
#          the window, the switch and its checks, rollback and blocking, the
#          journal, probation, reports kept until relayed, and pruning.
#          macOS and Linux run this way; Windows is checked statically.
# =============================================================
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import time
from datetime import datetime, timedelta, timezone

import pytest

from signed_patronai import (INSTALL, KEY_ID, LINK_SECRET, NEW_VERSION, OLD_VERSION, OTHER_KEY, TOKEN, Machine,
                             Server, keys_doc, make_zip, release_doc, release_files, sign)

pytestmark = pytest.mark.skipif(os.name == "nt" or not all(shutil.which(t) for t in ("bash", "curl", "unzip")),
                                reason="runs the real apply_update.sh: needs bash, curl and unzip")

_spec = importlib.util.spec_from_file_location("patronai_update", INSTALL / "patronai_update.py")
patronai_update = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(patronai_update)

RELEASE = f"patronai-{NEW_VERSION}-b2"
SWITCHED = patronai_update.SWITCHED["unix"]


@pytest.fixture
def server():
    fake = Server()
    yield fake
    fake.stop()


@pytest.fixture
def machine(tmp_path, server):
    return Machine(tmp_path, server)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_log(machine: Machine, *lines: str) -> None:
    with open(machine.agent / "agent.log", "a", encoding="utf-8") as log:
        for line in lines:
            log.write(line + "\n")


def _heartbeats(start: datetime, count: int, status: str) -> list[str]:
    return [f'{{"ts":"{_iso(start + timedelta(seconds=i))}","type":"heartbeat","http_status":{status}}}'
            for i in range(count)]


def _serve(server: Server, files: dict, **doc_changes) -> None:
    package = make_zip(files)
    server.set_release(package, release_doc(package, **doc_changes))


def _all_old(machine: Machine) -> bool:
    return machine.version() == OLD_VERSION and all(machine.marked(name) == OLD_VERSION for name in SWITCHED)


def _no_offer(server: Server) -> None:
    server.answer = {"update_available": False}


# ── the switch ───────────────────────────────────────────────────────────────

def test_switches_to_a_signed_release_and_reports_it(machine, server):
    done = machine.run()
    assert done.returncode == 0, done.stderr
    assert machine.version() == NEW_VERSION
    assert all(machine.marked(name) == NEW_VERSION for name in SWITCHED), "the updater updates itself too"
    state = machine.state()
    assert state["release"] == RELEASE and state["max_build"] == 2
    backup = machine.backups()
    assert len(backup) == 1 and state["probation"]["restore"] == str(backup[0])
    assert (backup[0] / "agent_version.txt").read_text().strip() == OLD_VERSION
    assert (backup[0] / "heartbeat.sh").read_text().endswith(f"{OLD_VERSION}\n")
    assert server.checks == [{"api": "1", "device_id": machine.device_id, "current_version": OLD_VERSION,
                              "os": "macos" if os.uname().sysname == "Darwin" else "linux"}]
    assert server.statuses == ["switched"]
    sent = server.reports[0]
    assert sent["api"] == 1 and sent["device_id"] == machine.device_id
    assert sent["last_update"]["release"] == RELEASE
    assert (sent["last_update"]["from"], sent["last_update"]["to"]) == (OLD_VERSION, NEW_VERSION)
    assert json.loads((machine.agent / "update-reports.json").read_text())["pending"] == []
    assert [e["to"] for e in machine.log_entries("update_success")] == [NEW_VERSION]
    assert not (machine.agent / "update.lock").exists()
    assert machine.core("journal-pending")["pending"] is False
    assert (machine.agent / "apply_update.sh").stat().st_mode & 0o111, "scripts stay executable"


def test_never_shows_the_token_or_a_link(machine, server):
    done = machine.run()
    assert machine.version() == NEW_VERSION
    # heartbeat.sh (not changed here) still puts its payload, token included, on curl's command line.
    own = [line for line in machine.curl_argv().splitlines() if "-X PUT" not in line]
    assert own and all(TOKEN not in line and LINK_SECRET not in line and "http" not in line for line in own)
    for text in (machine.log(), done.stdout, done.stderr, json.dumps(machine.state()),
                 json.dumps(server.reports)):
        assert TOKEN not in text and LINK_SECRET not in text
    assert all(h.get("X-PatronAI-Token") == TOKEN for h in server.check_headers)


def test_works_behind_a_path_prefix(tmp_path):
    server = Server(prefix="/patronai")
    try:
        machine = Machine(tmp_path, server)
        machine.run()
        assert machine.version() == NEW_VERSION and server.statuses == ["switched"]
    finally:
        server.stop()


def test_later_checks_name_the_installed_release_and_an_old_build_is_left_alone(machine, server):
    machine.run()
    machine.run()
    assert server.checks[1]["release"] == RELEASE and server.checks[1]["current_version"] == NEW_VERSION
    assert server.statuses == ["switched"], "build_not_newer is settled, not reported"
    assert server.downloads.count("bundle-unix.zip") == 1


# ── no offer ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("answer", [
    {"update_available": False}, {"auto_update_enabled": False}, {"halt": True}, {"relay": "hub_unreachable"},
    {"api": None}, {"download_url": None}, {"release": "cowork-2.3.0-b2"},
])
def test_takes_nothing_without_a_signed_offer(machine, server, answer):
    server.answer = answer
    machine.run()
    assert _all_old(machine)
    assert server.downloads == [] and server.reports == []


def test_an_old_server_without_the_route_changes_nothing(machine, server):
    server.check_status = 404
    done = machine.run()
    assert done.returncode == 0 and _all_old(machine) and server.downloads == []


def test_pending_update_json_is_ignored(machine, server):
    _no_offer(server)
    (machine.agent / "pending_update.json").write_text(json.dumps({
        "latest_agent_version": "9.9.9", "update_bundle_url": f"{server.base}/legacy.zip",
        "update_bundle_sha256": "0" * 64}))
    machine.run()
    assert _all_old(machine) and not any("legacy" in path for path in server.paths)


# ── refused before the bundle ────────────────────────────────────────────────

def test_a_bad_signature_is_refused_and_reported_once(machine, server):
    server.set_release(server.package, server.doc, signature=sign(server.release_json, OTHER_KEY))
    machine.run()
    machine.run()
    assert _all_old(machine) and "bundle-unix.zip" not in server.downloads
    assert server.statuses == ["failed"] and server.reasons[0].startswith("signature_invalid")


def test_below_min_from_is_refused(machine, server):
    _serve(server, release_files(), min_from="2.2.5")
    machine.run()
    assert _all_old(machine) and server.reasons == ["below_min_from"]


def test_a_bundle_that_differs_from_release_json_is_refused(machine, server):
    other = make_zip(release_files(heartbeat__sh="#!/usr/bin/env bash\nexit 0\n"))
    server.set_release(server.package, server.doc, served_bundle=other)
    machine.run()
    assert _all_old(machine) and server.statuses == ["failed"]
    assert server.reasons[0] in ("size_mismatch", "sha256_mismatch")


def test_waits_outside_the_window_and_switches_past_the_deadline(machine, server):
    hour = (datetime.now(timezone.utc) + timedelta(hours=3)).hour
    server.answer = {"window": {"start": f"{hour:02d}:00", "end": f"{(hour + 1) % 24:02d}:00", "tz": "UTC"},
                     "deadline": _iso(datetime.now(timezone.utc) + timedelta(days=3))}
    machine.run()
    assert _all_old(machine) and server.reports == []
    assert "release.json" in server.downloads and "bundle-unix.zip" not in server.downloads
    server.answer["past_deadline"] = True
    machine.run()
    assert machine.version() == NEW_VERSION and server.statuses == ["switched"]


# ── refused before the cutover ───────────────────────────────────────────────

_BEFORE_CUTOVER = {
    "zip_invalid": None,
    "bundle_incomplete": {"raven_ed25519.py": None},
    "bundle_incomplete:keys": {"agent-trusted-keys.json": None},
    "syntax_check_failed:sh": {"heartbeat.sh": "#!/usr/bin/env bash\nif then fi (\n"},
    "syntax_check_failed:py": {"patronai_update.py": "def broken(:\n"},
    "syntax_check_failed:keys": {"agent-trusted-keys.json": "[not json"},
}


@pytest.mark.parametrize("case", sorted(_BEFORE_CUTOVER))
def test_a_bad_bundle_changes_nothing(machine, server, case):
    changes = _BEFORE_CUTOVER[case]
    package = b"PK not really a zip" if changes is None else make_zip(release_files(**changes))
    server.set_release(package, release_doc(package))
    machine.run()
    machine.run()
    assert _all_old(machine) and machine.backups() == []
    assert server.reasons == [case.split(":")[0]], "reported once"
    assert RELEASE not in machine.state().get("blocked_releases", []), "nothing was switched, so nothing blocked"


# ── checks after the switch ──────────────────────────────────────────────────

def test_a_refused_heartbeat_rolls_back_and_blocks_the_release(machine, server):
    server.heartbeat_statuses = [500] * 4
    machine.run()
    assert _all_old(machine) and server.heartbeats == 4, "three retries"
    assert server.statuses == ["rolled_back"] and server.reasons == ["health:heartbeat"]
    last = server.reports[0]["last_update"]
    assert (last["from"], last["to"]) == (NEW_VERSION, OLD_VERSION)
    assert RELEASE in machine.state()["blocked_releases"]
    assert machine.log_entries("update_rolled_back")[0]["reason"] == "health:heartbeat"
    assert machine.core("journal-pending")["pending"] is False
    machine.run()
    assert _all_old(machine) and len(server.reports) == 1, "a blocked release is neither taken nor reported"
    assert server.downloads.count("bundle-unix.zip") == 1


@pytest.mark.parametrize("refused", [1, 3])
def test_a_few_refused_heartbeats_dont_cost_the_release(machine, server, refused):
    """PR #117 review: a rollback blocks the release on this machine for good."""
    server.heartbeat_statuses = [503] * refused
    machine.run()
    assert machine.version() == NEW_VERSION and server.statuses == ["switched"]
    assert server.heartbeats == refused + 1 and RELEASE not in machine.state().get("blocked_releases", [])


def test_the_heartbeat_retries_last_minutes_not_seconds():
    text = (INSTALL / "apply_update.sh").read_text(encoding="utf-8")
    assert "HEARTBEAT_RETRIES=3\n" in text and 'HEARTBEAT_RETRY_S="${PATRONAI_HEARTBEAT_RETRY_S:-60}"' in text


@pytest.mark.parametrize("probe,edit", [
    ("embedded_python_invalid", lambda text: text.replace("python3 << 'PYEOF'\n", "python3 << 'PYEOF'\ndef x(:\n", 1)),
    ("placeholder_left", lambda text: text.replace("python3 << 'PYEOF'\n", "python3 << 'PYEOF'\n{{INLINE_X}}\n", 1)),
    ("embedded_python_not_found", lambda text: text.replace("python3 << 'PYEOF'\n", "python3 << 'PYEND'\n", 1)
     .replace("\nPYEOF\n", "\nPYEND\n", 1)),
])
def test_a_scan_that_would_not_run_rolls_back(machine, server, probe, edit):
    files = release_files()
    files["scan.sh"] = edit(files["scan.sh"].decode()).encode()
    _serve(server, files)
    machine.run()
    assert _all_old(machine) and server.reasons == ["health:scan"]
    assert machine.log_entries("scan_smoke_failed")[0]["reason"] == probe


def test_an_updater_that_does_not_answer_rolls_back(machine, server):
    _serve(server, release_files(product_update_core__py="import sys\n"))
    machine.run()
    assert _all_old(machine) and server.statuses == ["rolled_back"] and server.reasons == ["verify:updater"]


def test_an_install_failure_mid_switch_rolls_back(machine, server):
    (machine.agent / "pre_commit_hook.sh").unlink()
    (machine.agent / "pre_commit_hook.sh").mkdir()   # a folder where a file goes: the rename fails
    machine.run()
    assert server.reasons == ["install_failed"] and server.statuses == ["rolled_back"]
    assert machine.version() == OLD_VERSION and machine.marked("heartbeat.sh") == OLD_VERSION


# ── the journal ──────────────────────────────────────────────────────────────

def test_an_interrupted_switch_is_undone_first(machine, server):
    backup = machine.agent / "_backup_crash"
    backup.mkdir()
    for name in (*SWITCHED, "agent_version.txt"):
        shutil.copy2(machine.agent / name, backup / name)
    assert machine.core("journal-begin", "--release", RELEASE, "--from", OLD_VERSION, "--to", NEW_VERSION,
                        "--backup", str(backup))["ok"]
    (machine.agent / "heartbeat.sh").write_text("#!/usr/bin/env bash\n# half writ")
    (machine.agent / "agent_version.txt").write_text(NEW_VERSION + "\n")
    machine.run()
    assert _all_old(machine) and server.checks == [], "nothing else happens that run"
    assert server.statuses == ["rolled_back"] and server.reasons == ["switch_interrupted"]
    assert machine.core("journal-pending")["pending"] is False
    assert RELEASE not in machine.state().get("blocked_releases", [])


# ── probation ────────────────────────────────────────────────────────────────

def test_probation_counts_from_the_switch_start(machine, server):
    """The switch's own heartbeats are probation's first: `switched --now` gets the time before they ran,
    even when a retry made the switch take seconds."""
    server.heartbeat_statuses = [503]
    machine.run(PATRONAI_HEARTBEAT_RETRY_S="2")
    since = machine.state()["probation"]["since"]
    beats = machine.log_entries("heartbeat")
    assert len(beats) == 2 and all(beat["ts"] >= since for beat in beats)
    counted = machine.core("count-log", "--log", str(machine.agent / "agent.log"), "--since", since)
    assert counted["heartbeats_ok"] == 1


def test_probation_rolls_back_on_refused_heartbeats(machine, server):
    machine.run()
    _no_offer(server)
    _append_log(machine, *_heartbeats(datetime.now(timezone.utc) + timedelta(seconds=5), 12, "500"))
    machine.run()
    assert _all_old(machine) and server.statuses == ["switched", "rolled_back"]
    assert server.reasons[1] == "health:heartbeat_refused"
    assert RELEASE in machine.state()["blocked_releases"] and machine.state().get("probation") is None


def test_probation_rolls_back_when_heartbeats_stop_but_scans_go_on(machine, server):
    machine.run()
    _no_offer(server)
    start = datetime.now(timezone.utc) + timedelta(minutes=1)
    _append_log(machine, *[f'{{"ts":"{_iso(start + timedelta(minutes=30 * i))}","type":"scan","http_status":200}}'
                           for i in range(3)])
    machine.run()
    assert _all_old(machine) and server.reasons[1] == "health:heartbeat_missing"


@pytest.mark.parametrize("lines", [
    _heartbeats(datetime.now(timezone.utc) + timedelta(minutes=5), 30, "000"),   # no network: not even JSON
    _heartbeats(datetime.now(timezone.utc) + timedelta(minutes=5), 11, "500"),   # under an hour of refusals
    [],                                                                          # asleep: no lines at all
])
def test_probation_never_fails_without_evidence(machine, server, lines):
    machine.run()
    _no_offer(server)
    _append_log(machine, *lines)
    machine.run()
    assert machine.version() == NEW_VERSION and server.statuses == ["switched"]
    assert machine.state()["probation"]["release"] == RELEASE


def test_probation_passes_after_a_day_of_heartbeats_and_a_scan(machine, server):
    machine.run()
    _no_offer(server)
    since = datetime.now(timezone.utc) - timedelta(hours=25)
    restore = machine.state()["probation"]["restore"]
    assert machine.core("switched", "--release", RELEASE, "--build", "2", "--version", NEW_VERSION,
                        "--backup", restore, "--now", _iso(since))["ok"]
    _append_log(machine, *_heartbeats(since + timedelta(minutes=5), 12, "200"),
                f'{{"ts":"{_iso(since + timedelta(minutes=40))}","type":"scan","http_status":200}}')
    machine.run()
    state = machine.state()
    assert state.get("probation") is None and state["known_good"]["release"] == RELEASE
    assert machine.version() == NEW_VERSION and server.statuses == ["switched"]


# ── reports, backups, the lock ───────────────────────────────────────────────

def test_reports_are_kept_until_the_server_relays_them(machine, server):
    server.relayed = False
    machine.run()
    assert server.statuses == ["switched"]
    assert len(json.loads((machine.agent / "update-reports.json").read_text())["pending"]) == 1
    server.relayed = True
    _no_offer(server)
    machine.run()
    assert server.statuses == ["switched", "switched"]
    assert json.loads((machine.agent / "update-reports.json").read_text())["pending"] == []


def test_keeps_the_three_newest_backups_and_probations_own(machine, server):
    old = []
    for i in range(4):
        folder = machine.agent / f"_backup_2.2.{i}_{1000 + i}"
        folder.mkdir()
        os.utime(folder, (time.time() - 3600 * (10 - i), time.time() - 3600 * (10 - i)))
        old.append(folder)
    # A release still in probation, whose restore is the oldest backup.
    assert machine.core("switched", "--release", "patronai-2.2.4-b1", "--build", "1", "--version", OLD_VERSION,
                        "--backup", str(old[0]))["ok"]
    machine.run()
    assert machine.version() == NEW_VERSION
    assert machine.state()["probation"]["restore"] == str(old[0]), "the last release known to work"
    left = {p.name for p in machine.backups()}
    assert old[0].name in left and old[3].name in left and old[2].name in left
    assert old[1].name not in left and len(left) == 4


def test_a_fresh_lock_stops_the_run_and_a_stale_one_does_not(machine, server):
    lock = machine.agent / "update.lock"
    lock.write_text(json.dumps({"pid": 1, "started_at": int(time.time())}))
    machine.run()
    assert server.checks == [] and lock.exists()
    lock.write_text(json.dumps({"pid": 1, "started_at": int(time.time()) - 3 * 3600}))
    machine.run()
    assert machine.version() == NEW_VERSION and not lock.exists()


def test_missing_updater_files_are_logged_and_nothing_runs(machine, server):
    (machine.agent / "patronai_update.py").unlink()
    done = machine.run()
    assert done.returncode == 0 and server.checks == []
    assert machine.log_entries("update_failed")[0]["reason"] == "updater_files_missing"


def test_the_bundles_keys_are_merged_and_none_removed(machine, server):
    _serve(server, release_files(**{"agent-trusted-keys.json": json.dumps(keys_doc(OTHER_KEY, "patronai-test-2"))}))
    machine.run()
    trusted = json.loads((machine.agent / "trusted_keys.json").read_text())
    assert {key["key_id"] for key in trusted["keys"]} == {KEY_ID, "patronai-test-2"}
    assert not (machine.agent / "agent-trusted-keys.json").exists(), "the key file is merged, never switched"


@pytest.mark.parametrize("token,base", [
    ('3f2b8c1e-5a7d-4e9f-8b6c-1d2e3f4a5"6c', None),       # a quote would end curl's config value
    ("3f2b8c1e-5a7d-4e9f-8b6c-1d2e3f4a5b6", None),        # not a UUID's length
    (None, "ftp://{host}/"),                              # not http(s)
    (None, '{base}/"x'),                                  # a quote in the address
    (None, "{base}/\\p"),                                # curl's config would read the backslash as an escape
])
def test_a_malformed_token_or_server_is_never_used(machine, server, token, base):
    if token is not None:
        (machine.agent / "config.json").write_text(json.dumps({"token": token, "company": "acme"}))
    if base is not None:
        (machine.agent / "hub_base_url").write_text(base.format(base=server.base, host=server.base[7:]))
    done = machine.run()
    assert done.returncode == 0 and _all_old(machine)
    assert server.paths == [], "nothing is sent anywhere"


def test_an_odd_version_file_is_never_sent(machine, server):
    (machine.agent / "agent_version.txt").write_text('2.2.4"&os=x\n')
    machine.run()
    assert server.checks[0].get("current_version", "") == "" and server.checks[0]["os"] in ("linux", "macos")
    assert server.reasons == ["below_min_from:installed_unknown"]
