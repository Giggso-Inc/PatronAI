# =============================================================
# FILE: tests/unit/test_patronai_bootstrap.py
# VERSION: 1.0.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: The PatronAI bootstrap end to end (auto-update Phase 8,
#          raven-enterprise design.md slice 6, Odoo task 20138, T-62): a
#          machine on today's updater (apply_update.sh and heartbeat.sh from
#          ea99e25, kept in tests/fixtures/todays_agent) takes the bootstrap
#          bundle through pending_update.json as today; the new heartbeat
#          stages the new updater during today's smoke test and installs it
#          on its next run; the new apply_update.sh checks the install against
#          the server's `current` (adopt), watches it through probation, and
#          puts today's updater and scripts back when the check or probation
#          fails. Runs the real scripts against signed_patronai's fake server.
#          macOS and Linux run this way; Windows is checked statically.
# =============================================================
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from signed_patronai import (
    INSTALL,
    LINK_SECRET,
    NEW_VERSION,
    OLD_VERSION,
    OTHER_KEY,
    TOKEN,
    Machine,
    Server,
    keys_doc,
    make_zip,
    release_doc,
    release_files,
    sign,
)

pytestmark = pytest.mark.skipif(
    os.name == "nt" or not all(shutil.which(t) for t in ("bash", "curl", "unzip", "python3")),
    reason="runs today's apply_update.sh, the new heartbeat.sh and apply_update.sh: needs bash, curl and unzip")

TODAYS = Path(__file__).resolve().parents[1] / "fixtures" / "todays_agent"
FIVE = ("heartbeat.sh", "scan.sh", "hook_chain.sh", "pre_commit_hook.sh", "diagnose.sh")
UPDATER = ("apply_update.sh", "patronai_update.py", "product_update_core.py", "raven_ed25519.py")
BOOTSTRAP = f"patronai-{NEW_VERSION}-b2"


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bootstrap_files(**changes) -> dict[str, bytes]:
    """The bootstrap's bundle: this tree's files marked with its version, trusting the test key."""
    return release_files(NEW_VERSION, **{"agent-trusted-keys__json": json.dumps(keys_doc()), **changes})


class OldMachine(Machine):
    """~/.patronai as today's install leaves it: today's apply_update.sh and heartbeat.sh, the old version of the
    other scripts, no signed updater and no key file."""

    def __init__(self, root: Path, server: Server):   # not Machine's own setup, which makes a signed machine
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
        (self.bin / "curl").write_text("#!/usr/bin/env bash\n"
                                       f"printf '%s\\n' \"$*\" >> '{self.argv_log}'\n"
                                       f"exec '{real_curl}' \"$@\"\n")
        (self.bin / "curl").chmod(0o755)
        old = release_files(OLD_VERSION)
        for name in FIVE:
            data = (TODAYS / name).read_bytes() if name == "heartbeat.sh" else old[name]
            (self.agent / name).write_bytes(data)
            (self.agent / name).chmod(0o755)
        (self.agent / "apply_update.sh").write_bytes((TODAYS / "apply_update.sh").read_bytes())
        (self.agent / "apply_update.sh").chmod(0o755)
        (self.agent / "agent_version.txt").write_text(OLD_VERSION + "\n")
        (self.agent / "config.json").write_text(json.dumps({"token": TOKEN, "company": "acme",
                                                            "email": "priya@acme.com"}))
        (self.agent / "hub_base_url").write_text(server.base + "\n")
        (self.agent / "heartbeat_url").write_text(f"{server.base}/hb")
        (self.agent / "scan_url").write_text(f"{server.base}/scan")
        self.device_id = ""

    def heartbeat(self) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(self.agent / "heartbeat.sh")], env=self.env(), capture_output=True,
                              text=True, timeout=180, check=False)

    def offer_old_path(self) -> None:
        """What today's heartbeat writes when urls.json carries the bootstrap."""
        doc = self.server.doc
        (self.agent / "pending_update.json").write_text(json.dumps({
            "latest_agent_version": doc["version"],
            "update_bundle_url": f"{self.server.base}/r/{doc['release']}/bundle-unix.zip?{LINK_SECRET}",
            "update_bundle_sha256": hashlib.sha256(self.server.package).hexdigest()}))

    def todays_updater(self) -> bool:
        return (self.agent / "apply_update.sh").read_bytes() == (TODAYS / "apply_update.sh").read_bytes()

    def copies(self) -> list[Path]:
        return sorted(p for p in self.agent.iterdir() if p.name.startswith("_pre_bootstrap_"))


@pytest.fixture
def server():
    fake = Server()
    package = make_zip(_bootstrap_files())
    fake.set_release(package, release_doc(package))
    yield fake
    fake.stop()


@pytest.fixture
def old(tmp_path, server):
    return OldMachine(tmp_path, server)


def _current(server: Server, **changes) -> dict:
    base = f"{server.base}/r/{server.doc['release']}"
    current = {"release": server.doc["release"], "build": server.doc["build"], "version": server.doc["version"],
               "release_json_url": f"{base}/release.json?{LINK_SECRET}",
               "release_json_sig_url": f"{base}/release.json.sig?{LINK_SECRET}",
               "download_url": f"{base}/bundle-unix.zip?{LINK_SECRET}"}
    current.update(changes)
    return current


def _answer_with_current(server: Server, **changes) -> None:
    server.answer = {"update_available": False, "current": _current(server), **changes}


def _todays_update(old: OldMachine) -> subprocess.CompletedProcess:
    old.offer_old_path()
    done = old.run()
    assert old.log_entries("update_success"), old.log()
    return done


def _installed(old: OldMachine) -> None:
    """Today's updater takes the bootstrap; the next heartbeat installs the new updater."""
    _todays_update(old)
    assert old.todays_updater() and (old.agent / "_bootstrap_stage").is_dir()
    old.heartbeat()
    assert old.log_entries("bootstrap_installed") and not old.todays_updater(), old.log()


def _adopted(old: OldMachine, server: Server) -> None:
    _installed(old)
    _answer_with_current(server)
    old.run()
    assert old.state()["release"] == BOOTSTRAP and old.state()["probation"]["bootstrap"] is True, old.log()


def _all_todays(old: OldMachine) -> bool:
    """Today's updater and heartbeat and the old scripts are back, at the old version."""
    return (old.todays_updater() and old.version() == OLD_VERSION
            and (old.agent / "heartbeat.sh").read_bytes() == (TODAYS / "heartbeat.sh").read_bytes()
            and all(old.marked(name) == OLD_VERSION for name in FIVE if name != "heartbeat.sh"))


def _append_log(old: OldMachine, *lines: str) -> None:
    with open(old.agent / "agent.log", "a", encoding="utf-8") as log:
        log.writelines(line + "\n" for line in lines)


def _heartbeats(start: datetime, count: int, status: str) -> list[str]:
    return [f'{{"ts":"{_iso(start + timedelta(seconds=i))}","type":"heartbeat","http_status":{status}}}'
            for i in range(count)]


# ── today's updater takes the bootstrap; the new heartbeat installs the new updater ──

def test_the_fixtures_are_todays_updater():
    assert b"Signed releases only" not in (TODAYS / "apply_update.sh").read_bytes()
    assert b"Signed releases only" in (INSTALL / "apply_update.sh").read_bytes()[:400]


def test_todays_updater_installs_the_five_scripts_and_the_new_heartbeat_stages(old, server):
    _todays_update(old)
    assert old.version() == NEW_VERSION and all(old.marked(name) == NEW_VERSION for name in FIVE)
    assert old.todays_updater() and not (old.agent / "pending_update.json").exists()
    stage = old.agent / "_bootstrap_stage"
    assert sorted(p.name for p in stage.iterdir()) == sorted([*UPDATER, "agent-trusted-keys.json", "stage.json"])
    assert not any(old.tmp.glob("patronai-update-extract-*")), "today's updater deleted its unzipped bundle"
    assert not (old.agent / "bootstrap.json").exists(), "nothing installs while today's updater holds its lock"


def test_the_next_heartbeat_installs_the_new_updater_and_keeps_todays(old, server):
    _installed(old)
    for name in UPDATER:
        assert old.marked(name) == NEW_VERSION, name
    trusted = json.loads((old.agent / "trusted_keys.json").read_text())
    assert [key["key_id"] for key in trusted["keys"]] == [key["key_id"] for key in keys_doc()["keys"]]
    assert not (old.agent / "agent-trusted-keys.json").exists(), "merged, as a fresh install does, not kept"
    (copy,) = old.copies()
    assert (copy / "apply_update.sh").read_bytes() == (TODAYS / "apply_update.sh").read_bytes()
    assert (copy / "heartbeat.sh").read_bytes() == (TODAYS / "heartbeat.sh").read_bytes()
    assert (copy / "agent_version.txt").read_text().strip() == OLD_VERSION
    marker = json.loads((old.agent / "bootstrap.json").read_text())
    assert marker["version"] == NEW_VERSION and marker["from"] == OLD_VERSION and marker["backup"] == str(copy)
    assert not (old.agent / "_bootstrap_stage").exists() and not (old.agent / "update.lock").exists()
    assert old.log_entries("heartbeat")[-1]["http_status"] == 200, "the heartbeat itself still ran"


def test_a_heartbeat_never_installs_while_an_updater_holds_the_lock(old, server):
    _todays_update(old)
    (old.agent / "update.lock").write_text(json.dumps({"pid": 1, "started_at": int(datetime.now(timezone.utc).timestamp())}))
    old.heartbeat()
    assert old.todays_updater() and not (old.agent / "bootstrap.json").exists()
    (old.agent / "update.lock").unlink()
    old.heartbeat()
    assert old.log_entries("bootstrap_installed")


def test_when_todays_updater_rolls_the_bootstrap_back_nothing_is_installed(old, server):
    server.heartbeat_statuses = [500]          # today's smoke test fails: it copies the old five back
    old.offer_old_path()
    old.run()
    assert old.log_entries("update_rolled_back") and old.version() == OLD_VERSION
    for _ in range(2):
        old.heartbeat()                        # today's heartbeat again: it knows nothing of the stage
    assert old.todays_updater() and not (old.agent / "bootstrap.json").exists() and not old.copies()
    assert all((old.agent / name).exists() is False for name in UPDATER[1:])


def test_without_todays_backup_nothing_is_installed(old, server):
    _todays_update(old)
    for backup in old.agent.glob("_backup_*"):
        shutil.rmtree(backup)
    old.heartbeat()
    assert old.todays_updater() and old.log_entries("bootstrap_install_failed")[0]["reason"] == "no_backup"
    old.heartbeat()
    assert len(old.log_entries("bootstrap_install_failed")) == 1, "tried again only a day later"


# ── the self-check (adopt) ───────────────────────────────────────────────────

def test_the_new_updater_adopts_the_bootstrap_into_probation(old, server):
    _adopted(old, server)
    assert server.statuses == ["switched"]
    assert server.reports[0]["last_update"] | {"at": None} == {
        "status": "switched", "release": BOOTSTRAP, "from": OLD_VERSION, "to": NEW_VERSION, "reason": None,
        "at": None}
    assert server.checks[0]["current_version"] == NEW_VERSION and "release" not in server.checks[0]
    assert not (old.agent / "bootstrap.json").exists() and len(old.copies()) == 1
    assert old.state()["probation"]["restore"] == str(old.copies()[0])


def test_adopt_runs_with_automatic_updates_off(old, server):
    _installed(old)
    _answer_with_current(server, auto_update_enabled=False)
    old.run()
    assert old.state()["release"] == BOOTSTRAP and server.statuses == ["switched"]


def test_a_current_of_another_version_is_left_alone(old, server):
    _installed(old)
    _answer_with_current(server)
    server.answer["current"]["version"] = "2.2.9"
    old.run()
    assert old.state().get("release") is None and server.reports == [] and old.copies()


def test_a_newer_release_waits_while_the_bootstrap_is_in_probation(old, server):
    _adopted(old, server)
    newer = make_zip(release_files("2.4.0", **{"agent-trusted-keys__json": json.dumps(keys_doc())}))
    server.set_release(newer, release_doc(newer, version="2.4.0", build=3))
    server.answer = {}
    old.run()
    assert old.version() == NEW_VERSION and old.state()["release"] == BOOTSTRAP and server.statuses == ["switched"]


@pytest.mark.parametrize("spoil", ["changed_file", "bad_signature"])
def test_a_failed_self_check_puts_todays_updater_back(old, server, spoil):
    _installed(old)
    if spoil == "changed_file":
        (old.agent / "scan.sh").write_text((old.agent / "scan.sh").read_text() + "\n# changed\n")
    else:
        server.signature = sign(server.release_json, OTHER_KEY)
    _answer_with_current(server)
    done = old.run()
    assert old.todays_updater() and old.version() == OLD_VERSION
    assert (old.agent / "heartbeat.sh").read_bytes() == (TODAYS / "heartbeat.sh").read_bytes()
    assert server.statuses == ["rolled_back"] and server.reasons == ["bootstrap:selfcheck"]
    assert server.reports[0]["last_update"]["from"] == NEW_VERSION
    assert server.reports[0]["last_update"]["to"] == OLD_VERSION
    assert not old.copies() and not (old.agent / "bootstrap.json").exists()
    detail = old.log_entries("update_rolled_back")[-1]["detail"]
    assert detail.startswith("bootstrap_unverified:scan.sh" if spoil == "changed_file" else "signature_invalid")
    assert done.returncode == 0


def test_after_a_failed_self_check_the_run_takes_no_offer(old, server):
    """Today's updater is back: the run that put it back ends there, whatever the server offers."""
    _installed(old)
    (old.agent / "scan.sh").write_text((old.agent / "scan.sh").read_text() + "\n# changed\n")
    _answer_with_current(server, update_available=True)
    before = len(server.downloads)
    old.run()
    assert old.todays_updater() and server.statuses == ["rolled_back"]
    assert server.downloads[before:] == ["release.json", "release.json.sig", "bundle-unix.zip"], "adopt's alone"


def test_a_download_failure_is_reported_once_and_tried_again(old, server):
    _installed(old)
    _answer_with_current(server)
    server.answer["current"]["download_url"] = f"{server.base}/gone/bundle-unix.zip?{LINK_SECRET}"
    old.run()
    old.run()
    assert server.statuses == ["failed"] and server.reasons == ["download_failed"]
    assert (old.agent / "bootstrap.json").exists() and old.copies()
    _answer_with_current(server)
    old.run()
    assert old.state()["release"] == BOOTSTRAP and server.statuses == ["failed", "switched"]


def test_a_fresh_install_that_does_not_match_is_reported_once(old, server):
    """No pre-bootstrap copy (a fresh install): nothing is put back; the mismatch is reported once."""
    _installed(old)
    (old.agent / "bootstrap.json").unlink()
    (old.agent / "diagnose.sh").write_text("#!/usr/bin/env bash\necho changed\n")
    _answer_with_current(server)
    before = len(server.downloads)
    old.run()
    old.run()
    assert not old.todays_updater() and server.statuses == ["failed"]
    assert server.reasons[0] == "bootstrap_unverified:diagnose.sh"
    assert server.downloads[before:].count("bundle-unix.zip") == 1, "a release adopt refused isn't fetched again"
    assert json.loads((old.agent / "adopt.json").read_text())["skip"] == BOOTSTRAP


# ── probation (T-62) ─────────────────────────────────────────────────────────

def test_t62_a_failed_probation_puts_todays_updater_and_scripts_back(old, server):
    _adopted(old, server)
    server.answer = {"update_available": False}
    _append_log(old, *_heartbeats(datetime.now(timezone.utc) + timedelta(seconds=5), 12, "500"))
    old.run()
    assert _all_todays(old)
    assert server.statuses == ["switched", "rolled_back"]
    assert server.reasons[1] == "bootstrap:health:heartbeat_refused"
    assert BOOTSTRAP in old.state()["blocked_releases"] and not old.copies()
    old.offer_old_path()       # the Hub stops offering it (D5); today's updater would take only what it is given
    assert old.todays_updater()


def test_a_passed_probation_deletes_the_pre_bootstrap_copy(old, server):
    _adopted(old, server)
    server.answer = {"update_available": False}
    state_file = old.agent / "update-state.json"
    state = json.loads(state_file.read_text())
    since = datetime.now(timezone.utc) - timedelta(hours=25)
    state["probation"]["since"] = _iso(since)
    state_file.write_text(json.dumps(state))
    _append_log(old, *_heartbeats(since + timedelta(minutes=5), 12, "200"),
                f'{{"ts":"{_iso(since + timedelta(minutes=40))}","type":"scan","http_status":200}}')
    old.run()
    assert old.state().get("probation") is None and old.state()["known_good"]["release"] == BOOTSTRAP
    assert not old.copies() and old.log_entries("bootstrap_known_good")
    assert not old.todays_updater() and old.version() == NEW_VERSION


# ── secrets ──────────────────────────────────────────────────────────────────

def test_the_new_updater_never_shows_a_link_or_the_token(old, server):
    _installed(old)
    old.argv_log.write_text("")
    _answer_with_current(server)
    done = old.run()
    for text in (done.stdout, done.stderr, old.log(), old.curl_argv()):
        assert LINK_SECRET not in text and TOKEN not in text
    heartbeat = old.heartbeat()
    assert LINK_SECRET not in heartbeat.stdout + heartbeat.stderr
