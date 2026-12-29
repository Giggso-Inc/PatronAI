# =============================================================
# FILE: tests/unit/test_patronai_update_helper.py
# VERSION: 1.0.0
# UPDATED: 2026-12-28
# OWNER: Giggso Inc
# PURPOSE: agent/install/patronai_update.py, PatronAI's own updater steps
#          (auto-update Phase 7 slice 5, Odoo task 20138): get, offer,
#          check-bundle, smoke-scan, health (probation's verdict from
#          agent.log), the report queue and prune; that it never raises and
#          stays stdlib-only on Python 3.8; the module copies against their
#          pins (and raven-enterprise's, when that clone sits beside); the
#          bundle's file lists and the build-only command.
# =============================================================
from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / "agent" / "install"
HELPER = INSTALL / "patronai_update.py"
sys.path.insert(0, str(REPO / "scripts"))

import build_agent_update_bundle as bundle_builder  # noqa: E402 — must follow the sys.path setup above

_spec = importlib.util.spec_from_file_location("patronai_update", HELPER)
pu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pu)

SINCE = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
LINK = "https://bucket.example/r/patronai-2.3.0-b2/release.json?X-Amz-Signature=abc"


def _cli(*args: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HELPER), *args], input=stdin, capture_output=True, text=True,
                          timeout=60, check=False)


def _one(*args: str, stdin: str = "") -> dict:
    done = _cli(*args, stdin=stdin)
    assert done.returncode == 0 and done.stderr == ""
    lines = done.stdout.splitlines()
    assert len(lines) == 1, done.stdout
    return json.loads(lines[0])


# ── get ──────────────────────────────────────────────────────────────────────

def test_get_prints_one_line_per_path():
    doc = {"a": {"b": True, "c": [1, {"d": "x  y\nz"}]}, "n": None, "f": False, "o": {"k": 1}}
    done = _cli("get", "a.b", "a.c.1.d", "n", "missing.path", "f", "o", "a.c.9", stdin=json.dumps(doc))
    assert done.stdout.split("\n")[:-1] == ["1", "x y z", "", "", "0", '{"k":1}', ""]


@pytest.mark.parametrize("argv", [["get", "--marked", "a", "n", "x"], ["get", "a", "n", "x", "--marked"]])
def test_get_marked_lines_are_never_empty(argv):
    """apply_update.ps1 reads these: a marked line can't vanish on the way back to PowerShell."""
    assert _cli(*argv, stdin='{"a": "v", "n": null}').stdout.splitlines() == ["|v", "|", "|"]


def test_get_reads_bad_json_as_nothing():
    assert _cli("get", "a", "b", stdin="{not json").stdout == "\n\n"
    assert _cli("get", "a", stdin="").stdout == "\n"


# ── offer ────────────────────────────────────────────────────────────────────

def _answer(**changes) -> dict:
    answer = {"api": 1, "relay": "ok", "update_available": True, "auto_update_enabled": True, "halt": False,
              "release": "patronai-2.3.0-b2", "build": 2, "latest_version": "2.3.0",
              "release_json_url": LINK, "release_json_sig_url": LINK + "s", "download_url": LINK + "z",
              "window": {"start": "01:00", "end": "05:00", "tz": "UTC"}, "deadline": "2027-01-05T00:00:00Z",
              "past_deadline": False}
    answer.update(changes)
    return answer


def test_offer_acts_on_a_signed_offer():
    plan = pu.offer(json.dumps(_answer()))
    assert plan["act"] is True and plan["why"] == "offer"
    assert (plan["release"], plan["version"], plan["build"]) == ("patronai-2.3.0-b2", "2.3.0", 2)
    assert plan["download_url"] == LINK + "z" and plan["window"]["start"] == "01:00"
    assert plan["deadline"] == "2027-01-05T00:00:00Z" and plan["past_deadline"] is False


@pytest.mark.parametrize("changes,why", [
    ({"api": None}, "old_server"), ({"api": True}, "old_server"), ({"api": 2}, "old_server"),
    ({"relay": "hub_unreachable"}, "relay:hub_unreachable"), ({"relay": "Bad Word!"}, "relay:unknown"),
    ({"relay": None}, "relay:unknown"),
    ({"update_available": False}, "no_update"), ({"update_available": "yes"}, "no_update"),
    ({"auto_update_enabled": False}, "auto_update_off"), ({"auto_update_enabled": 1}, "auto_update_off"),
    ({"halt": True}, "halted"),
    ({"release": "cowork-2.3.0-b2"}, "bad_offer"), ({"release": "patronai-"}, "bad_offer"),
    ({"release": "patronai-a" + "b" * 55}, "bad_offer"), ({"latest_version": "2.3"}, "bad_offer"),
    ({"build": 0}, "bad_offer"), ({"build": True}, "bad_offer"), ({"build": "2"}, "bad_offer"),
    ({"download_url": None}, "no_links"), ({"release_json_url": "ftp://x/y"}, "no_links"),
    ({"release_json_sig_url": LINK + '"; rm -rf /'}, "no_links"), ({"download_url": LINK + " x"}, "no_links"),
    ({"download_url": LINK + '"x'}, "no_links"), ({"release_json_url": LINK + "'x"}, "no_links"),
    ({"release_json_url": LINK + "<x"}, "no_links"),
    ({"download_url": LINK + "\\"}, "no_links"),
])
def test_offer_says_no(changes, why):
    plan = pu.offer(json.dumps(_answer(**changes)))
    assert plan["act"] is False and plan["why"] == why


def test_offer_keeps_the_plan_without_an_offer():
    plan = pu.offer(json.dumps(_answer(update_available=False, past_deadline=True)))
    assert plan["past_deadline"] is True and plan["window"]["end"] == "05:00"
    assert "download_url" not in plan


@pytest.mark.parametrize("text", ["", "[]", "not json", json.dumps(_answer()) + " " * pu.MAX_ANSWER])
def test_offer_unreadable(text):
    assert pu.offer(text) == {"ok": True, "act": False, "why": "unreadable"}


def test_offer_bad_window_types_are_dropped():
    plan = pu.offer(json.dumps(_answer(window="01:00-05:00", deadline=5)))
    assert plan["act"] is True and plan["window"] is None and plan["deadline"] is None


# ── check-bundle ─────────────────────────────────────────────────────────────

def _bundle(folder: Path, os_name: str = "unix") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name in pu.SWITCHED[os_name]:
        (folder / name).write_text("x = 1\n" if name.endswith(".py") else "echo hi\n")
    (folder / pu.KEYS_FILE).write_text('{"version": 1, "keys": []}')
    return folder


@pytest.mark.parametrize("os_name", ["unix", "windows"])
def test_check_bundle_names_the_files_to_switch(tmp_path, os_name):
    result = pu.check_bundle(_bundle(tmp_path / "b", os_name), os_name)
    assert result["ok"] is True and result["files"].split() == list(pu.SWITCHED[os_name])
    assert pu.KEYS_FILE not in result["files"].split()


def test_switched_lists_differ_only_by_script_kind():
    assert [n for n in pu.SWITCHED["unix"] if n.endswith(".sh")] == \
        [n.replace(".ps1", ".sh") for n in pu.SWITCHED["windows"] if n.endswith(".ps1")]
    assert [n for n in pu.SWITCHED["unix"] if n.endswith(".py")] == list(pu.UPDATER_FILES)


@pytest.mark.parametrize("name", ["raven_ed25519.py", "apply_update.sh", "agent-trusted-keys.json"])
def test_check_bundle_incomplete(tmp_path, name):
    folder = _bundle(tmp_path / "b")
    (folder / name).unlink()
    assert pu.check_bundle(folder, "unix") == {"ok": False, "reason": "bundle_incomplete", "detail": name}


def test_check_bundle_refuses_a_folder_or_link_in_a_files_place(tmp_path):
    folder = _bundle(tmp_path / "b")
    (folder / "scan.sh").unlink()
    (folder / "scan.sh").mkdir()
    assert pu.check_bundle(folder, "unix")["reason"] == "bundle_incomplete"
    (folder / "scan.sh").rmdir()
    (tmp_path / "elsewhere.sh").write_text("echo\n")
    (folder / "scan.sh").symlink_to(tmp_path / "elsewhere.sh")
    assert pu.check_bundle(folder, "unix")["detail"] == "scan.sh"


@pytest.mark.parametrize("name,content", [
    ("patronai_update.py", "def broken(:\n"), ("product_update_core.py", "\x00"), ("raven_ed25519.py", "  x = 1\n"),
    ("agent-trusted-keys.json", "[1, 2]"), ("agent-trusted-keys.json", "{not json"),
])
def test_check_bundle_syntax(tmp_path, name, content):
    folder = _bundle(tmp_path / "b")
    (folder / name).write_text(content)
    assert pu.check_bundle(folder, "unix") == {"ok": False, "reason": "syntax_check_failed", "detail": name}


def test_check_bundle_unknown_os(tmp_path):
    assert pu.check_bundle(_bundle(tmp_path / "b"), "beos") == {"ok": False, "reason": "bad_arguments"}


# ── smoke-scan ───────────────────────────────────────────────────────────────

def _rendered(name: str) -> str:
    with zipfile.ZipFile(io.BytesIO(bundle_builder._build_zip([name]))) as zf:
        return zf.read(name).decode("utf-8")


@pytest.mark.parametrize("name", ["scan.sh", "scan.ps1"])
def test_smoke_scan_passes_the_real_rendered_scan(tmp_path, name):
    path = tmp_path / name
    path.write_text(_rendered(name), encoding="utf-8")
    assert pu.smoke_scan(path) == {"ok": True, "reason": None}


def test_smoke_scan_reads_a_bom_and_crlf_ps1(tmp_path):
    path = tmp_path / "scan.ps1"
    path.write_bytes(b"\xef\xbb\xbf" + _rendered("scan.ps1").replace("\n", "\r\n").encode())
    assert pu.smoke_scan(path)["ok"] is True


@pytest.mark.parametrize("name,text,reason", [
    ("scan.sh", "python3 << 'PYEOF'\n{{INLINE_SCAN_PYTHON}}\nPYEOF\n", "placeholder_left"),
    ("scan.ps1", "@'\n{{ INLINE_SCAN_PYTHON }}\n'@\n", "placeholder_left"),
    ("scan.sh", "python3 - <<EOF\nprint(1)\nEOF\n", "embedded_python_not_found"),
    ("scan.sh", "  python3 << 'PYEOF'\nprint(1)\nPYEOF\n", "embedded_python_not_found"),
    ("scan.ps1", "$x = 'no here-string'\n", "embedded_python_not_found"),
    ("scan.sh", "python3 << 'PYEOF'\ndef x(:\nPYEOF\n", "embedded_python_invalid"),
    ("scan.sh", "python3 << 'PYEOF'\n   \nPYEOF\n", "embedded_python_invalid"),
    ("scan.ps1", "@'\nimport (\n'@\n", "embedded_python_invalid"),
])
def test_smoke_scan_probes(tmp_path, name, text, reason):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    assert pu.smoke_scan(path) == {"ok": False, "reason": reason}


def test_smoke_scan_missing_or_unreadable(tmp_path):
    assert pu.smoke_scan(tmp_path / "scan.sh")["reason"] == "scan_script_missing"
    (tmp_path / "scan.sh").mkdir()
    assert pu.smoke_scan(tmp_path / "scan.sh")["reason"] == "scan_script_missing"
    bad = tmp_path / "bad.sh"
    bad.write_bytes(b"\xff\xfe python3 << 'PYEOF'\n")
    assert pu.smoke_scan(bad)["reason"] == "scan_script_missing"


# ── health ───────────────────────────────────────────────────────────────────

def _hb(minutes: float, status: str = "200", base: datetime = SINCE) -> str:
    stamp = (base + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f'{{"ts":"{stamp}","type":"heartbeat","http_status":{status}}}'


def _scan(minutes: float, kind: str = "scan") -> str:
    stamp = (SINCE + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f'{{"ts":"{stamp}","type":"{kind}","http_status":200}}'


def _health(tmp_path: Path, lines: list[str], since: datetime = SINCE) -> dict:
    log = tmp_path / "agent.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return pu.health(log, since)


def test_health_refused_after_twelve_answered_refusals(tmp_path):
    result = _health(tmp_path, [_hb(i * 5, "500") for i in range(12)])
    assert result == {"ok": True, "healthy": False, "signal": "heartbeat_refused", "heartbeats": 12, "scans": 0}


@pytest.mark.parametrize("lines", [
    [_hb(i * 5, "500") for i in range(11)],                                        # under an hour
    [_hb(i * 5, "500") for i in range(12)] + [_hb(61, "204")],                     # answered again
    [_hb(i * 5, "500" if i != 6 else "299") for i in range(12)],                   # one 2xx among them
    [_hb(i * 5, "000") for i in range(40)],                                        # no network (not JSON)
    [_hb(i * 5, "0") for i in range(40)],                                          # no network (Windows)
    [_hb(i * 5, "500") for i in range(6)] + [_hb(30 + i, "000") for i in range(20)]
    + [_hb(60 + i * 5, "500") for i in range(5)],                                  # 11 answered refusals
    [_hb(-60 - i, "500") for i in range(30)],                                      # before the switch
    [],                                                                            # asleep: nothing
])
def test_health_without_evidence_is_healthy(tmp_path, lines):
    assert _health(tmp_path, lines)["healthy"] is True


def test_health_takes_the_newest_twelve_by_time_not_by_line(tmp_path):
    lines = [_hb(100 + i * 5, "500") for i in range(12)] + [_hb(50, "200")]   # the 200 is older
    assert _health(tmp_path, lines)["signal"] == "heartbeat_refused"


def test_health_missing_heartbeats_with_scans_going_on(tmp_path):
    lines = [_hb(1)] + [_scan(10 + 30 * i) for i in range(3)]
    result = _health(tmp_path, lines)
    assert result["signal"] == "heartbeat_missing" and result["scans"] == 3 and result["heartbeats"] == 1


@pytest.mark.parametrize("lines", [
    [_scan(10 + 30 * i) for i in range(2)],                         # two scans: not yet
    [_scan(10 + 30 * i) for i in range(3)] + [_hb(11)],             # a heartbeat after the first scan
    [_scan(10 + 30 * i) for i in range(3)] + [_hb(95, "000")],      # even one with no network
    [_scan(10 + 30 * i, "scan_error") for i in range(5)],           # scan errors aren't scans
    [_scan(10 + 30 * i, "scan_upload") for i in range(5)],          # nothing writes this
])
def test_health_heartbeat_not_missing(tmp_path, lines):
    assert _health(tmp_path, lines)["healthy"] is True


def test_health_reads_offsets_and_stamps_without_a_zone(tmp_path):
    local = (SINCE + timedelta(hours=5, minutes=10)).strftime("%Y-%m-%dT%H:%M:%S") + "+05:00"
    bare = (SINCE + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%S")
    lines = [f'{{"ts":"{local}","type":"heartbeat","http_status":500}}'] * 6 \
        + [f'{{"ts":"{bare}","type":"heartbeat","http_status":500}}'] * 6
    assert _health(tmp_path, lines)["signal"] == "heartbeat_refused"
    early = (SINCE - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S") + "+00:00"
    assert _health(tmp_path, [f'{{"ts":"{early}","type":"heartbeat","http_status":500}}'] * 12)["healthy"]


def test_health_skips_lines_it_cannot_read(tmp_path):
    lines = ["garbage", '{"type":"heartbeat","http_status":500}', '{"ts":"yesterday","type":"heartbeat"}',
             '{"ts":"2026-12-01T13:00:00Z","http_status":500}', "[1,2]", '{"ts":5,"type":"heartbeat"}']
    assert _health(tmp_path, lines) == {"ok": True, "healthy": True, "signal": None, "heartbeats": 0, "scans": 0}


def test_health_reads_only_the_logs_tail(tmp_path, monkeypatch):
    monkeypatch.setattr(pu, "MAX_LOG_BYTES", 2000)
    refusals = [_hb(i * 5, "500") for i in range(12)]
    filler = ['{"type":"noise","pad":"' + "x" * 3000 + '"}']
    assert _health(tmp_path, refusals + filler)["healthy"] is True
    assert _health(tmp_path, filler + refusals)["signal"] == "heartbeat_refused"


def test_health_without_a_log(tmp_path):
    assert pu.health(tmp_path / "none.log", SINCE)["healthy"] is True


def test_health_cli_needs_a_since(tmp_path):
    assert _one("health", "--log", str(tmp_path / "a.log"))["reason"] == "bad_arguments"
    assert _one("health", "--log", str(tmp_path / "a.log"), "--since", "soon")["healthy"] is True
    assert _one("health", "--log", str(tmp_path / "a.log"), "--since", "2026-12-01T12:00:00Z")["ok"] is True


# ── reports ──────────────────────────────────────────────────────────────────

def _last(status: str = "failed", release: str = "patronai-2.3.0-b2", reason: str = "signature_invalid") -> str:
    return json.dumps({"status": status, "release": release, "from": "2.2.4", "to": "2.3.0",
                       "at": "2026-12-01T12:00:00Z", "reason": reason})


def test_reports_queue_next_and_drop(tmp_path):
    queued = _one("queue-report", "--state-dir", str(tmp_path), "--device-id", "d1", stdin=_last("switched"))
    assert queued == {"ok": True, "queued": True, "pending": 1}
    first = _one("next-report", "--state-dir", str(tmp_path))
    assert first["body"]["api"] == 1 and first["body"]["device_id"] == "d1"
    assert first["body"]["last_update"]["status"] == "switched" and len(first["id"]) == 32
    assert _one("drop-report", "--state-dir", str(tmp_path), "--id", first["id"]) == {"ok": True, "pending": 0}
    assert _one("next-report", "--state-dir", str(tmp_path)) == {"ok": True, "id": None, "body": None,
                                                                 "pending": 0}


def test_reports_keep_the_newest_twenty(tmp_path):
    for i in range(25):
        pu.queue_report(tmp_path, "d1", _last("switched", reason=f"r{i}"), once=False)
    doc = json.loads((tmp_path / pu.REPORTS_FILE).read_text())
    assert [e["body"]["last_update"]["reason"] for e in doc["pending"]] == [f"r{i}" for i in range(5, 25)]


def test_reports_once_skips_a_repeated_refusal(tmp_path):
    assert pu.queue_report(tmp_path, "d1", _last(), once=True)["queued"] is True
    assert pu.queue_report(tmp_path, "d1", _last(), once=True) == {"ok": True, "queued": False,
                                                                   "why": "already_reported"}
    assert pu.queue_report(tmp_path, "d1", _last(reason="below_min_from"), once=True)["queued"] is True
    assert pu.queue_report(tmp_path, "d1", _last(release="patronai-2.3.1-b3"), once=True)["queued"] is True
    assert pu.queue_report(tmp_path, "d1", _last(), once=False)["queued"] is True, "without once: always"
    assert pu.queue_report(tmp_path, "d1", _last("rolled_back"), once=True)["queued"] is True
    assert pu.next_report(tmp_path)["pending"] == 5


@pytest.mark.parametrize("text,device", [(_last("installed"), "d1"), ("{bad", "d1"), ("[]", "d1"),
                                         (_last(), "")])
def test_reports_refuse_bad_input(tmp_path, text, device):
    assert pu.queue_report(tmp_path, device, text, once=False) == {"ok": False, "reason": "bad_arguments",
                                                                   "queued": False}


def test_reports_survive_a_corrupt_file(tmp_path):
    (tmp_path / pu.REPORTS_FILE).write_text('{"pending": [1, {"id": 5}, {"id": "x"}], "refused": 3}')
    assert pu.next_report(tmp_path)["pending"] == 0
    assert pu.queue_report(tmp_path, "d1", _last(), once=True)["queued"] is True
    (tmp_path / pu.REPORTS_FILE).write_text("not json")
    assert pu.next_report(tmp_path)["id"] is None


@pytest.mark.parametrize("report_id", ["", "XYZ", "0" * 31, "g" * 32, "../" + "0" * 29])
def test_drop_report_needs_an_id(tmp_path, report_id):
    assert pu.drop_report(tmp_path, report_id) == {"ok": False, "reason": "bad_arguments"}


def test_reports_need_a_state_dir():
    assert _one("next-report") == {"ok": False, "reason": "bad_arguments"}


# ── prune ────────────────────────────────────────────────────────────────────

def _backups(parent: Path, count: int) -> list[Path]:
    made = []
    for i in range(count):
        folder = parent / f"_backup_2.2.{i}_{i}"
        folder.mkdir()
        (folder / "heartbeat.sh").write_text("x")
        os.utime(folder, (1_000_000 + i * 100, 1_000_000 + i * 100))
        made.append(folder)
    return made


def test_prune_keeps_the_newest_and_the_protected(tmp_path):
    made = _backups(tmp_path, 6)
    (tmp_path / "_backup_file").write_text("not a folder")
    (tmp_path / "other").mkdir()
    result = pu.prune(tmp_path, "_backup_", 3, [str(made[0])])
    assert result == {"ok": True, "removed": 2}
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(
        [made[0].name, made[3].name, made[4].name, made[5].name, "_backup_file", "other"])


def test_prune_never_follows_a_link(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("x")
    parent = tmp_path / "agent"
    parent.mkdir()
    _backups(parent, 3)
    (parent / "_backup_zlink").symlink_to(outside, target_is_directory=True)
    assert pu.prune(parent, "_backup_", 1, [])["removed"] == 2
    assert (outside / "keep.txt").exists() and (parent / "_backup_zlink").is_symlink()


@pytest.mark.parametrize("prefix,keep", [("", 3), ("a/b", 3), ("_backup_", 0)])
def test_prune_bad_arguments(tmp_path, prefix, keep):
    assert pu.prune(tmp_path, prefix, keep, [])["reason"] == "bad_arguments"


def test_prune_unreadable_parent(tmp_path):
    assert pu.prune(tmp_path / "missing", "_backup_", 3, [])["reason"] == "unreadable"


def test_prune_cli(tmp_path):
    _backups(tmp_path, 5)
    assert _one("prune", "--parent", str(tmp_path), "--prefix", "_backup_", "--keep", "3") == {"ok": True,
                                                                                               "removed": 2}
    assert _one("prune", "--parent", str(tmp_path))["reason"] == "bad_arguments"


# ── never raises; stdlib only ────────────────────────────────────────────────

@pytest.mark.parametrize("argv", [
    [], ["nope"], ["offer", "--keep", "many"], ["check-bundle"], ["smoke-scan"], ["drop-report"],
    ["check-bundle", "--dir", "/nonexistent", "--os", "unix"], ["queue-report", "--state-dir", "/dev/null/x",
                                                                "--device-id", "d"],
])
def test_cli_always_prints_one_json_line(argv):
    result = _one(*argv, stdin=_last())
    assert isinstance(result, dict) and "ok" in result


def test_cli_catches_anything(monkeypatch, capsys):
    monkeypatch.setattr(pu, "run", lambda argv: 1 / 0)
    assert pu.main(["offer"]) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": False, "reason": "internal_error"}


def test_stdlib_only_and_python_38():
    source = HELPER.read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 8))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    # subprocess: bootstrap-install checks that the installed module and helper answer (Phase 8 slice 6).
    assert imported <= {"__future__", "argparse", "json", "os", "re", "shutil", "subprocess", "sys", "tempfile",
                        "uuid", "datetime", "pathlib", "typing"}


def test_nothing_prints_a_link():
    plan = pu.offer(json.dumps(_answer()))
    assert LINK in json.dumps(plan), "the offer carries the links to the script only"
    source = HELPER.read_text(encoding="utf-8")
    assert "print(" not in source and "sys.stderr" not in source


# ── the module copies and the bundle ─────────────────────────────────────────

def test_copies_match_their_pins():
    pins = json.loads((INSTALL / "PINS.json").read_text())
    text = json.dumps(pins)
    for name in ("product_update_core.py", "raven_ed25519.py"):
        digest = hashlib.sha256((INSTALL / name).read_bytes()).hexdigest()
        assert digest in text, name


def test_copies_match_raven_enterprise_when_beside():
    product = REPO.parents[1] / "raven-enterprise" / "agent" / "product"
    if not product.is_dir():
        pytest.skip("raven-enterprise isn't cloned beside PatronAI")
    for name in ("product_update_core.py", "raven_ed25519.py", "PINS.json"):
        assert (INSTALL / name).read_bytes() == (product / name).read_bytes(), name


def test_trusted_key_file_parses():
    doc = json.loads((INSTALL / "agent-trusted-keys.json").read_text())
    assert doc["version"] == 1 and isinstance(doc["keys"], list)
    for key in doc["keys"]:
        assert len(base64.b64decode(key["public_key"])) == 32


@pytest.mark.parametrize("os_name,files", [("unix", bundle_builder.UNIX_FILES),
                                           ("windows", bundle_builder.WINDOWS_FILES)])
def test_bundle_lists_match_the_helper(os_name, files):
    assert sorted(files) == sorted([*pu.SWITCHED[os_name], pu.KEYS_FILE])
    assert len(set(files)) == len(files)


def test_build_only_command_writes_both_bundles_in_signed_mode(tmp_path):
    env = {**os.environ, bundle_builder.SIGNED_MODE_ENV: "signed", "MARAUDER_SCAN_BUCKET": "",
           "OBJECT_BUCKET": ""}
    repo = tmp_path / "repo"   # a copy with a release key: the shipped file has none until the key ceremony
    for folder in ("scripts", "agent"):
        shutil.copytree(REPO / folder, repo / folder, ignore=shutil.ignore_patterns("__pycache__"))
    key = {"key_id": "patronai-test-1", "algorithm": "Ed25519", "status": "active",
           "public_key": base64.b64encode(bytes(32)).decode()}
    (repo / "agent" / "install" / pu.KEYS_FILE).write_text(json.dumps({"version": 1, "keys": [key]}))
    done = subprocess.run([sys.executable, str(repo / "scripts" / "build_agent_update_bundle.py"),
                           "--out-dir", str(tmp_path / "out")], env=env, capture_output=True, text=True,
                          timeout=120, check=False)
    assert done.returncode == 0, done.stderr
    printed = [line.split() for line in done.stdout.splitlines()]
    assert [row[0] for row in printed] == ["bundle-unix.zip", "bundle-windows.zip"]
    for name, size, digest in printed:
        data = (tmp_path / "out" / name).read_bytes()
        assert int(size) == len(data) and digest == hashlib.sha256(data).hexdigest()
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            expected = bundle_builder.BUNDLES[name]
            assert sorted(zf.namelist()) == sorted(expected)


def test_build_only_command_refuses_other_arguments():
    done = subprocess.run([sys.executable, str(REPO / "scripts" / "build_agent_update_bundle.py"), "--publish"],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 2 and "usage" in done.stderr


# ── the bootstrap (auto-update Phase 8, slice 6) ─────────────────────────────
# Every path handed to a copy or a delete below is inside the test's own tmp_path.

TODAYS = REPO / "tests" / "fixtures" / "todays_agent"
OLD, NEW = "2.2.4", "2.3.0"
NOW = datetime(2027, 1, 20, 21, 0, tzinfo=timezone.utc)
SHIPPED_KEYS = {"version": 1, "keys": [{"key_id": "giggso-release-1", "algorithm": "Ed25519", "status": "active",
                                        "public_key": base64.b64encode(b"g" * 32).decode()}]}


def _tree(os_name: str) -> dict[str, bytes]:
    names = bundle_builder.UNIX_FILES if os_name == "unix" else bundle_builder.WINDOWS_FILES
    with zipfile.ZipFile(io.BytesIO(bundle_builder._build_zip(names))) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def _bootstrapping(tmp_path: Path, os_name: str = "unix") -> tuple[Path, Path]:
    """~/.patronai as today's updater leaves it just after installing the bootstrap's five scripts (with its backup
    of the old ones), and today's unzipped bundle."""
    agent = tmp_path / "home" / ".patronai"
    agent.mkdir(parents=True)
    updater = pu.UPDATER_SCRIPT[os_name]
    tree = _tree(os_name)
    backup = agent / f"_backup_{OLD}_1700000000"
    backup.mkdir()
    for name in pu.TODAYS_FIVE[os_name]:
        (backup / name).write_text(f"old {name}\n")
        (agent / name).write_bytes(tree[name])
    (backup / "agent_version.txt").write_text(OLD + "\n")
    (agent / updater).write_bytes((TODAYS / updater).read_bytes())
    (agent / "agent_version.txt").write_text(NEW + "\n")
    bundle = tmp_path / "tmp" / "patronai-update-extract-Ab12Cd"
    bundle.mkdir(parents=True)
    for name, data in tree.items():
        (bundle / name).write_bytes(data)
    (bundle / pu.KEYS_FILE).write_text(json.dumps(SHIPPED_KEYS))   # a release bundle carries Giggso's keys
    return agent, bundle


def _staged(tmp_path: Path, os_name: str = "unix") -> Path:
    agent, bundle = _bootstrapping(tmp_path, os_name)
    assert pu.bootstrap_stage(bundle, agent, os_name)["staged"] is True
    return agent


def test_todays_fixtures_are_todays_files():
    pins = {"apply_update.sh": "c992542006ea743c379c79049dbd1e2b573954d2a6473c21e69a06f73213618d",
            "heartbeat.sh": "8b2bf2289344b9885480c1d15ffda34678fd1033f44b1642a5d2a041b2f5c9cd",
            "apply_update.ps1": "09fafa615f9f66c1a967ab371969da4f250597e828e52f693e35d3b5ce2e39cb",
            "heartbeat.ps1": "2eec7180c5a2b5574feb219a5e4b39b4b65aed2370c518f9f3a571fb35ce5bb6"}
    for name, digest in pins.items():   # git show ea99e25:ghost-ai-scanner/agent/install/<name>
        assert hashlib.sha256((TODAYS / name).read_bytes()).hexdigest() == digest, name
        assert pu.SIGNED_UPDATER_MARK not in (TODAYS / name).read_bytes()[:400]
    for name in pu.UPDATER_SCRIPT.values():
        assert pu.SIGNED_UPDATER_MARK in (INSTALL / name).read_bytes()[:400], name


@pytest.mark.parametrize("os_name", ["unix", "windows"])
def test_stage_copies_the_new_updater_and_changes_nothing_else(tmp_path, os_name):
    agent, bundle = _bootstrapping(tmp_path, os_name)
    before = {p.name: p.read_bytes() for p in agent.iterdir() if p.is_file()}
    assert pu.bootstrap_stage(bundle, agent, os_name) == {"ok": True, "staged": True, "version": NEW}
    stage = agent / pu.STAGE_DIR
    assert sorted(p.name for p in stage.iterdir()) == sorted([*pu._bootstrap_files(os_name), pu.STAGE_FILE])
    for name in pu._bootstrap_files(os_name):
        assert (stage / name).read_bytes() == (bundle / name).read_bytes()
    assert json.loads((stage / pu.STAGE_FILE).read_text())["version"] == NEW
    after = {p.name: p.read_bytes() for p in agent.iterdir() if p.is_file() and p.name != "agent.log"}
    assert after == before
    assert '"type":"bootstrap_staged"' in (agent / "agent.log").read_text()


def test_stage_replaces_an_older_stage(tmp_path):
    agent, bundle = _bootstrapping(tmp_path)
    (agent / pu.STAGE_DIR).mkdir()
    (agent / pu.STAGE_DIR / "leftover.txt").write_text("x")
    assert pu.bootstrap_stage(bundle, agent, "unix")["staged"] is True
    assert not (agent / pu.STAGE_DIR / "leftover.txt").exists()


@pytest.mark.parametrize("change, why", [
    ("signed_updater", "signed_updater"), ("no_updater", "none_updater"), ("other_name", "not_this_bundle"),
    ("other_heartbeat", "not_this_bundle"), ("linked_bundle", "not_this_bundle"), ("missing_file", "bundle_incomplete"),
    ("linked_file", "bundle_incomplete"),
    ("bad_python", "syntax_check_failed"), ("bad_keys", "syntax_check_failed"), ("no_version", "no_version"),
])
def test_stage_takes_only_todays_bundle_for_this_heartbeat(tmp_path, change, why):
    agent, bundle = _bootstrapping(tmp_path)
    if change == "signed_updater":
        (agent / "apply_update.sh").write_bytes((INSTALL / "apply_update.sh").read_bytes())
    elif change == "no_updater":
        (agent / "apply_update.sh").unlink()
    elif change == "other_name":
        bundle = bundle.rename(bundle.with_name("patronai-update-Ab12Cd"))
    elif change == "other_heartbeat":
        (bundle / "heartbeat.sh").write_text("#!/usr/bin/env bash\necho another\n")
    elif change == "linked_bundle":
        link = bundle.with_name("patronai-update-extract-link")
        link.symlink_to(bundle, target_is_directory=True)
        bundle = link
    elif change == "missing_file":
        (bundle / "raven_ed25519.py").unlink()
    elif change == "linked_file":    # a link to a decoy inside this test's own folder: never followed
        decoy = tmp_path / "decoy_ed25519.py"
        decoy.write_bytes((bundle / "raven_ed25519.py").read_bytes())
        (bundle / "raven_ed25519.py").unlink()
        (bundle / "raven_ed25519.py").symlink_to(decoy)
    elif change == "bad_python":
        (bundle / "patronai_update.py").write_text("def broken(:\n")
    elif change == "bad_keys":
        (bundle / "agent-trusted-keys.json").write_text("[1]")
    elif change == "no_version":
        (agent / "agent_version.txt").write_text("unknown\n")
    result = pu.bootstrap_stage(bundle, agent, "unix")
    assert result["staged"] is False and result["why"] == why
    assert not (agent / pu.STAGE_DIR).exists()


@pytest.mark.skipif(not hasattr(os, "getuid") or os.getuid() == 0, reason="needs a folder owned by someone else")
def test_stage_never_takes_a_folder_someone_else_owns(tmp_path, monkeypatch):
    agent, bundle = _bootstrapping(tmp_path)
    monkeypatch.setattr(pu.os, "getuid", lambda: os.getuid() + 1)
    assert pu.bootstrap_stage(bundle, agent, "unix")["why"] == "not_this_bundle"


@pytest.mark.parametrize("os_name", ["unix", "windows"])
def test_install_puts_the_new_updater_in_place_and_keeps_the_old_one(tmp_path, os_name):
    agent = _staged(tmp_path, os_name)
    stage = agent / pu.STAGE_DIR
    staged = {name: (stage / name).read_bytes() for name in (*pu.UPDATER_FILES, pu.UPDATER_SCRIPT[os_name])}
    shipped = {key["key_id"] for key in json.loads((stage / pu.KEYS_FILE).read_text())["keys"]}
    todays = (agent / pu.UPDATER_SCRIPT[os_name]).read_bytes()
    result = pu.bootstrap_install(agent, os_name, NOW)
    copy = agent / f"_pre_bootstrap_{int(NOW.timestamp())}"
    assert result == {"ok": True, "installed": True, "version": NEW, "from": OLD, "backup": str(copy)}
    for name, data in staged.items():
        assert (agent / name).read_bytes() == data, name
    trusted = {key["key_id"] for key in json.loads((agent / "trusted_keys.json").read_text())["keys"]}
    assert shipped and trusted == shipped, "the bundle's keys are merged, as a fresh install does"
    assert not (agent / pu.KEYS_FILE).exists()
    assert sorted(p.name for p in copy.iterdir()) == sorted([*pu.TODAYS_FIVE[os_name], "agent_version.txt",
                                                             pu.UPDATER_SCRIPT[os_name]])
    assert (copy / pu.UPDATER_SCRIPT[os_name]).read_bytes() == todays
    assert (copy / pu.TODAYS_FIVE[os_name][0]).read_text() == f"old {pu.TODAYS_FIVE[os_name][0]}\n"
    assert (copy / "agent_version.txt").read_text().strip() == OLD
    assert json.loads((agent / pu.BOOTSTRAP_FILE).read_text()) == {
        "v": 1, "version": NEW, "from": OLD, "backup": str(copy), "since": "2027-01-20T21:00:00Z"}
    assert not stage.exists() and not (agent / pu.LOCK_NAME).exists()
    assert '"type":"bootstrap_installed"' in (agent / "agent.log").read_text()
    if os_name == "unix":
        assert os.access(agent / "apply_update.sh", os.X_OK)


def test_install_merges_keys_and_never_removes_one(tmp_path):
    agent = _staged(tmp_path)
    own = {"key_id": "machine-own-1", "algorithm": "Ed25519", "status": "active",
           "public_key": base64.b64encode(b"k" * 32).decode()}
    (agent / "trusted_keys.json").write_text(json.dumps({"version": 1, "keys": [own]}))
    assert pu.bootstrap_install(agent, "unix", NOW)["installed"] is True
    trusted = {key["key_id"] for key in json.loads((agent / "trusted_keys.json").read_text())["keys"]}
    assert "machine-own-1" in trusted and len(trusted) > 1


def test_keys_that_will_not_merge_leave_todays_updater(tmp_path):
    agent = _staged(tmp_path)
    todays = (agent / "apply_update.sh").read_bytes()
    (agent / pu.STAGE_DIR / pu.KEYS_FILE).write_text('{"version": 1, "keys": "none"}')
    assert pu.bootstrap_install(agent, "unix", NOW)["why"] == "keys_not_merged"
    assert (agent / "apply_update.sh").read_bytes() == todays and not list(agent.glob("_pre_bootstrap_*"))
    assert json.loads((agent / pu.BOOTSTRAP_FILE).read_text())["failed"] == "keys_not_merged"


def _lock(agent: Path, body: bytes, age_s: float) -> None:
    path = agent / pu.LOCK_NAME
    path.write_bytes(body)
    moment = NOW.timestamp() - age_s
    os.utime(path, (moment, moment))


@pytest.mark.parametrize("body", [
    lambda at: json.dumps({"pid": 7, "started_at": int(at)}).encode(),                  # today's macOS/Linux updater
    lambda at: b"\xef\xbb\xbf" + json.dumps(                                             # today's Windows updater
        {"pid": 7, "started_at": datetime.fromtimestamp(at, timezone(timedelta(hours=5))).strftime(
            "%Y-%m-%dT%H:%M:%S.1234567+05:00")}).encode(),
    lambda at: json.dumps({"pid": 7, "started_at": str(int(at))}).encode(),
    lambda at: b"{half a lock",                                                         # unreadable: its file time
])
def test_install_waits_while_an_updater_runs(tmp_path, body):
    agent = _staged(tmp_path)
    _lock(agent, body(NOW.timestamp() - 600), 600)
    assert pu.bootstrap_install(agent, "unix", NOW) == {"ok": True, "installed": False, "why": "locked"}
    assert (agent / pu.STAGE_DIR).is_dir() and not (agent / pu.BOOTSTRAP_FILE).exists()
    assert pu.SIGNED_UPDATER_MARK not in (agent / "apply_update.sh").read_bytes()[:400]


def test_a_lock_two_hours_old_is_from_a_run_that_died(tmp_path):
    agent = _staged(tmp_path)
    _lock(agent, json.dumps({"pid": 7, "started_at": int(NOW.timestamp()) - 7300}).encode(), 7300)
    assert pu.bootstrap_install(agent, "unix", NOW)["installed"] is True


def test_install_gives_up_the_stage_when_todays_updater_put_the_old_scripts_back(tmp_path):
    agent = _staged(tmp_path)
    (agent / "agent_version.txt").write_text(OLD + "\n")
    assert pu.bootstrap_install(agent, "unix", NOW)["why"] == "version_changed"
    assert not (agent / pu.STAGE_DIR).exists()
    assert pu.SIGNED_UPDATER_MARK not in (agent / "apply_update.sh").read_bytes()[:400]


def test_install_after_the_signed_updater_is_in_place_only_tidies(tmp_path):
    agent = _staged(tmp_path)
    (agent / "apply_update.sh").write_bytes((INSTALL / "apply_update.sh").read_bytes())
    assert pu.bootstrap_install(agent, "unix", NOW)["why"] == "signed_updater"
    assert not (agent / pu.STAGE_DIR).exists() and not (agent / pu.BOOTSTRAP_FILE).exists()


@pytest.mark.parametrize("stage_doc", [None, {"v": 1, "version": NEW, "os": "windows"}, {"v": 1, "version": "x"}])
def test_install_without_a_sound_stage_does_nothing(tmp_path, stage_doc):
    agent = _staged(tmp_path)
    if stage_doc is None:
        (agent / pu.STAGE_DIR / pu.STAGE_FILE).unlink()
    else:
        (agent / pu.STAGE_DIR / pu.STAGE_FILE).write_text(json.dumps(stage_doc))
    assert pu.bootstrap_install(agent, "unix", NOW)["why"] == "no_stage"
    assert pu.SIGNED_UPDATER_MARK not in (agent / "apply_update.sh").read_bytes()[:400]


def test_install_without_todays_backup_installs_nothing_and_tries_again_a_day_later(tmp_path):
    agent = _staged(tmp_path)
    (agent / f"_backup_{OLD}_1700000000" / "heartbeat.sh").unlink()   # not a backup of today's scripts any more
    assert pu.bootstrap_install(agent, "unix", NOW)["why"] == "no_backup"
    assert pu.SIGNED_UPDATER_MARK not in (agent / "apply_update.sh").read_bytes()[:400]
    assert json.loads((agent / pu.BOOTSTRAP_FILE).read_text())["failed"] == "no_backup"
    assert pu.bootstrap_install(agent, "unix", NOW + timedelta(hours=23))["why"] == "retry_later"
    assert pu.bootstrap_install(agent, "unix", NOW + timedelta(hours=25))["why"] == "no_backup"
    assert '"reason":"no_backup"' in (agent / "agent.log").read_text()
    assert not (agent / pu.LOCK_NAME).exists()


def test_install_takes_the_newest_backup_of_another_version(tmp_path):
    agent = _staged(tmp_path)
    for name, version in ((f"_backup_{OLD}_1600000000", "2.1.0"), (f"_backup_{NEW}_1800000000", NEW),
                          ("_backup__1650000000", "")):
        (agent / name).mkdir()
        (agent / name / "heartbeat.sh").write_text(f"from {name}\n")
        if version:
            (agent / name / "agent_version.txt").write_text(version + "\n")
    copy = Path(pu.bootstrap_install(agent, "unix", NOW)["backup"])
    assert (copy / "heartbeat.sh").read_text() == "old heartbeat.sh\n"


def test_an_updater_that_does_not_answer_puts_todays_back(tmp_path):
    agent = _staged(tmp_path)
    todays = (agent / "apply_update.sh").read_bytes()
    (agent / pu.STAGE_DIR / "patronai_update.py").write_text("print('0')\n")   # its `get` answers wrongly
    result = pu.bootstrap_install(agent, "unix", NOW)
    assert result["why"] == "updater_check_failed"
    assert (agent / "apply_update.sh").read_bytes() == todays
    assert not list(agent.glob("_pre_bootstrap_*")) and not (agent / pu.LOCK_NAME).exists()
    assert json.loads((agent / pu.BOOTSTRAP_FILE).read_text())["failed"] == "updater_check_failed"


def test_bootstrap_state_reads_the_marker_for_this_version(tmp_path):
    agent = _staged(tmp_path)
    copy = Path(pu.bootstrap_install(agent, "unix", NOW)["backup"])
    assert pu.bootstrap_state(agent, NEW) == {"ok": True, "marker": True, "backup": str(copy),
                                              "since": "2027-01-20T21:00:00Z", "from": OLD, "stale": False,
                                              "skip": ""}
    assert pu.bootstrap_state(agent, "2.4.0")["stale"] is True
    (agent / pu.ADOPT_FILE).write_text(json.dumps({"v": 1, "skip": "patronai-2.3.0-b2"}))
    assert pu.bootstrap_state(agent, NEW)["skip"] == "patronai-2.3.0-b2"
    (agent / pu.ADOPT_FILE).write_text(json.dumps({"v": 1, "skip": "cowork-1.0.0"}))
    assert pu.bootstrap_state(agent, NEW)["skip"] == ""


def _decoy_copies(tmp_path: Path, agent: Path) -> list[str]:
    """Folders that are not a pre-bootstrap copy of `agent`, all inside tmp_path."""
    elsewhere = tmp_path / "elsewhere" / "_pre_bootstrap_1700000000"
    elsewhere.mkdir(parents=True)
    named_badly = agent / "_pre_bootstrap_x"
    named_badly.mkdir()
    a_backup = agent / "_backup_2.2.4_1700000000_decoy"
    a_backup.mkdir()
    link = agent / "_pre_bootstrap_1700000001"
    link.symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    return [str(elsewhere), str(named_badly), str(a_backup), str(link), str(agent), str(agent / ".."),
            f"{agent}/_pre_bootstrap_1/../../elsewhere", ""]


def test_bootstrap_state_never_names_a_folder_that_isnt_a_copy(tmp_path):
    agent = _staged(tmp_path)
    for decoy in _decoy_copies(tmp_path, agent):
        (agent / pu.BOOTSTRAP_FILE).write_text(json.dumps({"v": 1, "version": NEW, "from": OLD, "backup": decoy,
                                                           "since": "2027-01-20T21:00:00Z"}))
        assert pu.bootstrap_state(agent, NEW)["backup"] == "", decoy


def test_a_failed_install_is_no_marker(tmp_path):
    agent = _staged(tmp_path)
    (agent / pu.BOOTSTRAP_FILE).write_text(json.dumps({"v": 1, "failed": "no_backup", "version": NEW,
                                                       "at": "2027-01-20T21:00:00Z"}))
    assert pu.bootstrap_state(agent, NEW)["marker"] is False


def test_drop_copy_deletes_a_copy_and_nothing_else(tmp_path):
    agent = _staged(tmp_path)
    copy = Path(pu.bootstrap_install(agent, "unix", NOW)["backup"])
    decoys = _decoy_copies(tmp_path, agent)
    for decoy in decoys:
        assert pu.drop_copy(agent, decoy)["removed"] is False, decoy
    assert (tmp_path / "elsewhere" / "_pre_bootstrap_1700000000").is_dir()
    assert (agent / "_pre_bootstrap_x").is_dir() and (agent / "_backup_2.2.4_1700000000_decoy").is_dir()
    assert (agent / "_pre_bootstrap_1700000001").is_symlink() and (agent / "heartbeat.sh").is_file()
    assert pu.drop_copy(agent, str(copy)) == {"ok": True, "removed": True}
    assert not copy.exists()
    assert pu.drop_copy(agent, str(copy)) == {"ok": True, "removed": False}


def test_bootstrap_end_forgets_the_marker_and_with_drop_its_copy(tmp_path):
    agent = _staged(tmp_path)
    copy = Path(pu.bootstrap_install(agent, "unix", NOW)["backup"])
    (agent / pu.STAGE_DIR).mkdir()
    assert pu.bootstrap_end(agent, drop=False, skip=None) == {"ok": True, "dropped": False}
    assert copy.is_dir() and not (agent / pu.BOOTSTRAP_FILE).exists() and not (agent / pu.STAGE_DIR).exists()
    (agent / pu.BOOTSTRAP_FILE).write_text(json.dumps({"v": 1, "version": NEW, "backup": str(copy)}))
    assert pu.bootstrap_end(agent, drop=True, skip="patronai-2.3.0-b2") == {"ok": True, "dropped": True}
    assert not copy.exists()
    assert json.loads((agent / pu.ADOPT_FILE).read_text()) == {"v": 1, "skip": "patronai-2.3.0-b2"}
    assert pu.bootstrap_end(agent, drop=False, skip="../x") == {"ok": False, "reason": "bad_arguments"}


def test_bootstrap_end_with_a_marker_naming_a_decoy_drops_nothing(tmp_path):
    agent = _staged(tmp_path)
    for decoy in _decoy_copies(tmp_path, agent):
        (agent / pu.BOOTSTRAP_FILE).write_text(json.dumps({"v": 1, "version": NEW, "backup": decoy}))
        assert pu.bootstrap_end(agent, drop=True, skip=None)["dropped"] is False
    assert (tmp_path / "elsewhere" / "_pre_bootstrap_1700000000").is_dir() and (agent / "heartbeat.sh").is_file()


def _current_doc(**changes) -> dict:
    doc = {"release": "patronai-2.2.4-b1", "version": "2.2.4", "build": 1, "release_json_url": LINK,
           "release_json_sig_url": LINK, "download_url": LINK}
    doc.update(changes)
    return doc


@pytest.mark.parametrize("changes", [{}, {"update_available": False}, {"auto_update_enabled": False},
                                     {"halt": True}])
def test_offer_passes_current_on_whatever_the_offer(changes):
    plan = pu.offer(json.dumps({**_answer(), **changes, "current": _current_doc()}))
    assert plan["current"] == _current_doc()


@pytest.mark.parametrize("bad", [{"release": "cowork-1"}, {"version": "2.2"}, {"build": 0}, {"build": True},
                                 {"download_url": "ftp://x"}, {"release_json_url": None}])
def test_offer_drops_a_current_of_the_wrong_shape(bad):
    assert "current" not in pu.offer(json.dumps({**_answer(), "current": _current_doc(**bad)}))
    assert "current" not in pu.offer(json.dumps({**_answer(), "current": "patronai-2.2.4-b1"}))


def test_offer_without_an_answer_has_no_current():
    assert "current" not in pu.offer(json.dumps({"api": 1, "relay": "hub_unreachable", "current": _current_doc()}))


@pytest.mark.parametrize("argv", [
    ["bootstrap-stage", "--state-dir", "x", "--os", "unix"], ["bootstrap-stage", "--bundle", "b", "--os", "unix"],
    ["bootstrap-install", "--os", "unix"], ["bootstrap-install", "--state-dir", "x", "--os", "unix", "--now", "soon"],
    ["bootstrap-state", "--state-dir", "x"], ["drop-copy", "--state-dir", "x"],
])
def test_bootstrap_commands_need_their_arguments(argv):
    assert _one(*argv)["ok"] is False


def test_bootstrap_commands_refuse_an_unknown_os(tmp_path):
    agent, bundle = _bootstrapping(tmp_path)
    assert _one("bootstrap-stage", "--bundle", str(bundle), "--state-dir", str(agent), "--os", "plan9")["ok"] is False
    assert _one("bootstrap-install", "--state-dir", str(agent), "--os", "plan9")["ok"] is False
