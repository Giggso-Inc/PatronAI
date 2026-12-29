# =============================================================
# FILE: tests/unit/test_publish_signed_mode.py
# VERSION: 1.0.0
# UPDATED: 2026-12-28
# OWNER: Giggso Inc
# PURPOSE: Signed mode (PATRONAI_SIGNED_MODE, auto-update Phase 7 slice 4,
#          Odoo task 20138, decision D10): build_and_publish() - behind the
#          Deploy Agents tab's publish button and the CLI - refuses before
#          building or uploading anything. Legacy publishing is unchanged.
# =============================================================
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import build_agent_update_bundle as bundle  # noqa: E402 — must follow the sys.path setup above


class FakeStore:
    bucket = "patron-bucket"

    def __init__(self):
        self.puts: list[str] = []
        self.settings_written: list[dict] = []

    def _put(self, key, body, content_type="application/json"):
        self.puts.append(key)
        return True

    def get_update_settings(self):
        return {"auto_update_enabled": False}

    def set_update_settings(self, settings):
        self.settings_written.append(dict(settings))
        return True


@pytest.fixture
def no_catalog(monkeypatch):
    monkeypatch.delenv("SUPERADMIN_URL", raising=False)
    monkeypatch.delenv("SUPERADMIN_JWT", raising=False)


@pytest.mark.parametrize("value, signed", [
    (None, False), ("", False), ("  ", False), ("legacy", False), ("LEGACY", False), (" legacy ", False),
    ("signed", True), ("SIGNED", True), ("singed", True), ("true", True), ("0", True), ("off", True),
])
def test_signed_mode_values(monkeypatch, value, signed):
    if value is None:
        monkeypatch.delenv(bundle.SIGNED_MODE_ENV, raising=False)
    else:
        monkeypatch.setenv(bundle.SIGNED_MODE_ENV, value)
    assert bundle.signed_mode() is signed


@pytest.mark.parametrize("value", ["signed", "typo"])
def test_signed_mode_refuses_before_building_anything(monkeypatch, no_catalog, value):
    monkeypatch.setenv(bundle.SIGNED_MODE_ENV, value)

    def must_not_run(*_args, **_kwargs):
        raise AssertionError("built or registered in signed mode")

    monkeypatch.setattr(bundle, "_build_zip", must_not_run)
    monkeypatch.setattr(bundle, "_register_with_superadmin_catalog", must_not_run)
    store = FakeStore()
    result = bundle.build_and_publish(store, agent_version="9.9.9")
    assert result == {"success": False, "error": bundle.SIGNED_MODE_REFUSAL}
    assert store.puts == [] and store.settings_written == []


def test_legacy_publishes_as_before(monkeypatch, no_catalog):
    monkeypatch.setenv(bundle.SIGNED_MODE_ENV, "legacy")
    monkeypatch.setattr(bundle, "_build_zip", lambda names: ("|".join(names)).encode())
    monkeypatch.setattr(bundle, "key_problem", lambda _folder: None)
    store = FakeStore()
    result = bundle.build_and_publish(store, agent_version="9.9.9")
    assert result == {"success": True, "version": "9.9.9", "error": None}
    assert store.puts == ["config/HOOK_AGENTS/_updates/9.9.9/bundle-windows.zip",
                          "config/HOOK_AGENTS/_updates/9.9.9/bundle-unix.zip"]
    assert store.settings_written[0]["latest_agent_version"] == "9.9.9"
    assert store.settings_written[0]["auto_update_enabled"] is False


def test_the_cli_refuses_in_signed_mode(tmp_path):
    env = {key: value for key, value in os.environ.items()
           if key not in ("SUPERADMIN_URL", "SUPERADMIN_JWT", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")}
    env.update({bundle.SIGNED_MODE_ENV: "signed", "MARAUDER_SCAN_BUCKET": "never-touched", "HOME": str(tmp_path),
                "AWS_EC2_METADATA_DISABLED": "true"})
    done = subprocess.run([sys.executable, str(REPO / "scripts" / "build_agent_update_bundle.py")],
                          cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "Signed mode is on" in done.stderr and "Published" not in done.stdout


def test_the_dashboard_button_follows_signed_mode():
    """The button is disabled and explained in signed mode (Streamlit isn't run here)."""
    text = (REPO / "dashboard" / "ui" / "tabs" / "deploy_agents.py").read_text(encoding="utf-8")
    assert 'st.button("Publish current agent scripts as latest version", disabled=signed)' in text
    assert "signed = signed_mode()" in text and "if signed:\n            st.caption(" in text
