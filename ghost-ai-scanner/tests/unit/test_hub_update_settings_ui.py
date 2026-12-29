# =============================================================
# FILE: tests/unit/test_hub_update_settings_ui.py
# VERSION: 1.0.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: The Raven Hub's agent-update settings on the Deploy Agents tab
#          (auto-update Phase 8, raven-enterprise design.md slice 5, D10):
#          read-only, as plain text, a warning when the Hub didn't answer,
#          and the org's own toggle off-limits with Hub settings.
# =============================================================
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT / "dashboard"))

import agent_update_relay as relay  # must follow the sys.path setup above

BOOTSTRAP = "patronai-2027.01.1"


def _settings_answer(**old_path):
    return {"api": 1, "product": "patronai", "auto_update": True,
            "window": {"start": "20:00", "end": "06:00", "tz": "device"}, "deadline_hours": 72, "cohort": "all",
            "old_path": {"bootstrap": {"release": BOOTSTRAP, "version": "2.3.0"}, "stage": 1, "halted": False,
                         "stops_at": None, "closed": False, **old_path}}

def test_the_tab_shows_the_hubs_settings_read_only():
    from ui.tabs import hub_update_settings as view
    rows = dict(view.rows(relay._view(_settings_answer(stops_at="2027-03-01T00:00:00Z"))))
    assert rows == {"Automatic updates": "On", "Update window": "20:00-06:00 (device time)",
                    "Deadline": "72 hours after a release is first offered to an agent", "Releases accepted": "all",
                    "Old update path": f"Bootstrap {BOOTSTRAP} (version 2.3.0), ring stage 1. "
                                       "The old update path stops on 2027-03-01."}
    halted = dict(view.rows(relay._view(_settings_answer(halted=True))))["Old update path"]
    assert halted == f"Bootstrap {BOOTSTRAP} (version 2.3.0), halted."
    closed = dict(view.rows(relay._view(_settings_answer(closed=True))))["Old update path"]
    assert closed.startswith("Closed:")
    none = relay._view({**_settings_answer(bootstrap=None, stage=None), "window": None, "deadline_hours": None,
                        "cohort": None, "auto_update": False})
    assert dict(view.rows(none)) == {"Automatic updates": "Off", "Update window": "any time", "Deadline": "none",
                                     "Releases accepted": "all",
                                     "Old update path": "No bootstrap release yet: agents on an old updater keep "
                                                        "today's updates."}
    tz = dict(view.rows({**relay._view(_settings_answer()), "window": {"start": "20:00", "end": "06:00",
                                                                     "tz": "Asia/Karachi"}}))
    assert tz["Update window"] == "20:00-06:00 (Asia/Karachi)"


def test_the_tab_renders_plain_text_and_warns_without_an_answer():
    streamlit_testing = pytest.importorskip("streamlit.testing.v1")
    script = (f"import sys\nsys.path.insert(0, {str(_ROOT / 'dashboard')!r})\n"
              "from ui.tabs import hub_update_settings as view\n"
              "view.render(VIEW)\n")
    shown = relay._view(_settings_answer())
    app = streamlit_testing.AppTest.from_string(script.replace("VIEW", repr(shown)), default_timeout=30).run()
    assert not app.exception
    from ui.tabs.hub_update_settings import MANAGED
    assert [i.value for i in app.info] == [MANAGED]
    assert app.text[0].value == "Automatic updates: On" and len(app.text) == 5
    assert not app.markdown, "Hub values never go through markdown"
    app = streamlit_testing.AppTest.from_string(script.replace("VIEW", "None"), default_timeout=30).run()
    assert [w.value for w in app.warning] and not app.text


def test_the_toggle_is_off_limits_with_hub_settings():
    text = (_ROOT / "dashboard" / "ui" / "tabs" / "deploy_agents.py").read_text(encoding="utf-8")
    assert "hub_managed = agent_update_relay.hub_configured()" in text
    assert "render_hub_settings(agent_update_relay.hub_settings())" in text
    assert "disabled=hub_managed" in text
    assert "if not hub_managed and enabled != bool(settings.get(\"auto_update_enabled\")):" in text
