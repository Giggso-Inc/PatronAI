# =============================================================
# FILE: dashboard/ui/tabs/hub_update_settings.py
# VERSION: 1.0.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: The Raven Hub's agent-update settings, shown read-only on the
#          Deploy Agents tab (auto-update Phase 8, Odoo task 20138,
#          raven-enterprise design.md slice 5, D10). With Raven Hub
#          settings (RAVEN_HUB_BASE_URL or RAVEN_HUB_URL, and
#          RAVEN_SERVER_TOKEN) the Hub's settings drive every PatronAI
#          agent: whether updates apply, the window, the deadline, and the
#          old update path's bootstrap and its end date. They come from
#          agent_update_relay.hub_settings(); nothing here changes them.
#          Values are shown as plain text (st.text), never as markdown.
# DEPENDS: streamlit, agent_update_relay (its view)
# AUDIT LOG:
#   v1.0.0  2026-12-29  Initial.
# =============================================================
from __future__ import annotations

from typing import Any

import streamlit as st

MANAGED = "Agent updates are managed in the Raven Hub (Agent updates). These settings are read-only here."
HUB_UNREACHABLE = ("Agent updates are managed in the Raven Hub, which didn't answer just now: agents get "
                   "no updates until it does.")


def _window_text(window: dict[str, Any] | None) -> str:
    if not window:
        return "any time"
    where = "device time" if window.get("tz") in (None, "device") else window["tz"]
    return f"{window['start']}-{window['end']} ({where})"


def _old_path_text(old: dict[str, Any]) -> str:
    bootstrap = old.get("bootstrap")
    if old.get("closed"):
        return "Closed: agents still on an old updater get no updates and need a reinstall."
    if not bootstrap:
        return "No bootstrap release yet: agents on an old updater keep today's updates."
    text = f"Bootstrap {bootstrap['release']} (version {bootstrap.get('version') or '?'})"
    if old.get("halted"):
        text += ", halted"
    elif old.get("stage") is not None:
        text += f", ring stage {old['stage']}"
    if old.get("stops_at"):
        text += f". The old update path stops on {old['stops_at'][:10]}"
    return text + "."


def rows(view: dict[str, Any]) -> list[tuple[str, str]]:
    """The lines the tab shows, as (label, value)."""
    hours = view.get("deadline_hours")
    return [
        ("Automatic updates", "On" if view.get("auto_update") else "Off"),
        ("Update window", _window_text(view.get("window"))),
        ("Deadline", f"{hours} hours after a release is first offered to an agent" if hours else "none"),
        ("Releases accepted", view.get("cohort") or "all"),
        ("Old update path", _old_path_text(view.get("old_path") or {})),
    ]


def render(view: dict[str, Any] | None) -> None:
    """Show the Hub's settings (None: the Hub didn't answer)."""
    if not view:
        st.warning(HUB_UNREACHABLE)
        return
    st.info(MANAGED)
    for label, value in rows(view):
        st.text(f"{label}: {value}")
