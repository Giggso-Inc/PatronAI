# =============================================================
# FILE: src/agent_url_refresh.py
# VERSION: 1.1.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: Daily re-mint of presigned URL bundles for every active
#          hook-agent token. Without this, write URLs baked into the
#          installer expire at 7 days and the laptop goes silent —
#          the silent-cliff bug Step 0 was opened to fix.
#          Walks AgentStore catalog, mints fresh URLs per token,
#          writes urls.json under config/HOOK_AGENTS/{token}/.
#          Designed to run as a daemon thread alongside scanner_loop.
#          old_path_watch_loop (auto-update Phase 8, raven-enterprise
#          design.md slice 5, D13): every 15 minutes it reads the Raven
#          Hub's update settings and re-mints every token when the opt-in
#          or the old path's state changes (a ring, a halt, the sunset),
#          so a halt reaches machines on the old path in about 20 minutes.
# DEPENDS: store.agent_store, blob_index_store
# AUDIT LOG:
#   v1.0.0  2026-04-25  Initial. Step 0 — fix the URL-expiry blocker.
#   v1.1.0  2026-12-29  old_path_watch_loop: re-mint when the Hub's old path changes.
# =============================================================

import logging
import os
import time
from datetime import datetime, timezone

log = logging.getLogger("marauder-scan.url_refresh")

REFRESH_INTERVAL_SECS = int(os.environ.get("URL_REFRESH_INTERVAL_SECS", "86400"))   # 24 h
REFRESH_STARTUP_DELAY = 60   # let main loops settle before first refresh
OLD_PATH_WATCH_SECS = int(os.environ.get("OLD_PATH_WATCH_SECS", "900"))   # 15 min (D13)


def refresh_all_tokens(store) -> dict:
    """Walk the catalog and re-mint a urls.json for every active token.

    Returns a stats dict for logging. Never raises — a single token
    failing must not stop the rest of the fleet from refreshing.
    """
    catalog = store.agent.list_catalog() if hasattr(store, "agent") else []
    if not catalog:
        log.info("url_refresh: catalog empty — nothing to mint")
        return {"checked": 0, "minted": 0, "failed": 0}
    minted = 0
    failed = 0
    for entry in catalog:
        token   = entry.get("token", "")
        os_type = entry.get("os_type", "mac")
        if not token:
            continue
        try:
            ok = store.agent.write_url_bundle(token, os_type)
            if ok:
                minted += 1
            else:
                failed += 1
        except Exception as exc:                         # never let one token kill the loop
            failed += 1
            log.error("url_refresh: token %s mint failed: %s", token[:8], exc)
    stats = {
        "checked":    len(catalog),
        "minted":     minted,
        "failed":     failed,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    log.info("url_refresh: %s", stats)
    return stats


def url_refresh_loop(store, stop) -> None:
    """Daemon thread target — daily re-mint until stop is set."""
    log.info("url_refresh_loop: started (interval=%ds)", REFRESH_INTERVAL_SECS)
    if stop.wait(timeout=REFRESH_STARTUP_DELAY):
        return
    while not stop.is_set():
        t0 = time.time()
        try:
            refresh_all_tokens(store)
        except Exception as exc:                         # belt-and-suspenders
            log.error("url_refresh_loop tick failed: %s", exc, exc_info=True)
        elapsed = time.time() - t0
        stop.wait(timeout=max(0, REFRESH_INTERVAL_SECS - elapsed))
    log.info("url_refresh_loop: stopped")


def watch_old_path_once(store, last):
    """One look at the Hub's settings. Returns (the state now, whether every token was re-minted).
    `last` None is the first look: it only records the state. A failed read keeps `last`."""
    import agent_update_relay as relay
    if not relay.hub_configured():
        return last, False
    try:
        now = relay.old_path_fingerprint(relay.fetch_settings())
    except relay.RelayProblem as problem:
        log.warning("old_path_watch: no settings from the Hub (%s, status %s) - nothing changes",
                    problem.code, problem.http_status)
        return last, False
    if last is None or now == last:
        return now, False
    log.info("old_path_watch: the Hub's opt-in or old-path state changed - re-minting every token")
    refresh_all_tokens(store)
    return now, True


def old_path_watch_loop(store, stop) -> None:
    """Daemon thread target — every OLD_PATH_WATCH_SECS until stop is set."""
    log.info("old_path_watch_loop: started (interval=%ds)", OLD_PATH_WATCH_SECS)
    if stop.wait(timeout=REFRESH_STARTUP_DELAY):
        return
    last = None
    while not stop.is_set():
        try:
            last, _ = watch_old_path_once(store, last)
        except Exception:                                # belt-and-suspenders
            log.exception("old_path_watch_loop tick failed")
        stop.wait(timeout=OLD_PATH_WATCH_SECS)
    log.info("old_path_watch_loop: stopped")
