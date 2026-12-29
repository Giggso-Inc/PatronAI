# =============================================================
# FILE: scripts/release_keys.py
# VERSION: 1.0.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: Refuse to render an installer or build a bundle that carries no
#          usable release key (auto-update Phase 7, PR #117 review).
#
#          The signed updater takes only releases signed by a key in
#          agent/install/agent-trusted-keys.json, and new keys reach a
#          machine only inside such a release. A machine installed without a
#          usable key could therefore never update again, only be
#          reinstalled, and nothing would say so. The production public keys
#          are added by the key ceremony (D7); until then this stops here,
#          where somebody sees it.
#
#          Whether a key is usable is decided by the updater's own module,
#          product_update_core.py from the same folder, so the build and the
#          machines can't disagree about it.
# =============================================================
from __future__ import annotations

import importlib.util
import json
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger("marauder-scan.release_keys")

KEYS_FILE = "agent-trusted-keys.json"


def key_problem(install_dir: Path) -> Optional[str]:
    """Why machines could verify no release with install_dir's key file, or None when they can."""
    try:
        spec = importlib.util.spec_from_file_location("patronai_release_keys_core",
                                                      install_dir / "product_update_core.py")
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        keys = core.parse_keys(json.loads((install_dir / KEYS_FILE).read_text(encoding="utf-8")))
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the files, nothing may ship from them
        log.error("release keys: %s can't be read: %s", KEYS_FILE, exc)
        return f"{KEYS_FILE} can't be read ({type(exc).__name__}): nothing was built"
    if any(entry["status"] != "retired" for entry in keys.values()):
        return None
    log.error("release keys: no usable key in %s", KEYS_FILE)
    return (f"{KEYS_FILE} has no usable release key, so a machine with these files could never update: "
            "add the production public keys first. Nothing was built.")
