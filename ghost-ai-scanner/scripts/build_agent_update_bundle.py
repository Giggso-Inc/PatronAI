# =============================================================
# FILE: scripts/build_agent_update_bundle.py
# VERSION: 1.2.1
# OWNER: Giggso Inc
# PURPOSE: Package the generic, per-device agent scripts (heartbeat/scan/
#          hook_chain/pre_commit_hook/diagnose) into a versioned zip for
#          apply_update.ps1/.sh to fetch and install, then publish the org's
#          self-update settings blob (config/HOOK_AGENTS/_updates/settings.json)
#          pointing at it.
#
#          Unlike render_agent_package.py, this does NOT take a recipient or
#          OTP - it ships the SAME generic script bodies every device already
#          gets at install time (they bake in no per-recipient secrets; only
#          config.json/the *_url files do, and apply_update.* never touches
#          those). Run this once per agent-protocol release, after bumping
#          agent/AGENT_VERSION.
#
#          Callable from Streamlit (the "Publish current agent scripts as
#          latest version" button on the Deploy Agents tab) or the CLI.
#
#          SIGNED MODE (auto-update Phase 7, Odoo task 20138, TDD revision 4
#          E7, decision D10): with PATRONAI_SIGNED_MODE=signed, releases come
#          only from the Raven Hub, signed by CI, and this refuses before
#          building or uploading anything - so the button and the CLI both
#          refuse. Unset, empty or "legacy" is legacy; any other value counts
#          as signed, so a typo can't reopen unsigned publishing.
#
#          THE UPDATER SHIPS IN THE BUNDLE (auto-update Phase 7 slice 5, S5-1):
#          each zip also carries apply_update.*, patronai_update.py, the
#          signed-release module and verifier and the trusted-key file, so the
#          signed updater updates itself (G21). Today's apply_update.* copies
#          only its five scripts and ignores the rest.
#
#          BUILD ONLY (S5-5): `--out-dir DIR` writes bundle-unix.zip and
#          bundle-windows.zip into DIR and prints each name, size and SHA-256,
#          uploading nothing - allowed in signed mode, so release engineering
#          can host the zips for raven-enterprise's signing workflow.
# AUDIT LOG:
#   v1.1.0  2026-12-28  Signed mode refuses (PATRONAI_SIGNED_MODE).
#   v1.2.0  2026-12-28  The updater ships in the bundle; --out-dir builds only.
#   v1.2.1  2026-12-29  Refuses while agent-trusted-keys.json has no usable key (PR #117 review).
# =============================================================
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional

from release_keys import key_problem
from scan_fragment_loader import load_scan_fragments

log = logging.getLogger("marauder-scan.build_agent_update_bundle")

# scan.ps1 / scan.sh are templates: their scan body is the {{INLINE_SCAN_PYTHON}}
# placeholder that render_agent_package.py fills for fresh installs. The update
# bundle used to zip them raw, so every self-updated device ran the literal
# placeholder (NameError on each scan, no scans ever sent). Fill them here too,
# and refuse to build if any {{...}} placeholder survives in any shipped file.
_SCAN_PLACEHOLDER = "{{INLINE_SCAN_PYTHON}}"
_RENDERED_SCAN_FILES = {"scan.ps1", "scan.sh"}
_UNRESOLVED_RE = re.compile(r"\{\{\s*[A-Z0-9_]+\s*\}\}")

TEMPLATE_DIR = Path(__file__).parent.parent / "agent" / "install"
AGENT_VERSION_FILE = Path(__file__).parent.parent / "agent" / "AGENT_VERSION"

# Matches agent/install/patronai_update.py's SWITCHED lists plus the key file,
# which the signed updater merges rather than switches (a test keeps them in
# sync). agent_version.txt is NOT included here: apply_update.* writes it
# itself once the rest of the bundle is verified in place, it is never shipped
# IN the bundle.
_UPDATER_FILES = ["patronai_update.py", "product_update_core.py", "raven_ed25519.py", "agent-trusted-keys.json"]
WINDOWS_FILES = ["heartbeat.ps1", "scan.ps1", "hook_chain.ps1", "pre_commit_hook.ps1", "diagnose.ps1",
                 "apply_update.ps1"] + _UPDATER_FILES
UNIX_FILES    = ["heartbeat.sh",  "scan.sh",  "hook_chain.sh",  "pre_commit_hook.sh",  "diagnose.sh",
                 "apply_update.sh"] + _UPDATER_FILES
BUNDLES = {"bundle-unix.zip": UNIX_FILES, "bundle-windows.zip": WINDOWS_FILES}

SIGNED_MODE_ENV = "PATRONAI_SIGNED_MODE"
SIGNED_MODE_REFUSAL = ("Signed mode is on (PATRONAI_SIGNED_MODE): agent releases come only from the Raven Hub, "
                       "signed by CI. Nothing was built or published.")


def signed_mode() -> bool:
    """True unless PATRONAI_SIGNED_MODE is unset, empty or "legacy" (an unknown value counts as signed)."""
    value = (os.environ.get(SIGNED_MODE_ENV) or "").strip().lower()
    return value not in ("", "legacy")


def _build_zip(filenames: list[str]) -> bytes:
    """Zip the named files straight from agent/install/ - flat, no directory
    prefix, matching what apply_update.* extracts into a temp dir and copies
    file-by-file (never a directory swap - see apply_update.*'s own header
    comment on why config.json/identity files must never be touched)."""
    missing = [f for f in filenames if not (TEMPLATE_DIR / f).exists()]
    if missing:
        raise FileNotFoundError(f"Cannot build update bundle - missing source file(s): {missing}")

    inline_scan_python = ""
    if _RENDERED_SCAN_FILES.intersection(filenames):
        inline_scan_python = load_scan_fragments(TEMPLATE_DIR)
        if not inline_scan_python.strip():
            raise ValueError("Cannot build update bundle - scan fragments rendered empty")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in filenames:
            raw = (TEMPLATE_DIR / name).read_bytes()
            if name in _RENDERED_SCAN_FILES:
                text = raw.decode("utf-8")
                if _SCAN_PLACEHOLDER not in text:
                    raise ValueError(f"Cannot build update bundle - {name} has no {_SCAN_PLACEHOLDER}")
                raw = text.replace(_SCAN_PLACEHOLDER, inline_scan_python).encode("utf-8")
            leftover = _UNRESOLVED_RE.search(raw.decode("utf-8", errors="replace"))
            if leftover:
                log.error("update bundle: unresolved placeholder %s in %s", leftover.group(0), name)
                raise ValueError(
                    f"Cannot build update bundle - unresolved placeholder {leftover.group(0)} in {name}")
            zf.writestr(name, raw)
    return buf.getvalue()


def _register_with_superadmin_catalog(product: str, platform: str, version: str,
                                       checksum: str, storage_location: str) -> None:
    """Best-effort registration with raven-enterprise-admin's Installer
    catalog (POST /api/super-admin/installers/upload) - never raises, never
    fails the calling publish. Unlike Cowork/Raven (which upload to S3 by
    hand and register as a deliberate second step), this bundle's own upload
    already happened inside build_and_publish() via store._put() - so this
    call happens automatically right after, rather than needing a human to
    run a separate script once they know where the file ended up.

    Silently a no-op when SUPERADMIN_URL/SUPERADMIN_JWT aren't set - most
    environments won't have them configured, and a missing/unreachable
    super admin must never turn a successful agent-version publish into a
    reported failure.
    """
    base_url = os.environ.get("SUPERADMIN_URL", "").rstrip("/")
    jwt = os.environ.get("SUPERADMIN_JWT", "")
    if not base_url or not jwt:
        return

    body = {
        "product": product, "platform": platform, "version": version,
        "checksum": checksum, "storageLocation": storage_location,
    }
    req = urllib.request.Request(
        f"{base_url}/api/super-admin/installers/upload",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Bearer {jwt}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15):
            log.info("registered %s %s v%s with the super-admin catalog", product, platform, version)
    except (urllib.error.HTTPError, urllib.error.URLError) as e:
        log.warning("super-admin catalog registration failed (non-fatal) for %s %s v%s: %s",
                    product, platform, version, e)


def build_and_publish(store, agent_version: Optional[str] = None) -> dict:
    """Build both platform bundles, upload them, and write the org's
    self-update settings blob (store.set_update_settings). Does NOT flip
    auto_update_enabled - that stays whatever an admin last set it to, so
    publishing a build never silently turns auto-update on for an org that
    had it off.

    Returns {"success": bool, "version": str, "error": str|None}.
    In signed mode, refuses before building or uploading anything.
    """
    if signed_mode():
        log.warning("build_and_publish: refused, signed mode is on")
        return {"success": False, "error": SIGNED_MODE_REFUSAL}
    version = agent_version or (
        AGENT_VERSION_FILE.read_text(encoding="utf-8").strip()
        if AGENT_VERSION_FILE.exists() else ""
    )
    if not version:
        return {"success": False, "error": "agent/AGENT_VERSION is empty or missing"}
    problem = key_problem(TEMPLATE_DIR)
    if problem:
        return {"success": False, "error": problem}

    try:
        windows_zip = _build_zip(WINDOWS_FILES)
        unix_zip    = _build_zip(UNIX_FILES)
    except FileNotFoundError as e:
        return {"success": False, "error": str(e)}

    windows_sha = hashlib.sha256(windows_zip).hexdigest()
    unix_sha    = hashlib.sha256(unix_zip).hexdigest()

    windows_key = f"config/HOOK_AGENTS/_updates/{version}/bundle-windows.zip"
    unix_key    = f"config/HOOK_AGENTS/_updates/{version}/bundle-unix.zip"

    try:
        if not store._put(windows_key, windows_zip, "application/zip"):
            return {"success": False, "error": f"Upload failed: {windows_key}"}
        if not store._put(unix_key, unix_zip, "application/zip"):
            return {"success": False, "error": f"Upload failed: {unix_key}"}
    except Exception as e:
        log.error("build_and_publish: upload failed: %s", e)
        return {"success": False, "error": str(e)}

    settings = store.get_update_settings()
    settings["latest_agent_version"]   = version
    settings["bundle_key_windows"]     = windows_key
    settings["bundle_key_unix"]        = unix_key
    settings["bundle_sha256_windows"]  = windows_sha
    settings["bundle_sha256_unix"]     = unix_sha

    if not store.set_update_settings(settings):
        return {"success": False, "error": "Failed to write update settings"}

    # Best-effort, never affects the {"success": True, ...} already earned by
    # the two store._put() calls above - see _register_with_superadmin_catalog's
    # own docstring for why a missing/unreachable super admin is a no-op here.
    _register_with_superadmin_catalog("patronai", "windows", version, windows_sha,
                                       f"s3://{store.bucket}/{windows_key}")
    _register_with_superadmin_catalog("patronai", "unix", version, unix_sha,
                                       f"s3://{store.bucket}/{unix_key}")

    log.info("build_and_publish: published agent version %s "
              "(windows sha256=%s..., unix sha256=%s...)",
              version, windows_sha[:12], unix_sha[:12])
    return {"success": True, "version": version, "error": None}


def build_bundles(out_dir: Path) -> list[dict]:
    """Write both zips into out_dir and describe them; uploads nothing (S5-5). ValueError without a usable
    release key."""
    problem = key_problem(TEMPLATE_DIR)
    if problem:
        raise ValueError(problem)
    out_dir.mkdir(parents=True, exist_ok=True)
    built = []
    for name, files in BUNDLES.items():
        data = _build_zip(files)
        (out_dir / name).write_bytes(data)
        built.append({"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return built


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == "--out-dir":
        try:
            for entry in build_bundles(Path(sys.argv[2])):
                print(f"{entry['name']} {entry['size']} {entry['sha256']}")
        except (OSError, ValueError) as error:
            print(f"FAILED: {error}", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)
    if len(sys.argv) > 1:
        print("usage: build_agent_update_bundle.py [--out-dir DIR]", file=sys.stderr)
        sys.exit(2)
    if signed_mode():  # refuse before opening storage; build_and_publish() refuses too
        print(f"FAILED: {SIGNED_MODE_REFUSAL}", file=sys.stderr)
        sys.exit(1)
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from src.store.agent_store import AgentStore

    store = AgentStore(bucket="")  # picks up MARAUDER_SCAN_BUCKET/OBJECT_BUCKET from env
    result = build_and_publish(store)
    if result["success"]:
        print(f"Published agent version {result['version']}")
    else:
        print(f"FAILED: {result['error']}", file=sys.stderr)
        sys.exit(1)
