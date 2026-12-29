# =============================================================
# FILE: scripts/render_agent_package.py
# VERSION: 1.7.0
# UPDATED: 2026-12-28
# OWNER: Giggso Inc
# PURPOSE: Main entry point for generating an agent delivery package.
#          Orchestrates: OTP generation → template render → S3 upload
#          → presigned URLs → SES email → DMG + EXE build on EC2.
#          Callable from Streamlit or CLI.
# AUDIT LOG:
#   v1.0.0  2026-04-19  Initial — agent delivery system
#   v1.1.0  2026-04-19  S3 prefix agents/ → config/HOOK_AGENTS/; DMG builder
#   v1.2.0  2026-04-19  HEARTBEAT_PUT_URL template placeholder (7-day liveness)
#   v1.3.0  2026-04-20  EC2-side builders — always render sh + ps1, build DMG
#                       and EXE on EC2 via genisoimage / makensis.
#   v1.4.0  2026-04-20  authorized_domains per-user whitelist; SCAN_PUT_URL for
#                       endpoint package/process/browser-history scan results.
#   v1.5.0  2026-04-25  Group 2 — concatenate scan_*.py.frag files into the
#                       INLINE_SCAN_PYTHON placeholder. Templates become thin
#                       orchestrators; scan logic lives in fragments.
#   v1.5.1  2026-04-25  Fix: store.agent.write_url_bundle → store.write_url_bundle.
#   v1.6.0  2026-04-27  Render uninstall_agent.sh/.ps1 and store alongside installer.
#   v1.6.1  2026-07-23  Fix: encode .ps1 uploads as utf-8-sig (BOM). Windows
#                       PowerShell 5.1 has no BOM => falls back to the
#                       system ANSI codepage, misreading the em-dashes in
#                       Write-Info messages; one resulting byte decodes to
#                       a Unicode smart-quote that PowerShell's tokenizer
#                       treats as a string terminator, corrupting the rest
#                       of the parse. .sh stays plain utf-8 — a BOM there
#                       would break shebang detection on Linux/Mac.
#   v1.7.0  2026-12-28  The signed updater's files (patronai_update.py, the
#                       module, the verifier, the trusted keys) as
#                       INLINE_<NAME> (raw, for the sh template's quoted
#                       heredocs) and INLINE_<NAME>_B64 (for the ps1 template)
#                       - auto-update Phase 7 slice 5, Odoo task 20138.
#   v1.7.1  2026-12-29  Refuses while agent-trusted-keys.json has no usable key:
#                       that machine could never update (PR #117 review).
# =============================================================

import base64
import logging
import os
from pathlib import Path

from build_agent_artifacts import _build_macos_dmg, _build_windows_exe
from release_keys          import key_problem
from scan_fragment_loader  import load_scan_fragments
from store.agent_store     import _hub_base_url

log = logging.getLogger("marauder-scan.render_agent")


def _b64_for_herestring_splice(text: str) -> str:
    """Encode a per-device script's content as base64 for splicing into
    setup_agent.ps1.template, which decodes it back to bytes via
    [System.Convert]::FromBase64String + [System.IO.File]::WriteAllBytes.

    REPLACES an earlier attempt (v1.6.2, reverted) that spliced the script's
    raw text into the template's own @' ... '@ here-string, adding a leading
    space to any embedded line starting with '@ to stop it from prematurely
    closing that OUTER here-string. That approach was wrong: the SAME
    modified text is also what gets written to disk as the per-device
    script itself (e.g. scan.ps1), so the added space broke THAT script's
    own internal here-string instead (scan.ps1 writes its
    INLINE_SCAN_PYTHON payload to a temp file via `@' ... '@ | Set-Content
    ...` so it can run standalone too) -- confirmed in review on
    PatronAI#80 before merge, not caught by the original fix's test suite
    (which only checked the OUTER installer parses, never the per-device
    script as actually written to the target machine).

    Base64 has no such landmine: it's pure [A-Za-z0-9+/=], safe inside a
    plain double-quoted PowerShell string with zero interpolation risk, and
    decodes back to the EXACT original bytes with no transformation of any
    kind -- so a script with its own internal here-string (scan.ps1) is
    written to disk completely unmodified, while also being safe to splice
    into the outer template no matter what it contains.

    utf-8-sig (not plain utf-8): preserves the UTF-8 BOM that
    `Set-Content -Encoding UTF8` always wrote on Windows PowerShell 5.1
    (see this file's v1.6.1 changelog) -- WriteAllBytes has no equivalent
    auto-BOM behavior, so the encoder must add it explicitly to keep
    behavior identical to before.
    """
    return base64.b64encode(text.encode("utf-8-sig")).decode("ascii")

HOOK_AGENTS_PREFIX       = "config/HOOK_AGENTS"
TEMPLATE_DIR             = Path(__file__).parent.parent / "agent" / "install"
SH_TEMPLATE              = TEMPLATE_DIR / "setup_agent.sh.template"
PS1_TEMPLATE             = TEMPLATE_DIR / "setup_agent.ps1.template"
UNINSTALL_SH_TEMPLATE    = TEMPLATE_DIR / "uninstall_agent.sh.template"
UNINSTALL_PS1_TEMPLATE   = TEMPLATE_DIR / "uninstall_agent.ps1.template"
# Agent protocol version — independent of the app's own VERSION file (this
# versions the heartbeat/scan/update wire format and script bodies, not the
# ghost-ai-scanner app). Bumped whenever apply_update.*'s update bundle
# should carry a newer heartbeat/scan/hook_chain/pre_commit_hook/diagnose.
AGENT_VERSION_FILE       = Path(__file__).parent.parent / "agent" / "AGENT_VERSION"


def render_agent_package(
    recipient_name: str,
    recipient_email: str,
    os_type: str,
    store,
    renderer,
    send_email: bool = True,
    authorized_domains: list | None = None,
    otp_override: str | None = None,
) -> dict:
    """
    Generate a complete agent delivery package.

    Always builds BOTH macOS DMG and Windows EXE on EC2.
    authorized_domains: per-user allowlist baked into the script.
      Scan findings matching these domains/packages are suppressed.
    otp_override: when set, use this string as the OTP instead of
      generating a new one — used by Raven-bundled invites so both
      products validate against the SAME OTP the user entered in
      Raven's installer. Standalone callers omit it and get the
      normal fresh-random OTP path.
    Returns dict with: token, otp, installer_url, meta_url,
    status_put_url, heartbeat_put_url, scan_put_url,
    dmg_url, exe_url, success, error.
    """
    if os_type not in ("mac", "linux", "windows"):
        return {"success": False, "error": f"Unsupported os_type: {os_type}"}
    if not SH_TEMPLATE.exists():
        return {"success": False, "error": f"Template not found: {SH_TEMPLATE}"}
    if not PS1_TEMPLATE.exists():
        return {"success": False, "error": f"Template not found: {PS1_TEMPLATE}"}
    problem = key_problem(TEMPLATE_DIR)
    if problem:
        return {"success": False, "error": problem}

    try:
        # otp_override lets a trusted caller (Raven Hub) mirror its own OTP
        # into PatronAI's meta.json so the installer's bcrypt check
        # succeeds against the SAME OTP the user typed in Raven — no
        # weaker "trust flag" bypass required. Reject anything that
        # doesn't look like a 6-digit code before it lands in the hash.
        if otp_override is not None:
            if not (isinstance(otp_override, str) and otp_override.isdigit() and len(otp_override) == 6):
                return {"success": False, "error": "otp_override must be a 6-digit numeric string"}
            otp = otp_override
        else:
            otp = store.generate_otp()
        otp_hash = store.hash_otp(otp)
    except Exception as e:
        log.error("OTP generation failed: %s", e)
        return {"success": False, "error": f"OTP generation failed: {e}"}

    bucket  = store.bucket
    region  = store.region
    company = os.environ.get("COMPANY_NAME", "PatronAI")
    # Authorised domains as comma-separated string baked into the script
    auth_domains_str = ",".join(authorized_domains) if authorized_domains else ""
    # Written to a local file at install time (NOT baked into heartbeat.*
    # itself — see heartbeat.sh/.ps1 comments) so the self-update bundle,
    # which ships the exact same generic heartbeat.* to every customer,
    # never needs a per-recipient value substituted into it. Same helper
    # agent_store.write_url_bundle() uses, so a fresh install and a bundle
    # refresh can never disagree on what this customer's Hub address is.
    hub_base_url = _hub_base_url()

    try:
        from datetime import datetime, timezone, timedelta
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=48)).isoformat()

        # Concatenate scan fragments once — same Python is inlined in
        # both bash and PowerShell installer templates.
        inline_scan_python = load_scan_fragments(TEMPLATE_DIR)

        # Step 0 — recipient-side self-test scripts; baked into the installer
        # so a single artifact carries everything the recipient needs.
        diag_sh_path  = TEMPLATE_DIR / "diagnose.sh"
        diag_ps1_path = TEMPLATE_DIR / "diagnose.ps1"
        inline_diagnose_sh  = diag_sh_path.read_text(encoding="utf-8")  if diag_sh_path.exists()  else ""
        inline_diagnose_ps1 = _b64_for_herestring_splice(
            diag_ps1_path.read_text(encoding="utf-8")) if diag_ps1_path.exists() else ""

        # Self-update — same inline-at-render-time pattern as diagnose.*
        # above. apply_update.* is generic (reads config.json, hub_base_url
        # and its update state at runtime, bakes in no per-recipient
        # secrets), so it
        # is safe to inline verbatim rather than needing its own {{TOKEN}}-
        # style substitution pass.
        apply_update_sh_path  = TEMPLATE_DIR / "apply_update.sh"
        apply_update_ps1_path = TEMPLATE_DIR / "apply_update.ps1"
        inline_apply_update_sh  = apply_update_sh_path.read_text(encoding="utf-8")  if apply_update_sh_path.exists()  else ""
        inline_apply_update_ps1 = _b64_for_herestring_splice(
            apply_update_ps1_path.read_text(encoding="utf-8")) if apply_update_ps1_path.exists() else ""

        # The signed updater's own files (auto-update Phase 7, slice 5), written
        # beside apply_update.* byte for byte, so they match their pins: for
        # the sh template's quoted heredocs, the text less one final newline
        # (the heredoc adds it back); for the ps1 template's WriteAllBytes,
        # base64 of the exact bytes - no BOM, unlike
        # _b64_for_herestring_splice: the module reads JSON as plain UTF-8.
        updater_inline: dict = {}
        for key, name in (("PATRONAI_UPDATE_PY", "patronai_update.py"),
                          ("PRODUCT_UPDATE_CORE_PY", "product_update_core.py"),
                          ("RAVEN_ED25519_PY", "raven_ed25519.py"),
                          ("AGENT_TRUSTED_KEYS_JSON", "agent-trusted-keys.json")):
            source = TEMPLATE_DIR / name
            raw = source.read_bytes() if source.exists() else b""
            text = raw.decode("utf-8")
            updater_inline[f"INLINE_{key}"] = text[:-1] if text.endswith("\n") else text
            updater_inline[f"INLINE_{key}_B64"] = base64.b64encode(raw).decode("ascii")

        # The remaining per-device scripts (heartbeat/scan/hook_chain/
        # pre_commit_hook) are ALSO extracted to standalone files under
        # agent/install/ - same inline-at-render-time pattern, and the same
        # reason: apply_update.* ships a bundle of exactly these files
        # (build_agent_update_bundle.py), which needs them addressable on
        # disk rather than embedded as here-strings inside these two
        # installer templates.
        heartbeat_sh_path   = TEMPLATE_DIR / "heartbeat.sh"
        heartbeat_ps1_path  = TEMPLATE_DIR / "heartbeat.ps1"
        hook_chain_sh_path  = TEMPLATE_DIR / "hook_chain.sh"
        hook_chain_ps1_path = TEMPLATE_DIR / "hook_chain.ps1"
        pre_commit_sh_path  = TEMPLATE_DIR / "pre_commit_hook.sh"
        pre_commit_ps1_path = TEMPLATE_DIR / "pre_commit_hook.ps1"
        scan_sh_path        = TEMPLATE_DIR / "scan.sh"
        scan_ps1_path       = TEMPLATE_DIR / "scan.ps1"

        inline_heartbeat_sh   = heartbeat_sh_path.read_text(encoding="utf-8")   if heartbeat_sh_path.exists()   else ""
        inline_heartbeat_ps1  = _b64_for_herestring_splice(
            heartbeat_ps1_path.read_text(encoding="utf-8"))  if heartbeat_ps1_path.exists()  else ""
        inline_hook_chain_sh  = hook_chain_sh_path.read_text(encoding="utf-8")  if hook_chain_sh_path.exists()  else ""
        inline_hook_chain_ps1 = _b64_for_herestring_splice(
            hook_chain_ps1_path.read_text(encoding="utf-8")) if hook_chain_ps1_path.exists() else ""
        inline_pre_commit_sh  = pre_commit_sh_path.read_text(encoding="utf-8")  if pre_commit_sh_path.exists()  else ""
        inline_pre_commit_ps1 = _b64_for_herestring_splice(
            pre_commit_ps1_path.read_text(encoding="utf-8")) if pre_commit_ps1_path.exists() else ""

        # scan.ps1/scan.sh each carry their OWN {{INLINE_SCAN_PYTHON}}
        # placeholder (see agent/install/scan_*.py.frag). renderer.render()
        # does a single regex.sub() pass over the OUTER template's text, so
        # a {{...}} marker sitting inside the VALUE this pass substitutes in
        # (rather than in the outer template's own text) is never re-scanned
        # by that same pass and would survive verbatim in the final output.
        # Resolving it here, before scan.ps1/scan.sh's content is handed to
        # the outer render() call as INLINE_SCAN_PS1/INLINE_SCAN_SH, avoids
        # that trap.
        inline_scan_sh  = scan_sh_path.read_text(encoding="utf-8").replace(
            "{{INLINE_SCAN_PYTHON}}", inline_scan_python) if scan_sh_path.exists() else ""
        inline_scan_ps1 = _b64_for_herestring_splice(
            scan_ps1_path.read_text(encoding="utf-8").replace(
                "{{INLINE_SCAN_PYTHON}}", inline_scan_python)) if scan_ps1_path.exists() else ""

        log_rotate_py_path = TEMPLATE_DIR / "log_rotate.py"
        inline_log_rotate_py = _b64_for_herestring_splice(
            log_rotate_py_path.read_text(encoding="utf-8")) if log_rotate_py_path.exists() else ""

        # agent_version is baked in ONLY as the value written to
        # agent_version.txt at install time — heartbeat.* reads that file at
        # runtime rather than having a version string frozen into its own
        # source, so apply_update.* can bump it later without rewriting
        # heartbeat.* itself.
        agent_version = (
            AGENT_VERSION_FILE.read_text(encoding="utf-8").strip()
            if AGENT_VERSION_FILE.exists() else "0.0.0"
        )

        # ── Pass 1: placeholder render to get token ───────────
        placeholder_ctx = {
            "RECIPIENT_NAME":      recipient_name,
            "RECIPIENT_EMAIL":     recipient_email,
            "BUCKET":              bucket,
            "REGION":              region,
            "COMPANY":             company,
            "TOKEN":               "PENDING",
            "EXPIRES_AT":          expires_at,
            "META_URL":            "PENDING",
            "STATUS_PUT_URL":      "PENDING",
            "HEARTBEAT_PUT_URL":   "PENDING",
            "SCAN_PUT_URL":        "PENDING",
            "AUTHORIZED_GET_URL":  "PENDING",
            "URLS_REFRESH_URL":    "PENDING",
            "AUTHORIZED_DOMAINS":  auth_domains_str,
            "AGENT_VERSION":       agent_version,
            "HUB_BASE_URL":        hub_base_url,
            "INLINE_SCAN_PYTHON":  inline_scan_python,
            "INLINE_DIAGNOSE_SH":  inline_diagnose_sh,
            "INLINE_DIAGNOSE_PS1": inline_diagnose_ps1,
            "INLINE_APPLY_UPDATE_SH":  inline_apply_update_sh,
            "INLINE_APPLY_UPDATE_PS1": inline_apply_update_ps1,
            "INLINE_HEARTBEAT_SH":     inline_heartbeat_sh,
            "INLINE_HEARTBEAT_PS1":    inline_heartbeat_ps1,
            "INLINE_HOOK_CHAIN_SH":    inline_hook_chain_sh,
            "INLINE_HOOK_CHAIN_PS1":   inline_hook_chain_ps1,
            "INLINE_PRE_COMMIT_HOOK_SH":  inline_pre_commit_sh,
            "INLINE_PRE_COMMIT_HOOK_PS1": inline_pre_commit_ps1,
            "INLINE_SCAN_SH":  inline_scan_sh,
            "INLINE_SCAN_PS1": inline_scan_ps1,
            "INLINE_LOG_ROTATE_PY": inline_log_rotate_py,
            **updater_inline,
        }
        pre_sh = renderer.render(str(SH_TEMPLATE), placeholder_ctx)

        # create_package uploads sh, meta.json, status.json, authorized.csv → token
        token = store.create_package(
            recipient_name     = recipient_name,
            recipient_email    = recipient_email,
            os_type            = os_type,
            rendered_script    = pre_sh,
            otp_hash           = otp_hash,
            authorized_domains = authorized_domains or [],
        )
        if not token:
            return {"success": False, "error": "Failed to upload package to S3"}

        urls = store.get_presigned_urls(token, os_type)
        if not urls:
            return {"success": False, "error": "Failed to generate presigned URLs"}

        # Seed the first urls.json bundle so the laptop has refreshable URLs from minute 0.
        store.write_url_bundle(token, os_type)

        # ── Pass 2: re-render both templates with real URLs ───
        final_ctx = {
            "RECIPIENT_NAME":     recipient_name,
            "RECIPIENT_EMAIL":    recipient_email,
            "BUCKET":             bucket,
            "REGION":             region,
            "COMPANY":            company,
            "TOKEN":              token,
            "EXPIRES_AT":         expires_at,
            "META_URL":           urls["meta_url"],
            "STATUS_PUT_URL":     urls["status_put_url"],
            "HEARTBEAT_PUT_URL":  urls.get("heartbeat_put_url", ""),
            "SCAN_PUT_URL":       urls.get("scan_put_url", ""),
            "AUTHORIZED_GET_URL": urls.get("authorized_get_url", ""),
            "URLS_REFRESH_URL":   urls.get("urls_refresh_url", ""),
            "AUTHORIZED_DOMAINS": auth_domains_str,  # fallback if URL unreachable
            "AGENT_VERSION":      agent_version,
            "HUB_BASE_URL":       hub_base_url,
            "INLINE_SCAN_PYTHON": inline_scan_python,
            "INLINE_DIAGNOSE_SH":  inline_diagnose_sh,
            "INLINE_DIAGNOSE_PS1": inline_diagnose_ps1,
            "INLINE_APPLY_UPDATE_SH":  inline_apply_update_sh,
            "INLINE_APPLY_UPDATE_PS1": inline_apply_update_ps1,
            "INLINE_HEARTBEAT_SH":     inline_heartbeat_sh,
            "INLINE_HEARTBEAT_PS1":    inline_heartbeat_ps1,
            "INLINE_HOOK_CHAIN_SH":    inline_hook_chain_sh,
            "INLINE_HOOK_CHAIN_PS1":   inline_hook_chain_ps1,
            "INLINE_PRE_COMMIT_HOOK_SH":  inline_pre_commit_sh,
            "INLINE_PRE_COMMIT_HOOK_PS1": inline_pre_commit_ps1,
            "INLINE_SCAN_SH":  inline_scan_sh,
            "INLINE_SCAN_PS1": inline_scan_ps1,
            "INLINE_LOG_ROTATE_PY": inline_log_rotate_py,
            **updater_inline,
        }
        sh_script  = renderer.render(str(SH_TEMPLATE),  final_ctx)
        ps1_script = renderer.render(str(PS1_TEMPLATE), final_ctx)

        # Overwrite sh; upload ps1 alongside it.
        # ps1 uses utf-8-sig (BOM) — Windows PowerShell 5.1 has no other way
        # to know a script file is UTF-8, and without it the em-dashes in
        # Write-Info messages get misread as the system ANSI codepage,
        # corrupting the parse (see v1.6.1 changelog above). sh must stay
        # plain utf-8 — a BOM there breaks shebang detection on Linux/Mac.
        store._put(f"{HOOK_AGENTS_PREFIX}/{token}/setup_agent.sh",
                   sh_script.encode(),  "text/plain")
        store._put(f"{HOOK_AGENTS_PREFIX}/{token}/setup_agent.ps1",
                   ps1_script.encode("utf-8-sig"), "text/plain")

        # Render and store personalised uninstall scripts (token baked in)
        uninstall_ctx = {
            "RECIPIENT_NAME":  recipient_name,
            "RECIPIENT_EMAIL": recipient_email,
            "COMPANY":         company,
            "TOKEN":           token,
            "EXPIRES_AT":      expires_at,
        }
        if UNINSTALL_SH_TEMPLATE.exists():
            uninstall_sh = renderer.render(str(UNINSTALL_SH_TEMPLATE), uninstall_ctx)
            store._put(f"{HOOK_AGENTS_PREFIX}/{token}/uninstall_agent.sh",
                       uninstall_sh.encode(), "text/plain")
        if UNINSTALL_PS1_TEMPLATE.exists():
            uninstall_ps1 = renderer.render(str(UNINSTALL_PS1_TEMPLATE), uninstall_ctx)
            store._put(f"{HOOK_AGENTS_PREFIX}/{token}/uninstall_agent.ps1",
                       uninstall_ps1.encode("utf-8-sig"), "text/plain")

    except Exception as e:
        log.error("Package generation failed: %s", e)
        return {"success": False, "error": str(e)}

    # ── EC2-side artifact builds ──────────────────────────────
    dmg_key = _build_macos_dmg(sh_script,  recipient_name, token, store)
    exe_key = _build_windows_exe(ps1_script, recipient_name, token, store)

    dmg_url = store.get_artifact_url(dmg_key) if dmg_key else ""
    exe_url = store.get_artifact_url(exe_key) if exe_key else ""

    result = {
        "success":            True,
        "token":              token,
        "otp":                otp,
        "installer_url":      urls["installer_url"],
        "meta_url":           urls["meta_url"],
        "status_put_url":     urls["status_put_url"],
        "heartbeat_put_url":  urls.get("heartbeat_put_url", ""),
        "scan_put_url":       urls.get("scan_put_url", ""),
        "authorized_domains": authorized_domains or [],
        "dmg_url":            dmg_url,
        "exe_url":            exe_url,
    }

    if send_email:
        result["email_sent"] = _send_email(
            recipient_name, recipient_email, otp,
            urls["installer_url"], company
        )

    return result


def _send_email(
    recipient_name: str,
    recipient_email: str,
    otp: str,
    installer_url: str,
    company: str,
) -> bool:
    """Thin shim: delegates to notify.email.send_agent_otp.

    Kept as a private function in this module so existing callers
    don't move; all SES logic (sender resolution, region, recipient
    verification, error logging) lives in src/notify/email.py.
    """
    from notify.email import send_agent_otp
    return send_agent_otp(recipient=recipient_email,
                          name=recipient_name,
                          otp=otp,
                          installer_url=installer_url,
                          company=company)
