# =============================================================
# FILE: tests/unit/test_render_agent_package.py
# VERSION: 1.0.0
# UPDATED: 2026-04-19
# OWNER: Giggso Inc
# PURPOSE: Unit tests for render_agent_package orchestration.
#          All S3/SES calls are mocked — no AWS credentials needed.
# AUDIT LOG:
#   v1.0.0  2026-04-19  Initial — agent delivery system
# =============================================================

import os
import sys
import json
import types
from unittest.mock import MagicMock, patch, call

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))

from render_agent_package import render_agent_package


@pytest.fixture(autouse=True)
def _release_keys_are_there(monkeypatch):
    """The shipped key file is empty until the key ceremony, and then nothing renders (test_release_keys.py)."""
    monkeypatch.setattr("render_agent_package.key_problem", lambda _folder: None)


# ── Fixtures ──────────────────────────────────────────────────

def _make_store(token: str = "test-token-123") -> MagicMock:
    """Return a fully mocked AgentStore."""
    store              = MagicMock()
    store.bucket       = "test-bucket"
    store.region       = "us-east-1"
    store.generate_otp.return_value = "123456"
    store.hash_otp.return_value     = "$2b$12$fakehash"
    store.create_package.return_value = token
    store.get_presigned_urls.return_value = {
        "installer_url":  "https://s3.example.com/installer",
        "meta_url":       "https://s3.example.com/meta",
        "status_put_url": "https://s3.example.com/status",
    }
    store._put = MagicMock(return_value=True)
    return store


def _make_renderer() -> MagicMock:
    """Return a renderer mock that returns a templated string."""
    renderer        = MagicMock()
    renderer.render = MagicMock(return_value="#!/bin/bash\n# rendered script\n")
    return renderer


# ── Tests ──────────────────────────────────────────────────────

def test_successful_package_generation_mac():
    """Happy path: mac package is generated and result contains OTP + URLs."""
    store    = _make_store()
    renderer = _make_renderer()

    result = render_agent_package(
        recipient_name  = "Jane Smith",
        recipient_email = "jane@example.com",
        os_type         = "mac",
        store           = store,
        renderer        = renderer,
        send_email      = False,
    )

    assert result["success"] is True
    assert result["otp"] == "123456"
    assert result["token"] == "test-token-123"
    assert "installer_url" in result
    assert "meta_url" in result


def test_successful_package_generation_windows():
    """Windows platform selects .ps1 template."""
    store    = _make_store()
    renderer = _make_renderer()

    result = render_agent_package(
        recipient_name  = "Bob Jones",
        recipient_email = "bob@example.com",
        os_type         = "windows",
        store           = store,
        renderer        = renderer,
        send_email      = False,
    )

    assert result["success"] is True
    # _put should be called for the re-rendered .ps1
    final_put_calls = [str(c) for c in store._put.call_args_list]
    assert any("ps1" in c for c in final_put_calls)


def test_unsupported_os_type_returns_error():
    """Unknown os_type must fail fast without touching S3."""
    store    = _make_store()
    renderer = _make_renderer()

    result = render_agent_package(
        recipient_name  = "Test",
        recipient_email = "test@example.com",
        os_type         = "freebsd",
        store           = store,
        renderer        = renderer,
        send_email      = False,
    )

    assert result["success"] is False
    assert "freebsd" in result["error"]
    store.create_package.assert_not_called()


def test_s3_upload_failure_returns_error():
    """When create_package returns None, result must indicate failure."""
    store              = _make_store()
    store.create_package.return_value = None
    renderer           = _make_renderer()

    result = render_agent_package(
        recipient_name  = "Test",
        recipient_email = "test@example.com",
        os_type         = "linux",
        store           = store,
        renderer        = renderer,
        send_email      = False,
    )

    assert result["success"] is False
    assert "S3" in result["error"] or "upload" in result["error"].lower()


def test_renderer_called_five_times_for_real_urls():
    """
    Template is rendered five times today:
      1. Pre-render .sh with placeholder context to mint the token.
      2. Render final .sh with real presigned URLs.
      3. Render final .ps1 with the same real URLs.
      4. Render uninstall_agent.sh with token baked in.
      5. Render uninstall_agent.ps1 with token baked in.
    History: assertion was == 2 (pre-ps1), then == 3 (pre-uninstall),
    now == 5 after uninstall scripts were added to render_agent_package.py.
    """
    store    = _make_store(token="abc-def-123")
    renderer = _make_renderer()

    render_agent_package(
        recipient_name  = "Alice",
        recipient_email = "alice@example.com",
        os_type         = "mac",
        store           = store,
        renderer        = renderer,
        send_email      = False,
    )

    assert renderer.render.call_count == 5
    # Call 2 (.sh with real URLs) must carry the real token and META_URL.
    second_ctx = renderer.render.call_args_list[1][0][1]
    assert second_ctx["TOKEN"] == "abc-def-123"
    assert second_ctx["META_URL"] == "https://s3.example.com/meta"


# ── Regression: nested here-string terminator (GSD install failure, 2026-11-11) ──
#
# Uses the REAL agent_renderer + REAL templates/scripts on disk (not the
# dummy-string renderer mock above) because the bug only exists in how the
# actual setup_agent.ps1.template text interacts with scan.ps1's own embedded
# here-string -- a mocked renderer can't exercise it.

import base64
import re as _re

from store import agent_renderer as _real_agent_renderer  # noqa: E402
from render_agent_package import TEMPLATE_DIR  # noqa: E402
from scan_fragment_loader import load_scan_fragments  # noqa: E402


def _make_real_store(token: str = "real-token-456") -> MagicMock:
    store = MagicMock()
    store.bucket = "test-bucket"
    store.region = "us-east-1"
    store.generate_otp.return_value = "123456"
    store.hash_otp.return_value = "$2b$12$fakehash"
    store.create_package.return_value = token
    store.get_presigned_urls.return_value = {
        "installer_url": "https://example.com/installer?X-Amz-Signature=deadbeef",
        "meta_url": "https://example.com/meta?X-Amz-Signature=deadbeef",
        "status_put_url": "https://example.com/status?X-Amz-Signature=deadbeef",
        "heartbeat_put_url": "https://example.com/heartbeat?X-Amz-Signature=deadbeef",
        "scan_put_url": "https://example.com/scan?X-Amz-Signature=deadbeef",
        "authorized_get_url": "https://example.com/auth?X-Amz-Signature=deadbeef",
        "urls_refresh_url": "https://example.com/refresh?X-Amz-Signature=deadbeef",
    }
    store.write_url_bundle.return_value = None
    put_calls = {}
    store._put = MagicMock(side_effect=lambda key, body, content_type: put_calls.__setitem__(key, body))
    store._put_calls = put_calls
    return store


def test_windows_render_does_not_leak_nested_herestring_terminator():
    """scan.ps1 writes its own INLINE_SCAN_PYTHON payload to disk via
    `@' ... '@ | Set-Content ...` so it can also run standalone (see
    apply_update.*'s update bundle). PowerShell's single-quoted here-string
    has no nesting concept: when scan.ps1's content used to be spliced into
    setup_agent.ps1.template's OUTER {{INLINE_SCAN_PS1}} here-string, that
    inner closing '@ line prematurely terminated the OUTER here-string, and
    everything rendered after it (including log_rotate.py) was then parsed
    as literal top-level PowerShell instead of string data. Confirmed live
    against a real install attempt (GSD, 2026-11-11): the downloaded
    installer failed with "Unexpected token '}'" and "'from' keyword is
    not supported" cascades despite being byte-for-byte what the server
    rendered.

    Fixed by base64-encoding every per-device script for the splice
    (decoded via [System.Convert]::FromBase64String +
    [System.IO.File]::WriteAllBytes in the template) instead of using a
    literal here-string -- base64 has no "line starts with '@" landmine at
    all, in either direction. An EARLIER attempted fix (reverted) instead
    added a leading space to any embedded '@-starting line before splicing
    it into the here-string; that defused the OUTER installer but broke
    scan.ps1 ITSELF once installed, since the exact same modified text is
    what gets written to disk as scan.ps1 -- caught in review on PatronAI#80
    before merge. See test_scan_ps1_written_to_disk_byte_identical_to_source
    below for the regression test targeting that specific failure mode.
    """
    store = _make_real_store()

    result = render_agent_package(
        recipient_name="Regression Test",
        recipient_email="regression@example.com",
        os_type="windows",
        store=store,
        renderer=_real_agent_renderer,
        send_email=False,
    )

    assert result["success"] is True

    ps1_key = next(k for k in store._put_calls if k.endswith("setup_agent.ps1"))
    rendered = store._put_calls[ps1_key].decode("utf-8-sig")

    # Only the static run_hidden.vbs launcher (hand-written directly in the
    # template, no {{INLINE_*}} placeholder inside it) should remain as a
    # literal here-string -- every per-device script section must now
    # decode-and-write via base64 instead.
    herestring_bodies = _re.findall(r"@'\r?\n(.*?)\r?\n'@", rendered, flags=_re.S)
    assert len(herestring_bodies) == 1, (
        f"expected exactly one literal here-string (run_hidden.vbs), found {len(herestring_bodies)}"
    )
    assert "WScript.Shell" in herestring_bodies[0]

    # log_rotate.py's content -- the part that visibly broke -- must be
    # recoverable from its base64 payload.
    m = _re.search(
        r'\$LogRotateScript,\s*\r?\n\s*\[System\.Convert\]::FromBase64String\("([^"]+)"\)',
        rendered,
    )
    assert m, "could not find the log_rotate.py base64 payload in the rendered installer"
    assert b"from __future__ import annotations" in base64.b64decode(m.group(1))


def test_scan_ps1_written_to_disk_byte_identical_to_source():
    """The review finding that caught the first attempted fix (PatronAI#80,
    reviewer ahsan876): a fix that modifies the TEXT being spliced into the
    outer installer also modifies what gets written to scan.ps1 on the
    target machine, since {{INLINE_SCAN_PS1}} IS scan.ps1's installed
    content. That earlier (reverted) fix added a leading space to scan.ps1's
    own internal closing '@ delimiter, which stopped the OUTER installer
    from breaking but broke scan.ps1's OWN here-string instead once
    installed -- $PyTmp would never be created, so the Python scan payload
    would never run, silently and permanently (scan.ps1 fires every 30 min
    via Task Scheduler).

    Base64 has no such tradeoff: decoding it reproduces scan.ps1's bytes
    with ZERO transformation, so this asserts byte-for-byte equality against
    the source file on disk, not just "looks plausible".
    """
    store = _make_real_store()

    result = render_agent_package(
        recipient_name="Regression Test",
        recipient_email="regression@example.com",
        os_type="windows",
        store=store,
        renderer=_real_agent_renderer,
        send_email=False,
    )
    assert result["success"] is True

    ps1_key = next(k for k in store._put_calls if k.endswith("setup_agent.ps1"))
    rendered = store._put_calls[ps1_key].decode("utf-8-sig")

    m = _re.search(
        r'\$ScanScript,\s*\r?\n\s*\[System\.Convert\]::FromBase64String\("([^"]+)"\)',
        rendered,
    )
    assert m, "could not find the scan.ps1 base64 payload in the rendered installer"
    installed_scan_bytes = base64.b64decode(m.group(1))

    scan_path = TEMPLATE_DIR / "scan.ps1"
    expected_scan_bytes = scan_path.read_text(encoding="utf-8").replace(
        "{{INLINE_SCAN_PYTHON}}", load_scan_fragments(TEMPLATE_DIR)
    ).encode("utf-8-sig")

    assert installed_scan_bytes == expected_scan_bytes
    # And specifically, byte-for-byte includes its own internal closing
    # delimiter completely untouched -- the exact thing the earlier fix broke.
    assert b"\r\n'@ | Set-Content -Path $PyTmp -Encoding UTF8" in installed_scan_bytes \
        or b"\n'@ | Set-Content -Path $PyTmp -Encoding UTF8" in installed_scan_bytes


def test_heartbeat_fallback_uses_customer_hub_not_giggso_domain():
    """RCA (2026-12-17, Enphase): a self-hosted customer using IAM-role
    (instance-role) S3 credentials hit ExpiredToken on their presigned URLs
    within hours, far short of the 7-day TTL requested, because a presigned
    URL's real validity is capped by its SIGNING credentials' own lifetime,
    not just ExpiresIn. heartbeat.sh/.ps1's url-refresh fallback was then
    hardcoded to patronai.giggso.com -- now permanently deleted, so every
    affected device would retry a dead host forever with zero recovery.

    Fix: heartbeat.sh/.ps1 stay 100% generic (still shipped verbatim by the
    self-update bundle, see build_agent_update_bundle.py's _UNRESOLVED_RE
    guard -- a baked-in {{...}} placeholder in either file would break every
    customer's NEXT self-update). The fallback target instead comes from a
    local file (hub_base_url / hub_base_url.txt) written once at install
    time from CUSTOMER_DOMAIN, so it always points at THIS customer's own
    Hub -- works identically for IAM-role and IAM-user storage, and never
    calls any Giggso-owned domain.
    """
    # test_retina_link_by_identity.py sets RAVEN_HUB_URL globally at import
    # time (os.environ.setdefault), so it may already be set by the time
    # this test runs in the full suite -- explicitly cleared here (and
    # restored in finally, not just deleted) so this test's expectation of
    # the standalone/no-prefix case holds regardless of test run order.
    _prior_customer_domain = os.environ.get("CUSTOMER_DOMAIN")
    _prior_raven_hub_url = os.environ.get("RAVEN_HUB_URL")
    os.environ["CUSTOMER_DOMAIN"] = "ravenhub.example-customer.test"
    os.environ.pop("RAVEN_HUB_URL", None)
    try:
        store = _make_real_store()
        result = render_agent_package(
            recipient_name="Regression Test",
            recipient_email="regression2@example.com",
            os_type="mac",
            store=store,
            renderer=_real_agent_renderer,
            send_email=False,
        )
    finally:
        if _prior_customer_domain is None:
            os.environ.pop("CUSTOMER_DOMAIN", None)
        else:
            os.environ["CUSTOMER_DOMAIN"] = _prior_customer_domain
        if _prior_raven_hub_url is None:
            os.environ.pop("RAVEN_HUB_URL", None)
        else:
            os.environ["RAVEN_HUB_URL"] = _prior_raven_hub_url

    assert result["success"] is True
    sh_key = next(k for k in store._put_calls if k.endswith("setup_agent.sh"))
    rendered = store._put_calls[sh_key].decode("utf-8")

    assert 'HUB_BASE_URL="https://ravenhub.example-customer.test"' in rendered
    assert 'echo "$HUB_BASE_URL"       > "$AGENT_DIR/hub_base_url"' in rendered
    # The inlined heartbeat.sh itself must stay generic -- no customer value
    # baked directly into it, and definitely no hardcoded Giggso domain.
    heartbeat_src = (TEMPLATE_DIR / "heartbeat.sh").read_text(encoding="utf-8")
    assert "patronai.giggso.com" not in heartbeat_src
    assert "ravenhub.example-customer.test" not in heartbeat_src
    assert '$(cat "$AGENT_DIR/hub_base_url"' in heartbeat_src


def test_heartbeat_sh_and_ps1_have_no_hardcoded_giggso_domain():
    """Belt-and-suspenders: neither per-device script -- which the
    self-update bundle ships verbatim, unmodified, to every existing
    customer -- may ever hardcode a Giggso-owned domain again."""
    for fname in ("heartbeat.sh", "heartbeat.ps1"):
        content = (TEMPLATE_DIR / fname).read_text(encoding="utf-8")
        assert "patronai.giggso.com" not in content, f"{fname} still hardcodes the dead Giggso domain"


def test_write_url_bundle_backfills_hub_base_url_for_existing_devices():
    """Review finding (PatronAI#110, Vasumathi-Ravi): hub_base_url is written
    ONLY at install time by setup_agent.sh/.ps1.template. apply_update.*
    replaces heartbeat.* and the version file but never other local files
    (by design -- see its own header comment), so a device installed BEFORE
    this fix would self-update to the new heartbeat.* and still have no
    hub_base_url file, silently keeping the no-fallback behavior forever.

    Fix: agent_store.write_url_bundle() (used by BOTH the daily
    url_refresh_loop's urls.json AND the live /agent/url-refresh/{token} API
    fallback) now includes hub_base_url in the bundle it mints, and
    heartbeat.*'s bundle-processing step writes it locally whenever present
    -- on either a successful primary refresh or the API fallback. Any
    device whose primary refresh still works self-heals automatically,
    with zero reinstall, well before it would ever need the fallback.
    """
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
    from store.agent_store import AgentStore

    # See the matching note in test_heartbeat_fallback_uses_customer_hub_not_
    # giggso_domain above -- RAVEN_HUB_URL may already be set globally by
    # test_retina_link_by_identity.py depending on run order.
    _prior_customer_domain = os.environ.get("CUSTOMER_DOMAIN")
    _prior_raven_hub_url = os.environ.get("RAVEN_HUB_URL")
    os.environ["CUSTOMER_DOMAIN"] = "ravenhub.example-customer.test"
    os.environ.pop("RAVEN_HUB_URL", None)
    try:
        store = AgentStore.__new__(AgentStore)
        store.bucket = "test-bucket"
        store.s3 = MagicMock()
        store.s3.generate_presigned_url.return_value = "https://s3.example.com/signed"
        store.get_update_settings = MagicMock(return_value={"auto_update_enabled": False, "latest_agent_version": ""})
        put_calls = {}
        store._put = MagicMock(side_effect=lambda key, body, content_type: put_calls.__setitem__(key, body))

        ok = store.write_url_bundle("existing-device-token", "mac")
    finally:
        if _prior_customer_domain is None:
            os.environ.pop("CUSTOMER_DOMAIN", None)
        else:
            os.environ["CUSTOMER_DOMAIN"] = _prior_customer_domain
        if _prior_raven_hub_url is None:
            os.environ.pop("RAVEN_HUB_URL", None)
        else:
            os.environ["RAVEN_HUB_URL"] = _prior_raven_hub_url

    assert ok is True
    key = next(k for k in put_calls if k.endswith("urls.json"))
    bundle = json.loads(put_calls[key])
    assert bundle["hub_base_url"] == "https://ravenhub.example-customer.test"


def test_heartbeat_fallback_path_is_deployment_agnostic():
    """Review finding (PatronAI#110): heartbeat.sh/.ps1 ship verbatim to
    EVERY customer, but the two reverse-proxy layouts disagree on the path
    prefix for this same API -- a Raven-bundled install (giggsosetup)
    exposes it under /patronai/agent/, while a standalone PatronAI install
    (this repo's own ghost-ai-scanner/nginx/nginx.conf) exposes it at the
    bare root, /agent/. Hardcoding either prefix into heartbeat.* breaks the
    other deployment type.

    Fix: the prefix lives in hub_base_url itself (see agent_store.py's
    _hub_base_url()), decided once at mint time from RAVEN_HUB_URL -- only
    ever set on a Raven-bundled install. heartbeat.*'s own request path
    stays the one literal both layouts agree on: /agent/url-refresh/{token}.
    """
    for fname in ("heartbeat.sh", "heartbeat.ps1"):
        content = (TEMPLATE_DIR / fname).read_text(encoding="utf-8")
        assert "/agent/url-refresh/" in content
        assert "/patronai/agent/url-refresh/" not in content, (
            f"{fname} must not hardcode the /patronai prefix -- it belongs in hub_base_url itself"
        )


def test_hub_base_url_adds_patronai_prefix_only_when_raven_bundled():
    """RAVEN_HUB_URL is only ever set on a Raven-bundled install (set in
    .env by setup.sh, never present in this repo's own docker-compose.yml/
    docker-compose.dev.yml for a standalone install) -- confirmed via a
    repo-wide grep. Used here as the signal for which reverse-proxy prefix
    this deployment needs.
    """
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
    from store.agent_store import _hub_base_url

    _prior_customer_domain = os.environ.get("CUSTOMER_DOMAIN")
    _prior_raven_hub_url = os.environ.get("RAVEN_HUB_URL")
    os.environ["CUSTOMER_DOMAIN"] = "ravenhub.example-customer.test"
    os.environ.pop("RAVEN_HUB_URL", None)
    try:
        assert _hub_base_url() == "https://ravenhub.example-customer.test"

        os.environ["RAVEN_HUB_URL"] = "http://raven-backend:8080"
        assert _hub_base_url() == "https://ravenhub.example-customer.test/patronai"
    finally:
        if _prior_customer_domain is None:
            os.environ.pop("CUSTOMER_DOMAIN", None)
        else:
            os.environ["CUSTOMER_DOMAIN"] = _prior_customer_domain
        if _prior_raven_hub_url is None:
            os.environ.pop("RAVEN_HUB_URL", None)
        else:
            os.environ["RAVEN_HUB_URL"] = _prior_raven_hub_url


# ── The signed updater's files (auto-update Phase 7 slice 5, Odoo task 20138) ──

_UPDATER_FILES = ("patronai_update.py", "product_update_core.py", "raven_ed25519.py")


def _rendered_installer(os_type: str, suffix: str) -> str:
    store = _make_real_store()
    result = render_agent_package(recipient_name="Updater Test", recipient_email="updater@example.com",
                                  os_type=os_type, store=store, renderer=_real_agent_renderer, send_email=False)
    assert result["success"] is True
    key = next(k for k in store._put_calls if k.endswith(suffix))
    return store._put_calls[key].decode("utf-8-sig")


def test_sh_installer_writes_the_signed_updater_byte_for_byte(tmp_path):
    """The block that writes the updater's files, run for real: each file
    matches agent/install/ exactly (so the module still matches PINS.json),
    the shipped keys are merged and the device ID is made."""
    import hashlib
    import shutil
    import subprocess

    if not shutil.which("bash"):
        pytest.skip("needs bash")
    rendered = _rendered_installer("mac", "setup_agent.sh")
    start = rendered.index('cat > "$AGENT_DIR/patronai_update.py"')
    end = rendered.index('rm -f "$_INCOMING_KEYS"', start)
    block = rendered[start:end] + 'rm -f "$_INCOMING_KEYS"\n'
    agent = tmp_path / ".patronai"
    agent.mkdir()
    done = subprocess.run(["bash", "-c", block], env={**os.environ, "AGENT_DIR": str(agent)},
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    for name in _UPDATER_FILES:
        assert (agent / name).read_bytes() == (TEMPLATE_DIR / name).read_bytes(), name
    pins = (TEMPLATE_DIR / "PINS.json").read_text()
    assert hashlib.sha256((agent / "product_update_core.py").read_bytes()).hexdigest() in pins
    shipped = json.loads((TEMPLATE_DIR / "agent-trusted-keys.json").read_text())
    if shipped["keys"]:
        trusted = json.loads((agent / "trusted_keys.json").read_text())
        assert {k["key_id"] for k in shipped["keys"]} <= {k["key_id"] for k in trusted["keys"]}
    else:
        # Until the key ceremony fills the shipped file (D7), merge-keys
        # refuses it and the machine trusts no key: every offer is refused.
        assert not (agent / "trusted_keys.json").exists()
    assert len((agent / "device_id").read_text().strip()) >= 32
    assert not (agent / ".agent-trusted-keys.incoming.json").exists()


def test_sh_installer_keeps_the_updater_after_apply_update():
    rendered = _rendered_installer("mac", "setup_agent.sh")
    assert rendered.index("APPLY_UPDATE_EOF") < rendered.index('cat > "$AGENT_DIR/patronai_update.py"')
    for marker in ("PATRONAI_UPDATE_EOF", "PRODUCT_UPDATE_CORE_EOF", "RAVEN_ED25519_EOF", "AGENT_TRUSTED_KEYS_EOF"):
        assert rendered.count(f"\n{marker}\n") == 1, marker
    assert "{{" not in rendered[rendered.index("APPLY_UPDATE_EOF"):rendered.index('rm -f "$_INCOMING_KEYS"')]


def test_ps1_installer_writes_the_signed_updater_byte_for_byte():
    """No BOM, unlike the other base64 scripts: the module reads JSON as
    plain UTF-8, and the module must match PINS.json."""
    rendered = _rendered_installer("windows", "setup_agent.ps1")
    section = rendered[rendered.index("The signed updater's own files"):rendered.index("Remove-Item -Path $IncomingKeys")]
    payloads = [base64.b64decode(m) for m in _re.findall(r'FromBase64String\("([^"]+)"\)', section)]
    expected = [(TEMPLATE_DIR / name).read_bytes() for name in (*_UPDATER_FILES, "agent-trusted-keys.json")]
    assert payloads == expected
    assert not any(p.startswith(b"\xef\xbb\xbf") for p in payloads)
