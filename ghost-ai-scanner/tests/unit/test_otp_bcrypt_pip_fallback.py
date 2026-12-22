# =============================================================
# FILE: tests/unit/test_otp_bcrypt_pip_fallback.py
# VERSION: 1.0.0
# UPDATED: 2026-12-22
# OWNER: Giggso Inc
# PURPOSE: Regression guard for PatronAI#113 (the "Invalid OTP" misreport
#          caused by a failed `pip install bcrypt`) and the follow-up
#          raven-pr-review findings on that PR. Exercises the actual
#          `_pip_install_bcrypt` shell function extracted from
#          setup_agent.sh.template against a fake `pip` so template drift
#          breaks this test instead of silently regressing:
#            - a non-certificate pip failure never triggers the
#              --trusted-host retry (template drift could widen the gate)
#            - a certificate-verify failure, with
#              PATRONAI_ALLOW_INSECURE_PYPI unset/not "1", also does NOT
#              retry insecurely (the opt-in gate added after the second
#              review pass)
#            - a certificate-verify failure WITH
#              PATRONAI_ALLOW_INSECURE_PYPI=1 does retry with
#              --trusted-host, and only then
#            - a plain successful install never invokes the fallback at all
# =============================================================

import os
import re
import stat
import subprocess
import textwrap
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_TEMPLATE = _ROOT / "agent" / "install" / "setup_agent.sh.template"


def _extract_pip_install_bcrypt(template_text: str) -> str:
    """Pull `_BCRYPT_SPEC`, `_TRUSTED_HOSTS` and `_pip_install_bcrypt()`
    out of the template verbatim, so this test exercises the real
    function body rather than a hand-copied re-implementation."""
    m = re.search(
        r"^_BCRYPT_SPEC=.*?\n_pip_install_bcrypt\(\) \{.*?\n\}\n",
        template_text,
        re.DOTALL | re.MULTILINE,
    )
    if not m:
        raise RuntimeError(
            "Could not locate _pip_install_bcrypt() in setup_agent.sh.template - "
            "template drift may have broken this regression harness."
        )
    return m.group(0)


@pytest.fixture(scope="module")
def pip_install_bcrypt_src() -> str:
    return _extract_pip_install_bcrypt(_TEMPLATE.read_text(encoding="utf-8"))


def _write_fake_pip(tmp_path: Path, first_call_behavior: str) -> "tuple[Path, Path]":
    """A fake `pip` that fails its first `install` call per
    `first_call_behavior` ("cert", "network", or "ok"), and always
    succeeds a second call that carries --trusted-host. Records every
    invocation's args, one line per call, to calls.log. Returns
    (calls_log, fake_pip_path)."""
    calls_log = tmp_path / "calls.log"
    if first_call_behavior == "cert":
        first_failure_stderr = (
            "ERROR: Could not install packages due to an OSError: "
            "HTTPSConnectionPool(host='pypi.org', port=443): Max retries exceeded "
            "with url: /simple/bcrypt/ (Caused by SSLError(SSLCertVerificationError"
            "(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
            "self-signed certificate in certificate chain')))"
        )
    elif first_call_behavior == "network":
        first_failure_stderr = (
            "ERROR: Could not find a version that satisfies the requirement "
            "bcrypt>=4.0.0,<5.0.0 (no matching distribution found, network unreachable)"
        )
    else:
        first_failure_stderr = None

    # calls_log must be passed to bash as a POSIX path - a raw Windows path
    # (C:\...\calls.log) breaks the >> redirect under Git Bash, since bash
    # does not treat backslashes as separators (caught by raven-pr-review).
    calls_log_posix = calls_log.as_posix()
    fake_pip = tmp_path / "pip"
    fake_pip.write_text(
        textwrap.dedent(
            f"""\
            #!/usr/bin/env bash
            echo "$@" >> "{calls_log_posix}"
            if printf '%s\\n' "$@" | grep -q -- "--trusted-host"; then
              exit 0
            fi
            {"echo " + repr(first_failure_stderr) + " >&2; exit 1" if first_failure_stderr else "exit 0"}
            """
        )
    )
    fake_pip.chmod(fake_pip.stat().st_mode | stat.S_IEXEC)
    return calls_log, fake_pip


def _run(src: str, calls_log: Path, fake_pip: Path, env_extra: str = "") -> subprocess.CompletedProcess:
    # Pass the fake pip's full path as $1 rather than relying on PATH lookup -
    # keeps this test from depending on how "pip"/"bash" happen to resolve on
    # the machine running it (this harness, like test_hook_chain_reinstall.py,
    # only needs bash itself to resolve correctly, which the existing tests
    # already depend on).
    fake_pip_posix = fake_pip.as_posix()
    script = textwrap.dedent(
        f"""
        set -uo pipefail
        _info() {{ :; }}
        {src}
        unset PATRONAI_ALLOW_INSECURE_PYPI
        {env_extra}
        _pip_install_bcrypt "{fake_pip_posix}"
        echo "RC=$?"
        """
    )
    # Start from a clean env rather than passing the caller's through: a
    # developer with PATRONAI_ALLOW_INSECURE_PYPI=1 already exported in their
    # shell would otherwise make test_cert_failure_without_opt_in_... fail
    # (caught by raven-pr-review). The explicit `unset` above is the real
    # belt-and-suspenders guard; this is the second layer.
    env = {k: v for k, v in os.environ.items() if k != "PATRONAI_ALLOW_INSECURE_PYPI"}
    return subprocess.run(
        ["bash", "-c", script],
        capture_output=True, text=True, timeout=15, env=env,
    )


def test_network_failure_never_retries_with_trusted_host(pip_install_bcrypt_src, tmp_path):
    calls_log, fake_pip = _write_fake_pip(tmp_path, "network")
    result = _run(pip_install_bcrypt_src, calls_log, fake_pip)
    assert "RC=1" in result.stdout, result.stdout + result.stderr
    calls = calls_log.read_text().splitlines()
    assert len(calls) == 1, f"expected exactly one pip call for a non-cert failure, got: {calls}"
    assert "--trusted-host" not in calls[0]


def test_cert_failure_without_opt_in_does_not_retry_insecurely(pip_install_bcrypt_src, tmp_path):
    calls_log, fake_pip = _write_fake_pip(tmp_path, "cert")
    result = _run(pip_install_bcrypt_src, calls_log, fake_pip)  # PATRONAI_ALLOW_INSECURE_PYPI unset
    assert "RC=1" in result.stdout, result.stdout + result.stderr
    calls = calls_log.read_text().splitlines()
    assert len(calls) == 1, (
        f"a cert failure must NOT auto-retry with --trusted-host unless "
        f"PATRONAI_ALLOW_INSECURE_PYPI=1 is set, got: {calls}"
    )


def test_cert_failure_with_opt_in_retries_with_trusted_host(pip_install_bcrypt_src, tmp_path):
    calls_log, fake_pip = _write_fake_pip(tmp_path, "cert")
    result = _run(
        pip_install_bcrypt_src, calls_log, fake_pip,
        env_extra='export PATRONAI_ALLOW_INSECURE_PYPI="1"',
    )
    assert "RC=0" in result.stdout, result.stdout + result.stderr
    calls = calls_log.read_text().splitlines()
    assert len(calls) == 2, f"expected a plain attempt then a --trusted-host retry, got: {calls}"
    assert "--trusted-host" not in calls[0]
    assert "--trusted-host" in calls[1]


def test_plain_success_never_invokes_fallback(pip_install_bcrypt_src, tmp_path):
    calls_log, fake_pip = _write_fake_pip(tmp_path, "ok")
    result = _run(pip_install_bcrypt_src, calls_log, fake_pip)
    assert "RC=0" in result.stdout, result.stdout + result.stderr
    calls = calls_log.read_text().splitlines()
    assert len(calls) == 1, f"a successful first attempt must not trigger any retry, got: {calls}"
