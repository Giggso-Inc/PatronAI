# =============================================================
# FILE: tests/unit/test_signed_apply_update_windows.py
# VERSION: 1.1.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: Static checks of the Windows side of the signed PatronAI updater
#          (auto-update Phase 7 slice 5b, Odoo task 20138). CI runs Linux
#          only, so apply_update.ps1 is checked against apply_update.sh,
#          which test_signed_apply_update.py runs for real: the same module
#          and helper commands in the same order, the same reasons and log
#          types, the token only in a header, no redirects, every download
#          with -UseBasicParsing; heartbeat.ps1 and scan.ps1 log UTC lines
#          and scan.ps1 logs its upload; the installer writes the updater and
#          gives the update task 15 minutes. Phase 8 (the bootstrap,
#          design.md slice 6): heartbeat.ps1 stages and installs the signed
#          updater as heartbeat.sh does; apply_update.ps1 adopts and handles
#          the bootstrap's probation as apply_update.sh does
#          (test_patronai_bootstrap.py runs those for real).
# =============================================================
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / "agent" / "install"
PS1 = (INSTALL / "apply_update.ps1").read_text(encoding="utf-8")
SH = (INSTALL / "apply_update.sh").read_text(encoding="utf-8")
TEMPLATE = (INSTALL / "setup_agent.ps1.template").read_text(encoding="utf-8")


def _code(text: str) -> str:
    """The script without its comment lines and trailing comments (roughly: enough for these checks)."""
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        lines.append(re.sub(r"\s+#\s[^\"']*$", "", line))
    return "\n".join(lines)


PS1_CODE, SH_CODE = _code(PS1), _code(SH)


def _body(code: str, start: str, end: str | None = None) -> str:
    begin = code.index(start)
    return code[begin:code.index(end, begin)] if end else code[begin:]


def _core_commands(code: str, windows: bool) -> list[str]:
    pattern = r'Invoke-Core "([a-z-]+)"' if windows else r'\bcore ([a-z-]+)'
    return re.findall(pattern, code)


def _helper_commands(code: str, windows: bool) -> list[str]:
    pattern = r'Invoke-Helper @\("([a-z-]+)"' if windows else r'\bhelper ([a-z-]+)'
    found = re.findall(pattern, code)
    if windows:
        found += ["get"] if '@("get", "--marked")' in code else []
        found += ["queue-report"] if '"queue-report"' in code else []
    return found


# ── the same run ─────────────────────────────────────────────────────────────

def test_the_same_module_and_helper_commands():
    assert set(_core_commands(PS1_CODE, True)) == set(_core_commands(SH_CODE, False))
    assert set(_helper_commands(PS1_CODE, True)) == set(_helper_commands(SH_CODE, False))


def test_the_main_run_goes_in_the_same_order():
    ps_main = _body(PS1_CODE, "function Invoke-Main")
    sh_main = _body(SH_CODE, "main() {")
    steps = [  # (PowerShell, bash) markers of each step of design section 3, in order
        ('Invoke-Core "device-id"', "core device-id"),
        ("Complete-InterruptedSwitch", "finish_interrupted_switch"),
        ("Send-Reports", "send_reports"),
        ("Watch-Probation", "watch_probation"),
        ("/agent/update-check?", "/agent/update-check?"),
        ('Invoke-Helper @("offer")', "helper offer"),
        ("Invoke-AdoptCurrent $planJson", 'adopt_current "$plan"'),
        ("state.probation.bootstrap", "state.probation.bootstrap"),
        ('Invoke-Core "check"', "core check"),
        ('Invoke-Core "window"', "core window"),
        ('"--file"', "--file"),
        ("Test-Bundle", "check-bundle"),
        ("Invoke-Switch", "do_switch"),
        ('Invoke-Core "switched"', "core switched"),
        ('Invoke-Core "merge-keys"', "core merge-keys"),
        ('Invoke-Helper @("prune"', "helper prune"),
    ]
    for main, column in ((ps_main, 0), (sh_main, 1)):
        places = [main.index(step[column]) for step in steps]
        assert places == sorted(places), [step[column] for step in steps]


def test_the_switch_checks_go_in_the_same_order():
    ps_switch = _body(PS1_CODE, "function Invoke-Switch", "function Undo-Switch")
    sh_switch = _body(SH_CODE, "do_switch() {", "undo_switch() {")
    ps_steps = ["backup_failed", 'Invoke-Core "journal-begin"', "Install-File", "Write-Version", "Test-NewUpdater",
                "Test-NewHeartbeat", "Start-Sleep", "Test-NewHeartbeat", "Test-NewScan"]
    sh_steps = ["backup_failed", "core journal-begin", "install_file", "write_version", "updater_ok",
                "until heartbeat_ok", "sleep", "scan_ok"]
    for text, steps in ((ps_switch, ps_steps), (sh_switch, sh_steps)):
        at, places = 0, []
        for step in steps:
            at = text.index(step, at) + 1
            places.append(at)
        assert places == sorted(places)


def _reasons(code: str) -> set[str]:
    known = r"(zip_invalid|bundle_incomplete|syntax_check_failed|backup_failed|install_failed|verify:updater|" \
            r"health:heartbeat|health:scan|switch_interrupted(?::journal_unreadable)?|download_failed|" \
            r"updater_files_missing|check_failed|release_blocked|build_not_newer|bootstrap:selfcheck)"
    return set(re.findall(known, code))


def test_the_same_reasons_and_log_types():
    assert _reasons(PS1_CODE) == _reasons(SH_CODE)
    for kind in ("update_failed", "update_success", "update_rolled_back", "scan_smoke_failed",
                 "update_restore_failed", "update_adopted", "bootstrap_known_good"):
        assert kind in PS1_CODE and kind in SH_CODE, kind


def test_old_files_are_no_longer_read():
    for name in ("pending_update.json", "last_update_attempt.json", "AttemptFile", "PendingFile"):
        assert name not in PS1_CODE and name not in SH_CODE, name


def test_the_same_limits():
    assert "$LockStaleSec = 7200" in PS1 and "LOCK_STALE_S=7200" in SH
    assert "$KeepBackups  = 3" in PS1 and "KEEP_BACKUPS=3" in SH
    assert "PATRONAI_HEARTBEAT_RETRY_S" in PS1 and "PATRONAI_HEARTBEAT_RETRY_S" in SH
    assert "$HeartbeatRetries = 3" in PS1 and "HEARTBEAT_RETRIES=3" in SH
    assert "$HeartbeatRetryS = 60" in PS1 and "PATRONAI_HEARTBEAT_RETRY_S:-60}" in SH
    assert '"--os", "windows"' in PS1 and "--os unix" in SH
    assert '"bundle-windows.zip"' in PS1 and '"bundle-unix.zip"' in SH
    assert "-lt 25" in PS1 and "-lt 25" in SH


def test_fields_come_back_marked():
    fields = _body(PS1_CODE, "function Get-Fields", "function Get-UpdateLock")
    assert '@("get", "--marked")' in fields and '$_.StartsWith("|")' in fields
    assert "ConvertFrom-Json" not in PS1_CODE.replace("Get-Content $LockFile -Raw -ErrorAction Stop | ConvertFrom-Json", "")


def test_windows_uses_python_not_python3():
    assert "Get-Command python " in PS1 and "python3" not in PS1_CODE


# ── the token, links and downloads ───────────────────────────────────────────

def _calls(code: str) -> list[str]:
    """Each Invoke-WebRequest call with its backtick continuations."""
    lines, calls = code.splitlines(), []
    for i, line in enumerate(lines):
        if "Invoke-WebRequest" not in line:
            continue
        call = [line]
        while call[-1].rstrip().endswith("`") and i + len(call) < len(lines):
            call.append(lines[i + len(call)])
        calls.append(" ".join(call))
    return calls


def test_the_token_goes_only_in_a_header_and_no_redirect_is_followed():
    calls = _calls(PS1_CODE)
    assert len(calls) == 3
    for call in calls:
        assert "-UseBasicParsing" in call
        uri = re.search(r"-Uri (\S+|\([^)]*\))", call).group(1)
        assert "Token" not in uri
    server = [call for call in calls if "X-PatronAI-Token" in call]
    assert len(server) == 2 and all("-MaximumRedirection 0" in call for call in server)
    assert PS1_CODE.count("$script:Token") == len(re.findall(r"\$script:Token\b", PS1_CODE))
    for line in PS1_CODE.splitlines():
        if "$script:Token" in line:
            assert "X-PatronAI-Token" in line or "$script:Token = " in line or "-not $script:Token" in line, line


def _catch_bodies(code: str) -> list[str]:
    bodies = []
    for found in re.finditer(r"\bcatch\b\s*(\[[^\]]+\]\s*)?\{", code):
        depth, at = 1, found.end()
        while depth and at < len(code):
            depth += {"{": 1, "}": -1}.get(code[at], 0)
            at += 1
        bodies.append(code[found.end():at - 1])
    return bodies


def test_no_error_message_or_link_reaches_the_log():
    """An error's message can carry a link (AC-9): no catch block reads it."""
    bodies = _catch_bodies(PS1_CODE)
    assert len(bodies) >= 15
    assert not any("$_" in body or "$Error" in body for body in bodies)
    assert "Exception.Message" not in PS1
    for line in PS1_CODE.splitlines():
        if "Write-UpdateLog" in line and "function" not in line:
            assert "_url" not in line and "$plan" not in line and "Url" not in line, line


def test_lines_are_written_without_quotes_or_control_characters():
    assert "-replace '[\"\\\\\\x00-\\x1f]', ''" in PS1
    assert "tr -d '\"\\\\' | tr -d '\\000-\\037'" in SH


def test_ascii_lf_and_no_placeholder():
    raw = (INSTALL / "apply_update.ps1").read_bytes()
    assert raw.isascii() and b"\r" not in raw
    assert not re.search(r"\{\{\s*[A-Z0-9_]+\s*\}\}", PS1)


def test_the_new_heartbeat_runs_as_its_own_process():
    check = _body(PS1_CODE, "function Test-NewHeartbeat", "function Test-NewScan")
    assert "Start-Process" in check and "WaitForExit" in check and "& (Join-Path" not in check


def test_files_are_replaced_in_one_step_and_never_into_a_folder():
    install = _body(PS1_CODE, "function Install-File", "function Write-Version")
    assert "[System.IO.File]::Replace(" in install and "-PathType Container" in install
    assert '[ -d "$2" ] && return 1' in SH and 'mv -f "$tmp" "$2"' in SH


def test_the_lock_is_created_exclusively():
    assert "[System.IO.FileMode]::CreateNew" in PS1 and "set -o noclobber" in SH


# ── the bootstrap (Phase 8 slice 6) ──────────────────────────────────────────

def test_adopt_checks_the_same_way():
    ps_adopt = _body(PS1_CODE, "function Invoke-AdoptCurrent", "function Invoke-Switch")
    sh_adopt = _body(SH_CODE, "adopt_current() {", "do_switch() {")
    steps = [  # (PowerShell, bash), in order
        ("current.release", "current.release"),
        ("-ne $script:LocalVersion) { return }", '[ "$cur_version" = "$LOCAL_VERSION" ] || return 0'),
        ('Invoke-Helper @("bootstrap-state"', "helper bootstrap-state"),
        ('"--drop-copy"', "--drop-copy"),
        ("download_failed", "download_failed"),
        ('"--skip", $KeysName', '--skip "$KEYS_NAME"'),
        ('"--backup", $backup, "--since", $since', '--backup "$backup" --since "$since"'),
        ('Invoke-Core "adopt"', "core adopt"),
        ('"adopted"', "adopted)"),
        ("update_adopted", "update_adopted"),
        ('"already"', "already)"),
        ('Invoke-Core "block"', "core block"),
        ("Restore-Backup $backup", 'put_back "$backup"'),
        ('"bootstrap:selfcheck"', "bootstrap:selfcheck"),
        ('"--skip", $cur[0]', '--skip "$cur_release"'),
    ]
    for text, column in ((ps_adopt, 0), (sh_adopt, 1)):
        at, places = 0, []
        for step in steps:
            at = text.index(step[column], at) + 1
            places.append(at)
        assert places == sorted(places), column
    assert '$KeysName     = "agent-trusted-keys.json"' in PS1 and 'KEYS_NAME="agent-trusted-keys.json"' in SH
    assert '$zipName = "bundle-windows.zip"' in ps_adopt and "$script:Undone = $true" in ps_adopt


def test_an_undone_bootstrap_stops_the_run_and_probation_holds_other_releases():
    ps_main = _body(PS1_CODE, "function Invoke-Main")
    adopt = ps_main.index("Invoke-AdoptCurrent $planJson")
    assert ps_main.index("if (-not $installedRelease) {") < adopt
    assert adopt < ps_main.index("Send-Reports", adopt) < ps_main.index("if ($script:Undone) { return }", adopt)
    held = ps_main.index('if ((Get-Fields (Invoke-Core "state") @("state.probation.bootstrap"))[0] -eq "1") { return }')
    assert held < ps_main.index('if ($plan[0] -ne "1") { return }')
    assert '[ "$bootstrap_in_probation" = "1" ] && exit 0' in SH and '[ -n "$UNDONE" ] && exit 0' in SH


def test_probation_drops_the_pre_bootstrap_copy_as_bash_does():
    ps_watch = _body(PS1_CODE, "function Watch-Probation", "function Invoke-AdoptCurrent")
    sh_watch = _body(SH_CODE, "watch_probation() {", "adopt_current() {")
    assert '"spare", "bootstrap")' in ps_watch and "spare spare was_bootstrap bootstrap" in sh_watch
    assert 'if ($verdict[0] -eq "pass" -and $verdict[6] -eq "1") {' in ps_watch
    assert '"drop-copy", "--state-dir", $StateDir, "--path", $verdict[5]' in ps_watch
    assert 'if ($verdict[4] -like "bootstrap:*") { $null = Invoke-Helper @("drop-copy", "--state-dir", $StateDir, ' \
           '"--path", $verdict[3]) }' in ps_watch
    restored = ps_watch.index("if (Restore-Backup $verdict[3]) {")
    assert restored < ps_watch.index('-like "bootstrap:*"') < ps_watch.index("} else {", restored)
    assert sh_watch.count("helper drop-copy") == 2 and "bootstrap_known_good" in sh_watch


HB_PS1_RAW = (INSTALL / "heartbeat.ps1").read_bytes()
HB_PS1 = HB_PS1_RAW.decode("utf-8")
HB_SH = (INSTALL / "heartbeat.sh").read_text(encoding="utf-8")


def _step0(text: str) -> str:
    return text[text.index("# 0. The bootstrap"):text.index("# 1. Refresh URLs")]


def test_heartbeat_ps1_stages_and_installs_as_heartbeat_sh():
    step = _step0(HB_PS1)
    assert HB_PS1.index("if (-not (Test-Path $ConfigPath)) { exit 0 }") < HB_PS1.index("# 0. The bootstrap")
    assert step.isascii()
    code = _code(step)
    assert "[Math]::Min(400, $PaBytes.Length)" in code and '-notmatch "Signed releases only"' in code
    assert "Get-Command python -CommandType Application" in code and "python3" not in code
    assert '-Filter "patronai-update-extract-*"' in code and "$env:TEMP" in code
    assert code.count("-band $PaLink") == 2, "a junction is never followed, as bash skips a link"
    stage, install = code.index("bootstrap-stage --bundle"), code.index("bootstrap-install --state-dir")
    assert stage < install and code.count("--os windows") == 2
    assert 'Join-Path $AgentDir "_bootstrap_stage"' in code
    sh = HB_SH[HB_SH.index("Signed releases only") - 200:]
    assert "bootstrap-stage --bundle" in sh and "bootstrap-install --state-dir" in sh and "--os unix" in sh
    assert sh.index("bootstrap-stage --bundle") < sh.index("bootstrap-install --state-dir")


def test_heartbeat_ps1_step0_never_exits_or_throws():
    """Today's updater runs heartbeat.ps1 in-process: an exit here would end today's updater too."""
    code = _code(_step0(HB_PS1))
    assert not re.search(r"\bexit\b|\bthrow\b|\breturn\b|\bbreak\b", code)
    assert code.lstrip().startswith("$PaPrevEap = $ErrorActionPreference")
    assert code.rstrip().endswith("} catch { } finally { $ErrorActionPreference = $PaPrevEap }")
    assert code.count("try {") == 1 and "$null = & $PaPy.Source" in code and "2>$null" in code


def test_heartbeat_ps1_has_no_carriage_returns_or_bom():
    assert b"\r" not in HB_PS1_RAW and not HB_PS1_RAW.startswith(b"\xef\xbb\xbf")


# ── heartbeat.ps1 and scan.ps1 (S5-3) ────────────────────────────────────────

def test_heartbeat_ps1_logs_utc():
    text = (INSTALL / "heartbeat.ps1").read_text(encoding="utf-8")
    log_part = text[text.index("# 3. PUT"):]
    stamp = re.search(r'\$Ts = (.+)\n"\{`"ts`":`"\$Ts`",`"type`":`"heartbeat`"', log_part)
    assert stamp and "ToUniversalTime()" in stamp.group(1)


def test_scan_ps1_logs_each_upload_in_utc():
    text = (INSTALL / "scan.ps1").read_text(encoding="utf-8")
    upload = text[text.index("if ($Result) {"):]
    assert '`"type`":`"scan`",`"http_status`":$ScanStatus' in upload
    assert "$ScanStatus = [int]$Resp.StatusCode" in upload
    assert "$ScanStatus = [int]$_.Exception.Response.StatusCode" in upload
    assert "ToUniversalTime()" in upload and "-UseBasicParsing" in upload
    assert 'Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ"' not in text


def test_run_scan_sh_writes_the_same_line():
    sh = (INSTALL / "setup_agent.sh.template").read_text(encoding="utf-8")
    assert '\\"type\\":\\"scan\\",\\"http_status\\":\\$HTTP' in sh


# ── the installer (S5-6) ─────────────────────────────────────────────────────

def test_the_update_task_gets_fifteen_minutes():
    assert "function Register-PatronAITask($TaskName, $ScriptPath, $IntervalMinutes, $Desc, $LimitMinutes = 2)" \
        in TEMPLATE
    assert "-ExecutionTimeLimit (New-TimeSpan -Minutes $LimitMinutes)" in TEMPLATE
    update = [line for line in TEMPLATE.splitlines() if line.startswith('Register-PatronAITask "PatronAI-Update"')]
    assert len(update) == 1 and update[0].rstrip().endswith(" 15")
    others = [line for line in TEMPLATE.splitlines()
              if line.startswith("Register-PatronAITask ") and "PatronAI-Update" not in line]
    assert others and not any(line.rstrip().endswith(" 15") for line in others)


def test_the_installer_writes_the_updater_and_merges_the_keys():
    section = TEMPLATE[TEMPLATE.index("{{INLINE_APPLY_UPDATE_PS1}}"):TEMPLATE.index("# ── Write log-rotation script")]
    for key in ("PATRONAI_UPDATE_PY", "PRODUCT_UPDATE_CORE_PY", "RAVEN_ED25519_PY", "AGENT_TRUSTED_KEYS_JSON"):
        assert f'FromBase64String("{{{{INLINE_{key}_B64}}}}")' in section, key
    assert "merge-keys --incoming $IncomingKeys --state-dir $AgentDir --product patronai" in section
    assert "device-id --state-dir $AgentDir --product patronai" in section
    assert section.index("merge-keys") < section.index("Remove-Item -Path $IncomingKeys")
