$AgentDir    = Join-Path $env:USERPROFILE ".patronai"
$ConfigPath  = Join-Path $AgentDir "config.json"
$UrlFile     = Join-Path $AgentDir "heartbeat_url.txt"
$RefreshFile = Join-Path $AgentDir "urls_refresh_url.txt"
$Log         = Join-Path $AgentDir "agent.log"
if (-not (Test-Path $ConfigPath)) { exit 0 }
$Cfg = Get-Content $ConfigPath | ConvertFrom-Json

# 0. The bootstrap (auto-update Phase 8, Odoo task 20138), as heartbeat.sh does: while today's apply_update.ps1 (not
#    the signed updater) is in place, a bundle it unzipped into %TEMP% that carries the signed updater is staged
#    (today's updater runs this script in-process as its smoke test, so the bundle is still there), and a staged
#    updater is installed on a later run, once no update is running. patronai_update.py decides; this step only
#    calls it. Best-effort: it never stops the heartbeat and never exits (today's updater would exit with it).
$PaPrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $PaUpdater = Join-Path $AgentDir "apply_update.ps1"
    $PaHead = ""
    if (Test-Path -LiteralPath $PaUpdater -PathType Leaf) {
        $PaBytes = [System.IO.File]::ReadAllBytes($PaUpdater)
        $PaHead = [System.Text.Encoding]::ASCII.GetString($PaBytes, 0, [Math]::Min(400, $PaBytes.Length))
    }
    $PaPy = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($PaHead -and $PaHead -notmatch "Signed releases only" -and $PaPy) {
        $PaLink = [System.IO.FileAttributes]::ReparsePoint
        foreach ($PaBundle in @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter "patronai-update-extract-*" `
                                    -ErrorAction SilentlyContinue)) {
            if ($PaBundle.Attributes -band $PaLink) { continue }
            $PaHelper = Join-Path $PaBundle.FullName "patronai_update.py"
            if (Test-Path -LiteralPath $PaHelper -PathType Leaf) {
                $null = & $PaPy.Source $PaHelper bootstrap-stage --bundle $PaBundle.FullName --state-dir $AgentDir `
                    --os windows 2>$null
            }
        }
        $PaStage = Join-Path $AgentDir "_bootstrap_stage"
        $PaStaged = Join-Path $PaStage "patronai_update.py"
        if ((Test-Path -LiteralPath $PaStaged -PathType Leaf) -and -not ((Get-Item -LiteralPath $PaStage).Attributes -band $PaLink)) {
            $null = & $PaPy.Source $PaStaged bootstrap-install --state-dir $AgentDir --os windows 2>$null
        }
    }
} catch { } finally { $ErrorActionPreference = $PaPrevEap }

# 1. Refresh URLs from urls.json (best-effort).
if (Test-Path $RefreshFile) {
    $RefreshUrl = (Get-Content $RefreshFile).Trim()
    if ($RefreshUrl) {
        try {
            $Bundle = (Invoke-WebRequest -Uri $RefreshUrl -TimeoutSec 10 -UseBasicParsing).Content | ConvertFrom-Json
            if ($Bundle.heartbeat_put_url)  { $Bundle.heartbeat_put_url  | Set-Content -Path $UrlFile -Encoding UTF8 }
            if ($Bundle.scan_put_url)       { $Bundle.scan_put_url       | Set-Content -Path (Join-Path $AgentDir "scan_url.txt") -Encoding UTF8 }
            if ($Bundle.authorized_get_url) { $Bundle.authorized_get_url | Set-Content -Path (Join-Path $AgentDir "authorized_url.txt") -Encoding UTF8 }
            # Backfills hub_base_url.txt onto devices installed before this
            # field existed (2026-12-18 fix) — a device whose primary refresh
            # still works self-heals with zero reinstall, before it ever
            # needs the catch-block fallback below.
            if ($Bundle.hub_base_url) { $Bundle.hub_base_url | Set-Content -Path (Join-Path $AgentDir "hub_base_url.txt") -Encoding UTF8 }
            if ($Bundle.update_available) {
                # apply_update.ps1 (hourly task) picks this up - never applied
                # inline here, so a scheduled apply_update run can never read
                # heartbeat.ps1 half-replaced out from under this very process.
                $Bundle | Select-Object latest_agent_version, update_bundle_url, update_bundle_sha256 |
                    ConvertTo-Json | Set-Content -Path (Join-Path $AgentDir "pending_update.json") -Encoding UTF8
            }
        } catch {
            # urls_refresh_url.txt is itself a presigned URL with the same
            # TTL and nothing re-pushes a fresh one to this laptop — the
            # 2026-06 fleet heartbeat outage RCA. Fall back to the server's
            # token-authenticated refresh endpoint (no API key). This
            # script is generic and shipped verbatim to every customer via
            # the self-update bundle, so the fallback target is never baked
            # in here — it's read from a local file this customer's own
            # install wrote (hub_base_url.txt), never Giggso's own domain.
            try {
                $HubBaseFile = Join-Path $AgentDir "hub_base_url.txt"
                $HubBaseUrl = if (Test-Path $HubBaseFile) { (Get-Content $HubBaseFile).Trim() } else { "" }
                if (-not $HubBaseUrl) {
                    $__ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
                    "{`"ts`":`"$__ts`",`"type`":`"url_refresh_fallback_skipped`",`"reason`":`"hub_base_url not set`"}" | Add-Content -Path $Log -Encoding UTF8
                }
                if ($HubBaseUrl) {
                    # hub_base_url.txt already carries whatever path prefix
                    # this deployment's reverse proxy needs (e.g. a
                    # Raven-bundled install adds /patronai) -- set once at
                    # mint time by the server, which knows its own layout.
                    # This path itself stays the one literal every
                    # deployment shares.
                    $ServerUrl = "$HubBaseUrl/agent/url-refresh/$($Cfg.token)"
                    $Bundle = (Invoke-WebRequest -Uri $ServerUrl -TimeoutSec 10 -UseBasicParsing).Content | ConvertFrom-Json
                    if ($Bundle.heartbeat_put_url)  { $Bundle.heartbeat_put_url  | Set-Content -Path $UrlFile -Encoding UTF8 }
                    if ($Bundle.scan_put_url)       { $Bundle.scan_put_url       | Set-Content -Path (Join-Path $AgentDir "scan_url.txt") -Encoding UTF8 }
                    if ($Bundle.authorized_get_url) { $Bundle.authorized_get_url | Set-Content -Path (Join-Path $AgentDir "authorized_url.txt") -Encoding UTF8 }
                    if ($Bundle.hub_base_url)       { $Bundle.hub_base_url       | Set-Content -Path $HubBaseFile -Encoding UTF8 }
                    if ($Bundle.update_available) {
                        $Bundle | Select-Object latest_agent_version, update_bundle_url, update_bundle_sha256 |
                            ConvertTo-Json | Set-Content -Path (Join-Path $AgentDir "pending_update.json") -Encoding UTF8
                    }
                }
            } catch { <# best-effort — retried next cycle #> }
        }
    }
}

# 2. Build identity-rich payload.
if (-not (Test-Path $UrlFile)) { exit 0 }
$HbUrl = (Get-Content $UrlFile).Trim()
if (-not $HbUrl) { exit 0 }
try {
    $Ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
             Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
             Select-Object -ExpandProperty IPAddress -Unique)
} catch { $Ips = @() }

# Read from agent_version.txt rather than a literal baked into this script -
# apply_update.ps1 bumps that file in place, so every heartbeat after a
# successful update reports the new version with no change to heartbeat.ps1
# itself.
$AgentVersionFile = Join-Path $AgentDir "agent_version.txt"
$AgentVersionVal = if (Test-Path $AgentVersionFile) { (Get-Content $AgentVersionFile -Raw).Trim() } else { "unknown" }

$Payload = @{
    event_type   = "HEARTBEAT"
    status       = "installed"
    device_id    = $env:COMPUTERNAME
    device_uuid  = $Cfg.device_uuid
    mac_primary  = $Cfg.mac_primary
    ip_set       = $Ips
    email        = $Cfg.email
    token        = $Cfg.token
    company      = $Cfg.company
    os_name      = "Windows"
    os_version   = (Get-CimInstance Win32_OperatingSystem).Version
    agent_version= $AgentVersionVal
    timestamp    = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
} | ConvertTo-Json -Compress

# 3. PUT, capture HTTP status, append structured log line.
$HttpStatus = 0
try {
    $Resp = Invoke-WebRequest -Uri $HbUrl -Method Put -Body $Payload `
        -ContentType "application/json" -TimeoutSec 30 -UseBasicParsing
    $HttpStatus = [int]$Resp.StatusCode
} catch {
    if ($_.Exception.Response) { $HttpStatus = [int]$_.Exception.Response.StatusCode }
}
# UTC, as the Z says (it was local time): the updater's probation compares these with its own UTC times.
$Ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
"{`"ts`":`"$Ts`",`"type`":`"heartbeat`",`"http_status`":$HttpStatus}" | Add-Content -Path $Log

# Step 0.1 — hook coverage backstop. Walk every .git under USERPROFILE
# and ensure the chain-installed pre-commit hook is in place. The
# chain library (hook_chain.ps1) is idempotent: pre-existing Raven /
# husky / user hooks are preserved as pre-commit.pre-patronai and
# called from our chain shim, never overwritten.
$HookScript = Join-Path $AgentDir "pre_commit_hook.ps1"
$ChainLib   = Join-Path $AgentDir "hook_chain.ps1"
if ((Test-Path $HookScript) -and (Test-Path $ChainLib)) {
    . $ChainLib
    $Added  = 0
    $Marker = "PatronAI managed pre-commit chain"
    Get-ChildItem -Path $env:USERPROFILE -Recurse -Depth 4 -Force -Filter ".git" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $HD = Join-Path $_.FullName "hooks"
        $HP = Join-Path $HD "pre-commit"
        # Skip the common case (chain already present) without paying
        # the cost of a rewrite; otherwise defer to the library.
        if ((Test-Path $HP) -and ((Get-Content $HP -Raw -ErrorAction SilentlyContinue) -match $Marker)) {
            return
        }
        if (Install-PatronAIChainHook -HooksDir $HD) { $Added++ }
    }
    # The git template (init.templateDir) is not under a .git folder, so the
    # sweep above never reaches it; repos created from an old template would
    # inherit the broken hook. Repair it too.
    try {
        $TplDirs = @((Join-Path $AgentDir "git-template\hooks"))
        $Cfg = (& git config --global --get init.templateDir 2>$null)
        if ($Cfg) { $TplDirs += (Join-Path ($Cfg -replace '^~', $env:USERPROFILE) "hooks") }
        foreach ($TD in ($TplDirs | Select-Object -Unique)) {
            if (Test-Path $TD) { if (Install-PatronAIChainHook -HooksDir $TD) { $Added++ } }
        }
    } catch { }
    if ($Added -gt 0) {
        "{`"ts`":`"$Ts`",`"type`":`"hook_backstop`",`"added`":$Added}" | Add-Content -Path $Log
    }
}
