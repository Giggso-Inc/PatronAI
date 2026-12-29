# PatronAI agent self-update - Windows. Signed releases only (auto-update Phase 7, Odoo task 20138).
#
# Runs hourly via Task Scheduler (PatronAI-Update). Each run, as apply_update.sh does on Mac/Linux:
#   1. takes the update lock, reads this machine's device ID (product_update_core.py keeps it in ~\.patronai);
#   2. undoes a switch a crash or power cut left half done (the journal), then resends results the server
#      didn't take, then watches a release still in probation (24 hours: heartbeats and a scan, DEC-49);
#   3. asks this customer's PatronAI server GET <hub_base_url>/agent/update-check?api=1&... with the install
#      token in the X-PatronAI-Token header. The request is made in this process: the token is never in a URL
#      or on a command line, and a redirect is never followed, so the header never goes anywhere else;
#   4. takes an offer only with its signed release.json: the signature by an installed key, this product, a
#      build above every one installed before, not blocked, at or above min_from, then the bundle's size and
#      SHA-256 (product_update_core.py check). It never falls back to an unsigned bundle;
#   5. switches only inside the update window (or past the deadline), with a backup and a journal first, each
#      file replaced in one step, so a heartbeat starting meanwhile or a crash sees either the old file or the
#      new one; then checks the new updater, heartbeat and scan, and puts the backup back if any check fails
#      (the release is then blocked on this machine);
#   6. reports switched, failed or rolled_back through the server, which relays it to the Raven Hub.
#
# THE BOOTSTRAP (auto-update Phase 8, raven-enterprise design.md slice 6), as apply_update.sh: with no signed release
# in its state, this updater checks the installed files against the release the server passes on as `current`
# (adopt). On a machine heartbeat.ps1 bootstrapped from today's updater, a mismatch puts the pre-bootstrap copy back
# (today's apply_update.ps1 and scripts) and reports rolled_back bootstrap:selfcheck; a failed probation puts it back
# too (bootstrap:health:<signal>); a passed one deletes it. While the bootstrap is in probation no other release is
# taken. A fresh install with no copy is only checked, and a mismatch reported once.
#
# The bundle carries this script, patronai_update.py and the module too, so the updater updates itself.
# config.json, the *_url.txt files, hub_base_url.txt, authorized_domains, agent.log, the key file and the state
# files are never switched or rolled back. pending_update.json (written by heartbeat.ps1 for old updaters) is
# ignored. Logs carry no link and no token (AC-9). Values from Python are read with the helper's `get`, never
# ConvertFrom-Json: PowerShell 7 turns ISO strings such as the deadline into dates.
# ASCII only: the bundle ships this file without a BOM, which Windows PowerShell 5.1 reads as the ANSI codepage.
$ErrorActionPreference = "Continue"
$ProgressPreference    = "SilentlyContinue"      # 5.1's progress bar slows every download to a crawl
$AgentDir     = Join-Path $env:USERPROFILE ".patronai"
$ConfigPath   = Join-Path $AgentDir "config.json"
$VersionFile  = Join-Path $AgentDir "agent_version.txt"
$LockFile     = Join-Path $AgentDir "update.lock"
$Log          = Join-Path $AgentDir "agent.log"
$StateDir     = $AgentDir
$Core         = Join-Path $AgentDir "product_update_core.py"
$Helper       = Join-Path $AgentDir "patronai_update.py"
$BackupPrefix = "_backup_"
$KeepBackups  = 3
$LockStaleSec = 7200
$KeysName     = "agent-trusted-keys.json"   # merged, never switched: left out of adopt's comparison
$HeartbeatRetries = 3
$HeartbeatRetryS = 60
if ($env:PATRONAI_HEARTBEAT_RETRY_S -match '^\d{1,3}$') { $HeartbeatRetryS = [int]$env:PATRONAI_HEARTBEAT_RETRY_S }

if (-not (Test-Path $ConfigPath)) { exit 0 }

function Get-UtcStamp { return (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }

# Write-UpdateLog TYPE @{ key = value }: one JSON line in agent.log, as today's updater writes them.
function Write-UpdateLog {
    param([string]$Type, [hashtable]$Extra = @{})
    $line = "{`"ts`":`"$(Get-UtcStamp)`",`"type`":`"$Type`""
    foreach ($k in $Extra.Keys) {
        $v = ([string]$Extra[$k]) -replace '["\\\x00-\x1f]', ''
        if ($v.Length -gt 160) { $v = $v.Substring(0, 160) }
        $line += ",`"$k`":`"$v`""
    }
    try { Add-Content -Path $Log -Value ($line + "}") } catch { }
}

# --- Python: the module and the helper ----------------------------------------------------------------------
function Find-Python {
    $cmd = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return [string]$cmd.Source }
    return $null
}

# Windows PowerShell 5.1 (and 7.0 to 7.2) hands a native program an argument with its double quotes stripped unless
# they are escaped, and drops an empty argument altogether. 7.3+ escapes them itself, unless set back to "Legacy".
function ConvertTo-NativeArg {
    param([string]$Text)
    $mode = Get-Variable PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
    if (-not $mode -or [string]$mode -eq "Legacy") { return ($Text -replace '"', '\"') }
    return $Text
}

# The lines a Python script prints. Never throws.
function Invoke-PyLines {
    param([string]$Script, [string[]]$Arguments, $InputText = $null)   # untyped: a [string] $null would be ""
    if (-not $script:Py) { return @() }
    $prev = $ErrorActionPreference
    $prevEncoding = $OutputEncoding
    $ErrorActionPreference = "Continue"
    $OutputEncoding = New-Object System.Text.UTF8Encoding $false    # what a pipe hands a native program; 5.1's is ASCII
    try {
        $native = @($Arguments | ForEach-Object { ConvertTo-NativeArg $_ })
        if ($null -ne $InputText) { $out = $InputText | & $script:Py $Script @native 2>$null }
        else { $out = & $script:Py $Script @native 2>$null }
        return @($out | ForEach-Object { [string]$_ })
    } catch { return @() } finally { $ErrorActionPreference = $prev; $OutputEncoding = $prevEncoding }
}

# Options with a value only when it has one: an empty one would vanish and shift the rest (see ConvertTo-NativeArg).
function Join-Options {
    param([object[]]$Pairs)
    $list = @()
    for ($i = 0; $i + 1 -lt $Pairs.Count; $i += 2) {
        $value = [string]$Pairs[$i + 1]
        if ($value) { $list += @([string]$Pairs[$i], $value) }
    }
    return ,$list
}

function Invoke-Core {     # one JSON line, as text ("" when there is none)
    param([string]$Command, [object[]]$Pairs = @(), [string[]]$Flags = @())
    $opts = Join-Options $Pairs
    $lines = @(Invoke-PyLines -Script $Core -Arguments (@($Command, "--state-dir", $StateDir, "--product", "patronai") + $opts + $Flags))
    if ($lines.Count -gt 0) { return $lines[0] }
    return ""
}

function Invoke-Helper {   # one JSON line, as text
    param([string[]]$Arguments, $InputText = $null)
    $lines = @(Invoke-PyLines -Script $Helper -Arguments $Arguments -InputText $InputText)
    if ($lines.Count -gt 0) { return $lines[0] }
    return ""
}

# Get-Fields JSON PATH...: the value at each dotted path, as text ("" when there is none; true/false as 1/0).
# --marked starts each line with "|", so no line is empty and none can go missing on the way back.
function Get-Fields {
    param([string]$Json, [string[]]$Paths)
    $lines = @(Invoke-PyLines -Script $Helper -Arguments (@("get", "--marked") + $Paths) -InputText $Json |
        Where-Object { $_.StartsWith("|") } | ForEach-Object { $_.Substring(1) })
    $values = @()
    for ($i = 0; $i -lt $Paths.Count; $i++) {
        if ($i -lt $lines.Count) { $values += $lines[$i] } else { $values += "" }
    }
    return ,$values
}

# --- The lock: crash-safety, one run at a time. A lock older than 2 hours is from a run that died. -------------
function Get-UpdateLock {
    for ($i = 0; $i -lt 2; $i++) {
        try {
            $fs = [System.IO.File]::Open($LockFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
            $bytes = [System.Text.Encoding]::ASCII.GetBytes(
                "{`"pid`": $PID, `"started_at`": $([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())}")
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Close()
            return $true
        } catch [System.IO.IOException] {
            $started = 0
            try {
                $raw = [string]((Get-Content $LockFile -Raw -ErrorAction Stop | ConvertFrom-Json).started_at)
                if ($raw -match '^\d{1,12}$') { $started = [long]$raw }
            } catch { $started = 0 }    # unreadable, or the old updater's ISO time: stale
            if (([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $started) -lt $LockStaleSec) { return $false }
            Remove-Item $LockFile -Force -ErrorAction SilentlyContinue
        } catch { return $false }
    }
    return $false
}

# --- The server ----------------------------------------------------------------------------------------------
function Read-Server {
    $script:Server = ""
    $script:Token = ""
    try { $s = ([string](Get-Content (Join-Path $AgentDir "hub_base_url.txt") -Raw -ErrorAction Stop)).Trim() } catch { $s = "" }
    $s = $s.TrimEnd('/')
    if ($s -match '^https?://[^\s"\\]+$') { $script:Server = $s }
    try { $config = [string](Get-Content $ConfigPath -Raw -ErrorAction Stop) } catch { $config = "" }
    $t = (Get-Fields $config @("token"))[0]
    if ($t -match '^[0-9A-Fa-f-]{36}$') { $script:Token = $t }   # a UUID
}

function ConvertTo-Text {
    param($Content)
    if ($Content -is [byte[]]) { return [System.Text.Encoding]::UTF8.GetString($Content) }
    return [string]$Content
}

function Invoke-ServerGet {    # the answer, or $null
    param([string]$PathAndQuery)
    try {
        $r = Invoke-WebRequest -Uri ($script:Server + $PathAndQuery) -Headers @{ "X-PatronAI-Token" = $script:Token } `
            -TimeoutSec 30 -MaximumRedirection 0 -UseBasicParsing -ErrorAction Stop
        if ([int]$r.StatusCode -lt 200 -or [int]$r.StatusCode -gt 299) { return $null }
        return (ConvertTo-Text $r.Content)
    } catch { return $null }    # an old server answers 404; the error is never shown
}

function Invoke-ServerPost {   # the answer, or $null
    param([string]$Path, [string]$Json)
    try {
        $body = [System.Text.Encoding]::UTF8.GetBytes($Json)
        $r = Invoke-WebRequest -Uri ($script:Server + $Path) -Method Post -Body $body -ContentType "application/json" `
            -Headers @{ "X-PatronAI-Token" = $script:Token } -TimeoutSec 30 -MaximumRedirection 0 -UseBasicParsing `
            -ErrorAction Stop
        return (ConvertTo-Text $r.Content)
    } catch { return $null }
}

# A 15-minute link's download. Its error is never shown: the message can carry the link (AC-9).
function Get-Link {
    param([string]$Url, [string]$DestPath)
    try {
        Invoke-WebRequest -Uri $Url -OutFile $DestPath -TimeoutSec 120 -UseBasicParsing -ErrorAction Stop | Out-Null
        return (Test-Path -LiteralPath $DestPath -PathType Leaf)
    } catch { return $false }
}

# --- Results for the server ----------------------------------------------------------------------------------
# Kept in update-reports.json until the server says it passed them on (relayed: true), then sent again each run.
# -Once keeps a refused check from being reported again every hour.
function Add-Report {
    param([string]$Status, [string]$Release, [string]$From, [string]$To, [string]$Reason, [switch]$Once)
    $made = Invoke-Core "report" @("--status", $Status, "--release", $Release, "--from", $From, "--to", $To, "--reason", $Reason)
    $last = (Get-Fields $made @("last_update"))[0]
    if (-not $last -or -not $script:DeviceId) { return }
    $queue = @("queue-report", "--state-dir", $StateDir, "--device-id", $script:DeviceId)
    if ($Once) { $queue += "--once" }
    $null = Invoke-Helper $queue $last
}

function Send-Reports {
    if (-not $script:Server -or -not $script:Token) { return }
    for ($n = 0; $n -lt 25; $n++) {
        $next = Get-Fields (Invoke-Helper @("next-report", "--state-dir", $StateDir)) @("id", "body")
        if (-not $next[0] -or -not $next[1]) { return }
        $answer = Invoke-ServerPost "/agent/update-report" $next[1]
        if ((Get-Fields ([string]$answer) @("relayed"))[0] -ne "1") { return }    # kept, and sent again next run
        $null = Invoke-Helper @("drop-report", "--state-dir", $StateDir, "--id", $next[0])
    }
}

# --- Files ---------------------------------------------------------------------------------------------------
# Install-File SRC DST: copy beside DST, then replace it in one step (ReplaceFile): anything starting now reads the
# whole old file or the whole new one.
function Install-File {
    param([string]$Source, [string]$Dest)
    if (Test-Path -LiteralPath $Dest -PathType Container) { return $false }
    $tmp = "$Dest.new.$PID"
    try {
        Copy-Item -LiteralPath $Source -Destination $tmp -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $Dest -PathType Leaf) { [System.IO.File]::Replace($tmp, $Dest, $null) }
        else { [System.IO.File]::Move($tmp, $Dest) }
        return $true
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        return $false
    }
}

function Write-Version {
    param([string]$Version)
    $tmp = Join-Path $script:TmpDir "agent_version.txt"
    try { [System.IO.File]::WriteAllText($tmp, "$Version`r`n") } catch { return $false }
    $ok = Install-File $tmp $VersionFile
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    return $ok
}

# Every file in a backup goes back into place. $true when all of them did.
function Restore-Backup {
    param([string]$Backup)
    if (-not $Backup -or -not (Test-Path -LiteralPath $Backup -PathType Container)) {
        Write-UpdateLog "update_restore_failed" @{ reason = "no_backup" }
        return $false
    }
    $ok = $true
    foreach ($f in @(Get-ChildItem -LiteralPath $Backup -File -ErrorAction SilentlyContinue)) {
        if (-not (Install-File $f.FullName (Join-Path $AgentDir $f.Name))) { $ok = $false }
    }
    if (-not $ok) { Write-UpdateLog "update_restore_failed" @{ reason = "copy_failed" } }
    return $ok
}

function Get-InstalledVersion {
    try { $v = ([string](Get-Content $VersionFile -Raw -ErrorAction Stop)).Trim() } catch { return "" }
    if ($v -match '^[0-9.]+$') { return $v }    # it goes into a query
    return ""
}

# --- Checks right after the switch ---------------------------------------------------------------------------
# Run the NEW heartbeat once, as its own process (it can `exit`); the line it appends must say 2xx.
function Test-NewHeartbeat {
    $before = 0L
    try { $before = [long](Get-Item -LiteralPath $Log -ErrorAction Stop).Length } catch { $before = 0L }
    try {
        $shell = (Get-Process -Id $PID).Path
        $p = Start-Process -FilePath $shell -WindowStyle Hidden -PassThru -ArgumentList @(
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$(Join-Path $AgentDir 'heartbeat.ps1')`"")
        if (-not $p.WaitForExit(180000)) { try { $p.Kill() } catch { } }
    } catch { }
    $added = ""
    try {
        $fs = [System.IO.File]::Open($Log, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
                                     [System.IO.FileShare]::ReadWrite)
        if ($fs.Length -gt $before) {
            $null = $fs.Seek($before, [System.IO.SeekOrigin]::Begin)
            $buffer = New-Object byte[] ([int]($fs.Length - $before))
            $read = $fs.Read($buffer, 0, $buffer.Length)
            $added = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $read)
        }
        $fs.Close()
    } catch { }
    $line = [string](@($added -split "`r?`n" | Where-Object { $_ -match '"type":"heartbeat"' }) | Select-Object -Last 1)
    return ($line -match '"http_status":2\d\d\b')
}

# The NEW scan.ps1 must still carry its Python, with no render placeholder left, and the Python must compile: a
# full scan takes minutes and uploads, so it isn't run. patronai_update.py smoke-scan names the probe that failed.
function Test-NewScan {
    $ScanOk = $false
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        $ScanFail = "python_not_on_path"      # the scan itself needs python too
    } else {
        $result = Get-Fields (Invoke-Helper @("smoke-scan", "--script", (Join-Path $AgentDir "scan.ps1"))) @("ok", "reason")
        $ScanOk = ($result[0] -eq "1")
        $ScanFail = $result[1]
        if (-not $ScanFail) { $ScanFail = "scan_script_missing" }
    }
    if ($ScanOk) { return $true }
    Write-UpdateLog "scan_smoke_failed" @{ to = $script:TargetVersion; reason = $ScanFail }
    return $false
}

# The new module and helper must answer from ~\.patronai: without them no later run could roll anything back.
function Test-NewUpdater {
    $state = (Get-Fields (Invoke-Core "state") @("ok"))[0]
    $echo = (Get-Fields '{"a":1}' @("a"))[0]
    return ($state -eq "1" -and $echo -eq "1")
}

# --- Step 1: a switch that never finished is undone. $false when there was none. ------------------------------
function Complete-InterruptedSwitch {
    $pending = Get-Fields (Invoke-Core "journal-pending") @("pending", "journal")
    if ($pending[0] -ne "1") { return $false }
    if (-not $pending[1]) {
        Write-UpdateLog "update_failed" @{ reason = "switch_interrupted:journal_unreadable" }
        Add-Report "failed" "" "" "" "switch_interrupted:journal_unreadable"
        $null = Invoke-Core "journal-end"
        return $true
    }
    $j = Get-Fields $pending[1] @("release", "from", "to", "backup")
    if (Restore-Backup $j[3]) {
        Write-UpdateLog "update_rolled_back" @{ from = $j[2]; to = $j[1]; reason = "switch_interrupted" }
        Add-Report "rolled_back" $j[0] $j[2] $j[1] "switch_interrupted"
    } else {
        Add-Report "failed" $j[0] $j[2] $j[1] "switch_interrupted"
    }
    $null = Invoke-Core "journal-end"
    return $true
}

# --- Step 3: probation. $true when it rolled a release back (the run then stops). -----------------------------
function Watch-Probation {
    $since = (Get-Fields (Invoke-Core "state") @("state.probation.since"))[0]
    if (-not $since) { return $false }
    $health = Get-Fields (Invoke-Helper @("health", "--log", $Log, "--since", $since)) @("healthy", "signal")
    $healthy = "1"; $signal = ""
    if ($health[0] -eq "0") { $healthy = "0"; $signal = $health[1] }
    $counts = Get-Fields (Invoke-Core "count-log" @("--log", $Log, "--since", $since)) @("heartbeats_ok", "scans")
    $heartbeats = if ($counts[0] -match '^\d+$') { $counts[0] } else { "0" }
    $scans = if ($counts[1] -match '^\d+$') { $counts[1] } else { "0" }
    $verdict = Get-Fields (Invoke-Core "probation" @("--healthy", $healthy, "--signal", $signal, "--heartbeats-ok",
                                                     $heartbeats, "--scans", $scans)) @("verdict", "release", "version", "restore", "reason",
                                                                                        "spare", "bootstrap")
    if ($verdict[0] -eq "pass" -and $verdict[6] -eq "1") {
        # Known-good: the pre-bootstrap copy goes. Below the bootstrap is a reinstall (E6).
        $null = Invoke-Helper @("drop-copy", "--state-dir", $StateDir, "--path", $verdict[5])
        Write-UpdateLog "bootstrap_known_good" @{ release = $verdict[1] }
    }
    if ($verdict[0] -ne "fail") { return $false }
    $back = ""
    try { $back = ([string](Get-Content (Join-Path $verdict[3] "agent_version.txt") -Raw -ErrorAction Stop)).Trim() } catch { }
    if (Restore-Backup $verdict[3]) {
        Write-UpdateLog "update_rolled_back" @{ from = $verdict[2]; to = $back; reason = $verdict[4] }
        Add-Report "rolled_back" $verdict[1] $verdict[2] $back $verdict[4]
        # A failed bootstrap: today's updater and scripts are back, so its copy has done its job.
        if ($verdict[4] -like "bootstrap:*") { $null = Invoke-Helper @("drop-copy", "--state-dir", $StateDir, "--path", $verdict[3]) }
    } else {
        Add-Report "failed" $verdict[1] $verdict[2] $back $verdict[4]
    }
    return $true
}

# --- Step 4a: the self-check of an install with no signed release yet (Phase 8 D6, D7). -------------------------
# Sets $script:Undone when it put the pre-bootstrap copy back (today's updater is then installed again).
function Invoke-AdoptCurrent {
    param([string]$Plan)
    $script:Undone = $false
    $cur = Get-Fields $Plan @("current.release", "current.version", "current.release_json_url",
                              "current.release_json_sig_url", "current.download_url")
    if (-not $cur[0] -or $cur[1] -ne $script:LocalVersion) { return }
    $mark = Get-Fields (Invoke-Helper @("bootstrap-state", "--state-dir", $StateDir, "--version", $script:LocalVersion)) @(
        "marker", "backup", "since", "from", "skip", "stale")
    $backup = $mark[1]; $since = $mark[2]; $from = $mark[3]
    if ($mark[5] -eq "1") {    # the install that marker named didn't stay
        $null = Invoke-Helper @("bootstrap-end", "--state-dir", $StateDir, "--drop-copy")
        $backup = ""; $since = ""; $from = ""
    }
    if ($mark[4] -eq $cur[0]) { return }
    $dir = Join-Path $script:TmpDir "adopt"
    try { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null } catch { return }
    $zipName = "bundle-windows.zip"
    $json = Join-Path $dir "release.json"
    $sig = Join-Path $dir "release.json.sig"
    $zip = Join-Path $dir $zipName
    if (-not (Get-Link $cur[2] $json) -or -not (Get-Link $cur[3] $sig) -or -not (Get-Link $cur[4] $zip)) {
        Write-UpdateLog "update_failed" @{ reason = "download_failed"; target = $script:LocalVersion }
        Add-Report "failed" $cur[0] $script:LocalVersion $script:LocalVersion "download_failed" -Once
        return
    }
    $pairs = @("--release-json", $json, "--sig", $sig, "--version", $script:LocalVersion, "--file", "$zipName=$zip",
               "--root", $AgentDir, "--skip", $KeysName)
    if ($backup -and $since) { $pairs += @("--backup", $backup, "--since", $since) }
    $verdict = Get-Fields (Invoke-Core "adopt" $pairs) @("verdict", "reason", "in_probation")
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    if ($verdict[0] -eq "adopted") {
        $null = Invoke-Helper @("bootstrap-end", "--state-dir", $StateDir)    # the copy stays: probation's way back
        Write-UpdateLog "update_adopted" @{ release = $cur[0]; version = $script:LocalVersion; probation = $verdict[2] }
        $was = $script:LocalVersion
        if ($from) { $was = $from }
        Add-Report "switched" $cur[0] $was $script:LocalVersion ""
    } elseif ($verdict[0] -eq "already") {
        $null = Invoke-Helper @("bootstrap-end", "--state-dir", $StateDir)
    } elseif ($verdict[0] -eq "unverified" -or $verdict[0] -eq "refused") {
        $reason = $verdict[1]
        if (-not $reason) { $reason = "check_failed" }
        if ($backup) {
            # D7: what failed includes this updater, so the files from before the bootstrap go back.
            $back = ""
            try { $back = ([string](Get-Content (Join-Path $backup "agent_version.txt") -Raw -ErrorAction Stop)).Trim() } catch { }
            if (-not $back) { $back = $from }
            $null = Invoke-Core "block" @("--release", $cur[0])
            if (Restore-Backup $backup) {
                Write-UpdateLog "update_rolled_back" @{ from = $script:LocalVersion; to = $back; reason = "bootstrap:selfcheck"; detail = $reason }
                Add-Report "rolled_back" $cur[0] $script:LocalVersion $back "bootstrap:selfcheck"
                $null = Invoke-Helper @("bootstrap-end", "--state-dir", $StateDir, "--drop-copy")
            } else {
                Add-Report "failed" $cur[0] $script:LocalVersion $back "bootstrap:selfcheck"
            }
            $script:Undone = $true
        } else {
            Write-UpdateLog "update_failed" @{ reason = $reason; target = $script:LocalVersion }
            $null = Invoke-Helper @("bootstrap-end", "--state-dir", $StateDir, "--skip", $cur[0])
            Add-Report "failed" $cur[0] $script:LocalVersion $script:LocalVersion $reason -Once
        }
    }
}

# --- Step 6: the switch. Sets Reason and CutoverStarted; $true when the new release is healthy. ----------------
function Invoke-Switch {
    $script:BackupDir = Join-Path $AgentDir "$BackupPrefix$($script:LocalVersion)_$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
    try { New-Item -ItemType Directory -Path $script:BackupDir -ErrorAction Stop | Out-Null } catch {
        $script:Reason = "backup_failed"; $script:BackupDir = ""
        return $false
    }
    foreach ($f in ($script:Files + @("agent_version.txt"))) {
        $live = Join-Path $AgentDir $f
        if (Test-Path -LiteralPath $live -PathType Leaf) {
            try { Copy-Item -LiteralPath $live -Destination (Join-Path $script:BackupDir $f) -ErrorAction Stop } catch {
                $script:Reason = "backup_failed"
                Remove-Item -LiteralPath $script:BackupDir -Recurse -Force -ErrorAction SilentlyContinue
                $script:BackupDir = ""
                return $false
            }
        }
    }
    $begun = (Get-Fields (Invoke-Core "journal-begin" @("--release", $script:Release, "--from", $script:LocalVersion,
                                                         "--to", $script:TargetVersion, "--backup", $script:BackupDir)) @("ok"))[0]
    if ($begun -ne "1") {
        $script:Reason = "backup_failed"
        Remove-Item -LiteralPath $script:BackupDir -Recurse -Force -ErrorAction SilentlyContinue
        $script:BackupDir = ""
        return $false
    }
    $script:CutoverStarted = $true
    $script:SwitchedAt = Get-UtcStamp    # probation counts from here, before the new heartbeat's first line
    foreach ($f in $script:Files) {
        if (-not (Install-File (Join-Path $script:ExtractDir $f) (Join-Path $AgentDir $f))) {
            $script:Reason = "install_failed"
            return $false
        }
    }
    if (-not (Write-Version $script:TargetVersion)) { $script:Reason = "install_failed"; return $false }
    if (-not (Test-NewUpdater)) { $script:Reason = "verify:updater"; return $false }
    # A rollback blocks this release on this machine, so a few minutes without a network, as on a laptop that just
    # woke up, shouldn't cost it (S5-4).
    $SmokeOk = Test-NewHeartbeat
    for ($Try = 0; (-not $SmokeOk) -and ($Try -lt $HeartbeatRetries); $Try++) {
        Start-Sleep -Seconds $HeartbeatRetryS
        $SmokeOk = Test-NewHeartbeat
    }
    if (-not $SmokeOk) { $script:Reason = "health:heartbeat"; return $false }
    $ScanOk = Test-NewScan
    if (-not ($SmokeOk -and $ScanOk)) { $script:Reason = "health:scan"; return $false }
    return $true
}

# The release that was just switched to is rolled back and never taken again on this machine.
function Undo-Switch {
    if (Restore-Backup $script:BackupDir) { $script:Status = "rolled_back" } else { $script:Status = "failed" }
    $null = Invoke-Core "block" @("--release", $script:Release)
    $null = Invoke-Core "journal-end"
}

# Before the cutover: the zip opens, the bundle is complete, and every file passes its syntax check. "" when ready.
function Test-Bundle {
    param([string]$ZipPath)
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $script:ExtractDir)
    } catch { return "zip_invalid" }
    $bundle = Get-Fields (Invoke-Helper @("check-bundle", "--dir", $script:ExtractDir, "--os", "windows")) @("ok", "reason", "files")
    if ($bundle[0] -ne "1") {
        if ($bundle[1]) { return $bundle[1] }
        return "bundle_incomplete"
    }
    $script:Files = @($bundle[2] -split ' ' | Where-Object { $_ })
    foreach ($f in $script:Files) {
        if ($f -notlike "*.ps1") { continue }
        try {
            $parseErrors = $null
            [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:ExtractDir $f), [ref]$null,
                                                                       [ref]$parseErrors) | Out-Null
            if ($parseErrors -and $parseErrors.Count -gt 0) { return "syntax_check_failed" }
        } catch { return "syntax_check_failed" }
    }
    return ""
}

function Stop-Refused {     # a refusal before anything changed: logged, reported once, sent
    param([string]$Reason, [string]$Release, [string]$Target)
    Write-UpdateLog "update_failed" @{ reason = $Reason; target = $Target }
    Add-Report "failed" $Release $script:LocalVersion $Target $Reason -Once
    Send-Reports
}

function Invoke-Main {
    $script:Py = Find-Python
    if (-not $script:Py) { return }
    if (-not (Test-Path $Core) -or -not (Test-Path $Helper)) {
        Write-UpdateLog "update_failed" @{ reason = "updater_files_missing" }
        return
    }
    if (-not (Get-UpdateLock)) { return }
    $script:TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "patronai-update-$([guid]::NewGuid().ToString('N'))"
    try {
        try { New-Item -ItemType Directory -Path $script:TmpDir -ErrorAction Stop | Out-Null } catch { return }

        $script:DeviceId = (Get-Fields (Invoke-Core "device-id") @("device_id"))[0]
        if (-not $script:DeviceId) { return }
        Read-Server

        # 1. A switch that never finished. 2. Results the server didn't take. 3. Probation.
        if (Complete-InterruptedSwitch) { Send-Reports; return }
        Send-Reports
        if (Watch-Probation) { Send-Reports; return }

        $script:LocalVersion = Get-InstalledVersion
        if (-not $script:Server -or -not $script:Token) { return }

        # 4. The check, relayed to the Hub by the server.
        $installedRelease = (Get-Fields (Invoke-Core "state") @("state.release"))[0]
        $query = "api=1&device_id=$($script:DeviceId)&current_version=$($script:LocalVersion)&os=windows"
        if ($installedRelease -match '^patronai-[A-Za-z0-9._-]+$') { $query += "&release=$installedRelease" }
        $answer = Invoke-ServerGet "/agent/update-check?$query"
        if ($null -eq $answer) { return }
        $planJson = Invoke-Helper @("offer") $answer
        # 4a. No signed release yet: check this install against the server's `current`, offer or not.
        if (-not $installedRelease) {
            Invoke-AdoptCurrent $planJson
            Send-Reports
            if ($script:Undone) { return }
        }
        # While the bootstrap is in probation no other release is taken: one failing later would restore the
        # bootstrap, not today's updater, and the Hub would not see the bootstrap undone (D-790).
        if ((Get-Fields (Invoke-Core "state") @("state.probation.bootstrap"))[0] -eq "1") { return }
        $plan = Get-Fields $planJson @("act", "window", "deadline", "past_deadline",
            "release_json_url", "release_json_sig_url", "download_url", "release", "version")
        if ($plan[0] -ne "1") { return }
        $offeredRelease = $plan[7]; $offeredVersion = $plan[8]

        $releaseJson = Join-Path $script:TmpDir "release.json"
        $releaseSig = Join-Path $script:TmpDir "release.json.sig"
        if (-not (Get-Link $plan[4] $releaseJson) -or -not (Get-Link $plan[5] $releaseSig)) {
            Stop-Refused "download_failed" $offeredRelease $offeredVersion
            return
        }
        $verdict = Get-Fields (Invoke-Core "check" @("--release-json", $releaseJson, "--sig", $releaseSig,
                                                     "--version", $script:LocalVersion)) @("ok", "report_reason", "release", "version", "build")
        if ($verdict[0] -ne "1") {
            $why = $verdict[1]
            if (-not $why) { $why = "check_failed" }
            if ($why -ne "release_blocked" -and $why -ne "build_not_newer") {    # settled already: not reported again
                Stop-Refused $why $offeredRelease $offeredVersion
            }
            return
        }
        $script:Release = $verdict[2]; $script:TargetVersion = $verdict[3]; $build = $verdict[4]

        # 5. The window, after the signature (a bad release is reported at once) and before the bundle (D6).
        $flags = @()
        if ($plan[3] -eq "1") { $flags = @("--past-deadline") }
        $switchNow = (Get-Fields (Invoke-Core "window" @("--window", $plan[1], "--deadline", $plan[2]) $flags) @("switch"))[0]
        if ($switchNow -ne "1") { return }

        $zipName = "bundle-windows.zip"
        $zipPath = Join-Path $script:TmpDir $zipName
        if (-not (Get-Link $plan[6] $zipPath)) {
            Stop-Refused "download_failed" $script:Release $script:TargetVersion
            return
        }
        $verdict = Get-Fields (Invoke-Core "check" @("--release-json", $releaseJson, "--sig", $releaseSig,
                                                     "--version", $script:LocalVersion, "--file", "$zipName=$zipPath")) @("ok", "report_reason")
        if ($verdict[0] -ne "1") {
            $why = $verdict[1]
            if (-not $why) { $why = "check_failed" }
            Stop-Refused $why $script:Release $script:TargetVersion
            return
        }

        $script:ExtractDir = Join-Path $script:TmpDir "bundle"
        $script:Files = @()
        $notReady = Test-Bundle $zipPath
        if ($notReady) {
            Stop-Refused $notReady $script:Release $script:TargetVersion
            return
        }

        # 6. The switch. A release still in probation keeps its own backup as the one to go back to: that backup
        # holds the last release known to work.
        $script:CutoverStarted = $false
        $script:Status = "failed"
        $script:Reason = ""
        $keepCopy = (Get-Fields (Invoke-Core "state") @("state.probation.restore"))[0]
        if (Invoke-Switch) {
            if (-not $keepCopy -or -not (Test-Path -LiteralPath $keepCopy -PathType Container)) { $keepCopy = $script:BackupDir }
            $null = Invoke-Core "journal-end"
            $null = Invoke-Core "switched" @("--release", $script:Release, "--build", $build, "--version", $script:TargetVersion,
                                             "--backup", $keepCopy, "--now", $script:SwitchedAt)
            $null = Invoke-Core "merge-keys" @("--incoming", (Join-Path $script:ExtractDir "agent-trusted-keys.json"))   # never removes a key (V6)
            Write-UpdateLog "update_success" @{ from = $script:LocalVersion; to = $script:TargetVersion; release = $script:Release }
            Add-Report "switched" $script:Release $script:LocalVersion $script:TargetVersion ""
            $null = Invoke-Helper @("prune", "--parent", $AgentDir, "--prefix", $BackupPrefix, "--keep", "$KeepBackups",
                                    "--protect", $keepCopy)
        } elseif ($script:CutoverStarted) {
            Undo-Switch
            Write-UpdateLog "update_rolled_back" @{ from = $script:TargetVersion; to = $script:LocalVersion; reason = $script:Reason }
            Add-Report $script:Status $script:Release $script:TargetVersion $script:LocalVersion $script:Reason
        } else {
            Write-UpdateLog "update_failed" @{ reason = $script:Reason; target = $script:TargetVersion }
            Add-Report "failed" $script:Release $script:LocalVersion $script:TargetVersion $script:Reason -Once    # nothing was changed
        }
        Send-Reports
    } finally {
        if ($script:TmpDir) { Remove-Item -LiteralPath $script:TmpDir -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-Item $LockFile -Force -ErrorAction SilentlyContinue
    }
}

try { Invoke-Main } catch { Write-UpdateLog "update_failed" @{ reason = "internal_error" } }   # never its message: it can carry a link
exit 0
