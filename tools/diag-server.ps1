# diag-server.ps1 - diagnostics of the NetMonitor server (read only).
# Runs on the self-hosted runner of the server machine (workflow diag-server).
# Reports via the GitHub Contents API (proven in run 1): docs/diag-report.md
# and docs/diag-run.log. Both files are committed even on partial failures.
$ErrorActionPreference = 'Continue'
$trace = New-Object System.Collections.Generic.List[string]

function Add-Trace([string]$s) { $trace.Add($s) | Out-Null; Write-Host $s }

# ---- github api helper ----
function Put-File([string]$path, [string]$text) {
    $res = 'FAIL: no token'
    try {
        $tok = $env:GH_TOKEN
        if (-not $tok) { throw 'GH_TOKEN is empty' }
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
        $b64 = [Convert]::ToBase64String($bytes)
        $hdr = @{}
        $hdr['Authorization'] = 'Bearer ' + $tok
        $hdr['Accept'] = 'application/vnd.github+json'
        $hdr['User-Agent'] = 'netmonitor-diag'
        $api = 'https://api.github.com/repos/zigorminsk-debug/dashboard-client/contents/' + $path
        $sha = $null
        try {
            $ex = Invoke-RestMethod -Uri $api -Headers $hdr -Method GET
            $sha = $ex.sha
        } catch { }
        $body = @{}
        $body['message'] = 'diag: ' + $path + ' [skip ci]'
        $body['content'] = $b64
        $body['branch'] = 'main'
        if ($sha) { $body['sha'] = $sha }
        $json = ConvertTo-Json $body
        Invoke-RestMethod -Uri $api -Headers $hdr -Method PUT -Body $json | Out-Null
        $res = 'OK'
    } catch {
        $res = 'FAIL: ' + $_.Exception.Message
    }
    Add-Trace ('PUT ' + $path + ': ' + $res)
    return $res
}

# ---- diagnostics content ----
$out = New-Object System.Collections.Generic.List[string]
function Add-Report([string]$s) { $out.Add($s) | Out-Null }

Add-Trace 'script started'
Add-Report '## Diag report: NetMonitor server'
Add-Report ''
Add-Report ('_Run: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' _')
Add-Report ''

Add-Report '**System**'
Add-Report ''
try {
    $os = Get-CimInstance Win32_OperatingSystem
    Add-Report ('- Computer: ' + $env:COMPUTERNAME + ', runner: ' + (whoami))
    Add-Report ('- OS: ' + $os.Caption + ' ' + $os.Version)
} catch {
    Add-Report ('- (system error: ' + $_.Exception.Message + ')')
}
Add-Report ''

Add-Report '**NetMonitor services and processes**'
Add-Report ''
Add-Report '```'
try {
    Get-Service | Where-Object { $_.Name -like '*NetMonitor*' -or $_.DisplayName -like '*NetMonitor*' } | ForEach-Object {
        Add-Report ('service ' + $_.Name + ' = ' + $_.Status)
    }
} catch {
    Add-Report ('(services error: ' + $_.Exception.Message + ')')
}
try {
    Get-Process | Where-Object { $_.Name -like 'NetMonitor*' } | ForEach-Object {
        $v = ''
        try { if ($_.Path -and (Test-Path $_.Path)) { $v = (Get-Item $_.Path).VersionInfo.ProductVersion } } catch { }
        Add-Report ('PID ' + $_.Id + '  ' + $_.Name + '  v=' + $v + '  ' + $_.Path)
    }
} catch {
    Add-Report ('(processes error: ' + $_.Exception.Message + ')')
}
Add-Report '```'
Add-Report ''
Add-Trace 'system section done'

Add-Report '**Server API (read only)**'
Add-Report ''
Add-Report '```'
try {
    $cands = @()
    try { $cands += (Join-Path $env:APPDATA 'NetMonitor\data.json') } catch { }
    try {
        Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $cands += (Join-Path $_.FullName 'AppData\Roaming\NetMonitor\data.json')
        }
    } catch { }
    Add-Trace ('candidates: ' + $cands.Count)
    $dataFile = $cands | Where-Object { Test-Path $_ } | Sort-Object -Property { (Get-Item $_).LastWriteTime } -Descending | Select-Object -First 1
    if ($dataFile) {
        Add-Report ('data.json: ' + $dataFile)
        $dj = Get-Content $dataFile -Raw | ConvertFrom-Json
        $tok = ''
        try { $tok = $dj.settings.guiToken } catch { }
        if ($tok) {
            $port = 8765
            try { if ($dj.settings.guiPort) { $port = [int]$dj.settings.guiPort } } catch { }
            $base = 'http://127.0.0.1:' + $port
            Invoke-WebRequest -UseBasicParsing -Uri ($base + '/?t=' + $tok) -SessionVariable sess -ErrorAction Stop | Out-Null
            $st = Invoke-RestMethod -Uri ($base + '/api/state') -WebSession $sess -ErrorAction Stop
            Add-Report ('Server version: ' + $st.version)
            Add-Report ('Agents: ' + @($st.agents).Count)
            foreach ($ag in @($st.agents)) {
                Add-Report ('Agent: ' + $ag.hostname + '  v=' + $ag.version + '  online=' + $ag.online + '  seen=' + $ag.lastSeen + '  src=' + $ag.source + '  id=' + $ag.id)
            }
            Add-Trace 'state fetched'
            foreach ($ag in @($st.agents)) {
                if ($ag.source -eq 'zabbix') { continue }
                try {
                    $hs = Invoke-RestMethod -Uri ($base + '/api/help/' + $ag.id + '/state') -WebSession $sess -ErrorAction Stop
                    if ($hs) {
                        Add-Report ('--- help session on ' + $ag.hostname + ' ---')
                        Add-Report ('worker=' + $hs.worker + '  workerSid=' + $hs.workerSid + '  workerWho=' + $hs.workerWho + '  workerErr=' + $hs.workerErr)
                        Add-Report ('screenOn=' + $hs.screenOn + '  screenW=' + $hs.screenW + '  screenH=' + $hs.screenH)
                    }
                } catch { }
            }
        } else {
            Add-Report 'guiToken not found in data.json'
        }
    } else {
        Add-Report ('data.json not found (' + $cands.Count + ' paths checked)')
        try {
            $profs = @()
            Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $profs += $_.Name }
            Add-Report ('Profiles seen by the runner service: ' + ($profs -join ', '))
            Add-Report 'NOTE: the runner service runs as NETWORK SERVICE which cannot read user profiles (ACL).'
            Add-Report 'FIX: switch the runner service to log on as the NetMonitor user (services.msc -> actions.runner...SRV-NETMON -> Log On -> DESKTOP-RNCO16C\Igor), then restart the service.'
        } catch {
            Add-Report ('(profiles: ' + $_.Exception.Message + ')')
        }
    }
} catch {
    Add-Report ('API error: ' + $_.Exception.Message)
}
Add-Report '```'
Add-Report ''
Add-Trace 'api section done'

# ---- RustDesk install: why msiexec returns 1603 (read only) ----
# The failing install runs on an AGENT machine; the log lives in
# C:\Windows\SystemTemp\rustdesk-install.log there. Read it locally (if the
# target is this machine) and via admin$ UNC for recently-online agents.
function Get-LogLines([string]$path) {
    $buf = $null
    $len = [int64]0
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $len = $fs.Length
        $take = [int64]131072
        if ($len -lt $take) { $take = $len }
        if ($take -gt 0) {
            $fs.Seek($len - $take, [System.IO.SeekOrigin]::Begin) | Out-Null
            $buf = New-Object byte[] ([int]$take)
            $fs.Read($buf, 0, [int]$take) | Out-Null
        }
    } finally {
        if ($fs) { $fs.Close() }
    }
    if (-not $buf) { return ,@() }
    # msiexec log encoding: ANSI or UTF-16LE depending on the system
    $s = [System.Text.Encoding]::Default.GetString($buf)
    if ($s.IndexOf([char]0) -ge 0) { $s = [System.Text.Encoding]::Unicode.GetString($buf) }
    $lines = @($s -split "`r?`n")
    if ($take -lt $len -and $lines.Count -gt 0) { $lines = @($lines | Select-Object -Skip 1) }
    return ,$lines
}

function Add-LogTail([string]$label, [string]$path) {
    Add-Report ('--- ' + $label + ' ---')
    # Get-Item with -ErrorAction Stop distinguishes "access denied" from
    # "no such file" - Test-Path collapses both to $false
    $fi = $null
    try { $fi = Get-Item -LiteralPath $path -ErrorAction Stop } catch {
        Add-Report ('  unavailable: ' + $_.Exception.Message)
        return
    }
    try {
        Add-Report ('  path: ' + $path)
        Add-Report ('  size: ' + $fi.Length + '  mtime: ' + $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
        $lines = @(Get-LogLines $path | Where-Object { $_ -and $_.Trim() -ne '' })
        $tail = @($lines | Select-Object -Last 60)
        Add-Report '  --- tail (last 60 lines) ---'
        foreach ($l in $tail) {
            if ($l.Length -gt 400) { $l = $l.Substring(0, 400) + '...' }
            Add-Report ('  ' + $l)
        }
        $hits = @($lines | Where-Object { $_ -match '(?i)return value 3|actual error|not a valid|another installation|installation failed|1603|1618|1639' } | Select-Object -Last 12)
        if ($hits.Count -gt 0) {
            Add-Report '  --- error hits ---'
            foreach ($l in $hits) {
                if ($l.Length -gt 400) { $l = $l.Substring(0, 400) + '...' }
                Add-Report ('  ' + $l)
            }
        }
    } catch {
        Add-Report ('  read error: ' + $_.Exception.Message)
    }
}

function Add-MsiInfo([string]$label, [string]$path) {
    $fi = $null
    try { $fi = Get-Item -LiteralPath $path -ErrorAction Stop } catch {
        Add-Report ($label + ' msi: unavailable - ' + $_.Exception.Message)
        return
    }
    try {
        Add-Report ($label + ' msi size=' + $fi.Length + ' mtime=' + $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') + ' path=' + $path)
        $inst = New-Object -ComObject WindowsInstaller.Installer
        $db = $inst.OpenDatabase($path, 0)
        foreach ($prop in @('ProductName', 'ProductVersion', 'Manufacturer')) {
            $view = $db.OpenView("SELECT Value FROM Property WHERE Property = '" + $prop + "'")
            $view.Execute($null)
            $rec = $view.Fetch()
            if ($rec) { Add-Report ('  ' + $prop + ' = ' + $rec.StringData(1)) }
        }
    } catch {
        Add-Report ('  msi info error: ' + $_.Exception.Message)
    }
}

function Add-InstalledRustDesk([string]$label, [string]$base) {
    $found = $false
    $err = ''
    foreach ($r in @($base, $base + '\WOW6432Node')) {
        $items = @()
        try {
            $items = @(Get-ItemProperty -Path ($r + '\Microsoft\Windows\CurrentVersion\Uninstall\*') -ErrorAction Stop | Where-Object { $_.DisplayName -like '*RustDesk*' })
        } catch {
            if (-not $err) { $err = $_.Exception.Message }
            continue
        }
        foreach ($it in $items) {
            $found = $true
            Add-Report ($label + ': ' + $it.DisplayName + '  v=' + $it.DisplayVersion + '  ' + $it.UninstallString)
        }
    }
    if ($found) { return }
    if ($err) { Add-Report ($label + ': registry error: ' + $err) }
    else { Add-Report ($label + ': RustDesk not installed') }
}

Add-Report '**RustDesk install: msiexec log and state**'
Add-Report ''
Add-Report '```'
# what the server sends as the download link (empty = official default)
try {
    if ($dj) {
        $u = ''
        try { $u = $dj.settings.rustdeskMsiUrl } catch { }
        if ($u) { Add-Report ('settings.rustdeskMsiUrl = ' + $u) } else { Add-Report 'settings.rustdeskMsiUrl = (empty -> official default URL)' }
        $srv = ''
        try { $srv = $dj.settings.rustdeskServer } catch { }
        Add-Report ('settings.rustdeskServer = ' + $srv)
    } else {
        Add-Report 'data.json not loaded - settings unknown'
    }
} catch { Add-Report ('settings error: ' + $_.Exception.Message) }
# this machine (the runner host): service, process, installed product, logs
try {
    $svc = Get-Service -Name RustDesk -ErrorAction SilentlyContinue
    if ($svc) { Add-Report ('LOCAL service RustDesk = ' + $svc.Status + '  start=' + $svc.StartType) } else { Add-Report 'LOCAL service RustDesk: not found' }
} catch { Add-Report ('LOCAL service error: ' + $_.Exception.Message) }
try {
    $rp = @(Get-Process -Name rustdesk -ErrorAction SilentlyContinue)
    if ($rp.Count) { foreach ($p in $rp) { Add-Report ('LOCAL process rustdesk PID ' + $p.Id) } } else { Add-Report 'LOCAL process rustdesk: none' }
} catch { }
Add-InstalledRustDesk 'LOCAL installed' 'HKLM:\SOFTWARE'
$sysTemp = Join-Path $env:SystemRoot 'SystemTemp'
Add-LogTail 'LOCAL log' (Join-Path $sysTemp 'rustdesk-install.log')
Add-MsiInfo 'LOCAL' (Join-Path $sysTemp 'rustdesk-install.msi')
# find the install target in the server-side command logs (precise), then
# probe only those hosts over UNC. NOTE: GET /api/agents/{id} wraps the
# record under "agent": $det.agent.commands and $det.agent.report.*.
$rdHosts = @()
$foundCmds = 0
$printedCmds = 0
$scanned = 0
$failN = 0
$failMsg = ''
$withID = @()
try {
    foreach ($ag in @($st.agents)) {
        if ($ag.source) { continue }        # hardware / zabbix pseudo-agents
        if (-not $ag.version) { continue }
        $det = $null
        try {
            $det = Invoke-RestMethod -Uri ($base + '/api/agents/' + [uri]::EscapeDataString([string]$ag.id)) -WebSession $sess -ErrorAction Stop
            $scanned++
        } catch {
            $failN++
            $failMsg = $_.Exception.Message
            continue
        }
        $rid = ''
        try { $rid = [string]$det.agent.report.rustdeskId } catch { }
        if ($rid) { $withID += ($ag.hostname + '=' + $rid) }
        $evs = @()
        try { foreach ($c in @($det.agent.commands)) { if ($c -and $c.action -eq 'rustdesk-install') { $evs += ,$c } } } catch { }
        try { foreach ($c in @($det.agent.report.commandResults)) { if ($c -and $c.action -eq 'rustdesk-install') { $evs += ,$c } } } catch { }
        if (-not $evs.Count) { continue }
        if ($ag.hostname -and ($rdHosts -notcontains $ag.hostname)) { $rdHosts += $ag.hostname }
        foreach ($c in $evs) {
            $foundCmds++
            if ($printedCmds -ge 12) { continue }
            $printedCmds++
            $src = 'cmdlog'
            if (-not $c.PSObject.Properties['created']) { $src = 'report' }
            $created = '?'
            try { $created = ([datetime]$c.created).ToString('yyyy-MM-dd HH:mm:ss') } catch {
                try { $created = ([datetime]$c.time).ToString('yyyy-MM-dd HH:mm:ss') } catch { }
            }
            $stt = ''
            try { $stt = [string]$c.status } catch { }
            $okv = ''
            try { $okv = [string]$c.ok } catch { }
            $outp = ''
            try { $outp = [string]$c.output } catch { }
            if ($outp.Length -gt 1500) { $outp = $outp.Substring(0, 1500) + '...[cut]' }
            Add-Report ('command[' + $src + '] ' + $ag.hostname + '  ' + $created + '  status=' + $stt + '  ok=' + $okv)
            foreach ($ol in ($outp -split "`r?`n")) { Add-Report ('    ' + $ol) }
        }
    }
    Add-Report ('agents scanned: ' + $scanned + ', detail fetch failures: ' + $failN + $(if ($failMsg) { '; last error: ' + $failMsg } else { '' }))
    Add-Report ('rustdesk-install entries found: ' + $foundCmds)
    if ($withID.Count) { Add-Report ('agents with rustdeskId: ' + ($withID -join ', ')) } else { Add-Report 'agents with rustdeskId: (none)' }
} catch { Add-Report ('commands scan error: ' + $_.Exception.Message) }
if (-not $rdHosts.Count) {
    # fallback: hosts with RDP in the name (the call machine was SRV-RDP)
    foreach ($ag in @($st.agents)) {
        if ($ag.hostname -and $ag.hostname -match '(?i)rdp' -and ($rdHosts -notcontains $ag.hostname)) { $rdHosts += $ag.hostname }
    }
}
$rdHosts = @($rdHosts | Select-Object -First 6)
if ($rdHosts.Count) { Add-Report ('hosts to probe: ' + ($rdHosts -join ', ')) } else { Add-Report 'hosts to probe: (none)' }
foreach ($h in $rdHosts) {
    $unc = '\\' + $h + '\admin$\SystemTemp'
    Add-InstalledRustDesk ('installed ' + $h) ('\\' + $h + '\SOFTWARE')
    Add-LogTail ('log ' + $h) (Join-Path $unc 'rustdesk-install.log')
    Add-MsiInfo ('msi ' + $h) (Join-Path $unc 'rustdesk-install.msi')
}
Add-Report '```'
Add-Report ''
Add-Trace 'rustdesk install section done'

# ---- RustDesk: the corporate package at Z:\!RustDesk! (read only) ----
Add-Report '**RustDesk: Z:\!RustDesk!**'
Add-Report ''
Add-Report '```'
try {
    $roots = @()
    try { $roots = @((Get-PSDrive -PSProvider FileSystem -ErrorAction Stop | ForEach-Object { $_.Root })) } catch { }
    Add-Report ('drives: ' + ($roots -join ' '))
} catch { Add-Report ('drives error: ' + $_.Exception.Message) }
try {
    $rd = 'Z:\!RustDesk!'
    if (Test-Path -LiteralPath $rd) {
        Add-Report ('exists: ' + $rd)
        Get-ChildItem -LiteralPath $rd -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $v = ''
            try { if (-not $_.PSIsContainer) { $v = (Get-Item -LiteralPath $_.FullName).VersionInfo.ProductVersion } } catch { }
            $kind = '[dir]'
            if (-not $_.PSIsContainer) { $kind = '     ' }
            Add-Report ('  ' + $kind + ' ' + $_.Name + '  ' + $_.Length + '  ' + $v)
        }
        $cfgs = @(Get-ChildItem -LiteralPath $rd -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and ($_.Extension -eq '.toml' -or $_.Extension -eq '.cfg' -or $_.Extension -eq '.ini') } | Select-Object -First 15)
        foreach ($f in $cfgs) {
            Add-Report ('--- ' + $f.FullName + ' ---')
            try {
                $t = [IO.File]::ReadAllText($f.FullName)
                $t = [regex]::Replace($t, "(?m)^(\s*(key|secret|password|token)\s*=\s*).*$", '$1''<redacted>''')
                if ($t.Length -gt 4000) { $t = $t.Substring(0, 4000) + '...[cut]' }
                Add-Report $t
            } catch { Add-Report ('read error: ' + $_.Exception.Message) }
        }
        if (-not $cfgs.Count) { Add-Report 'no .toml/.cfg/.ini found' }
    } else {
        Add-Report ('NOT accessible from runner: ' + $rd)
    }
} catch { Add-Report ('rustdesk error: ' + $_.Exception.Message) }
Add-Report '```'
Add-Report ''
Add-Trace 'rustdesk section done'

# ---- publish: log first (always), then the report ----
$stamp = 'run at ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '; trace:'
Put-File 'docs/diag-run.log' (($trace -join "`r`n"))
$report = ($out -join "`r`n")
Put-File 'docs/diag-report.md' $report
Add-Trace 'script finished'
Put-File 'docs/diag-run.log' (($trace -join "`r`n") + "`r`n(report also committed above)")
exit 0
