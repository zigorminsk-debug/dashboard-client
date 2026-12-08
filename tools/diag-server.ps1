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
