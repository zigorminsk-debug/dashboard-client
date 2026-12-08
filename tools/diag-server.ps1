﻿# diag-server.ps1 — диагностика сервера NetMonitor (только чтение).
# Запускается workflow diag-server на self-hosted runner машины сервера.
# Отчёт: docs/diag-report.md в репозитории + локальная копия в RUNNER_TEMP.
# Шаг всегда завершается успехом: любой сбой попадает В отчёт.
param()
$ErrorActionPreference = 'Continue'
$out = New-Object System.Collections.Generic.List[string]

function Add-Line([string]$s) { $out.Add($s) | Out-Null }

Add-Line '## Diag report: NetMonitor server'
Add-Line ''
Add-Line ('_Run: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' _')
Add-Line ''

# ---- system ----
Add-Line '**System**'
Add-Line ''
try {
    $os = Get-CimInstance Win32_OperatingSystem
    Add-Line ('- Computer: ' + $env:COMPUTERNAME + ', runner: ' + (whoami))
    Add-Line ('- OS: ' + $os.Caption + ' ' + $os.Version)
} catch {
    Add-Line ('- (system error: ' + $_.Exception.Message + ')')
}
Add-Line ''

# ---- services and processes ----
Add-Line '**NetMonitor services and processes**'
Add-Line ''
Add-Line '```'
try {
    Get-Service | Where-Object { $_.Name -like '*NetMonitor*' -or $_.DisplayName -like '*NetMonitor*' } | ForEach-Object {
        Add-Line ('service ' + $_.Name + ' = ' + $_.Status)
    }
} catch {
    Add-Line ('(services error: ' + $_.Exception.Message + ')')
}
try {
    Get-Process | Where-Object { $_.Name -like 'NetMonitor*' } | ForEach-Object {
        $v = ''
        try { if ($_.Path -and (Test-Path $_.Path)) { $v = (Get-Item $_.Path).VersionInfo.ProductVersion } } catch { }
        Add-Line ('PID ' + $_.Id + '  ' + $_.Name + '  v=' + $v + '  ' + $_.Path)
    }
} catch {
    Add-Line ('(processes error: ' + $_.Exception.Message + ')')
}
Add-Line '```'
Add-Line ''

# ---- server API (read only) ----
Add-Line '**Server API (read only)**'
Add-Line ''
Add-Line '```'
$base = ''
try {
    $cands = @()
    try { $cands += (Join-Path $env:APPDATA 'NetMonitor\data.json') } catch { }
    try {
        Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $cands += (Join-Path $_.FullName 'AppData\Roaming\NetMonitor\data.json')
        }
    } catch { }
    $dataFile = $cands | Where-Object { Test-Path $_ } | Sort-Object -Property { (Get-Item $_).LastWriteTime } -Descending | Select-Object -First 1
    if ($dataFile) {
        Add-Line ('data.json: ' + $dataFile)
        $dj = Get-Content $dataFile -Raw | ConvertFrom-Json
        $tok = ''
        try { $tok = $dj.settings.guiToken } catch { }
        if ($tok) {
            $port = 8765
            try { if ($dj.settings.guiPort) { $port = [int]$dj.settings.guiPort } } catch { }
            $base = 'http://127.0.0.1:' + $port
            Invoke-WebRequest -UseBasicParsing -Uri ($base + '/?t=' + $tok) -SessionVariable sess -ErrorAction Stop | Out-Null
            $st = Invoke-RestMethod -Uri ($base + '/api/state') -WebSession $sess -ErrorAction Stop
            Add-Line ('Server version: ' + $st.version)
            Add-Line ('Agents: ' + @($st.agents).Count)
            foreach ($ag in @($st.agents)) {
                Add-Line ('Agent: ' + $ag.hostname + '  v=' + $ag.version + '  online=' + $ag.online + '  seen=' + $ag.lastSeen + '  src=' + $ag.source + '  id=' + $ag.id)
            }
            foreach ($ag in @($st.agents)) {
                if ($ag.source -eq 'zabbix') { continue }
                try {
                    $hs = Invoke-RestMethod -Uri ($base + '/api/help/' + $ag.id + '/state') -WebSession $sess -ErrorAction Stop
                    if ($hs) {
                        Add-Line ('--- help session on ' + $ag.hostname + ' ---')
                        Add-Line ('worker=' + $hs.worker + '  workerSid=' + $hs.workerSid + '  workerWho=' + $hs.workerWho + '  workerErr=' + $hs.workerErr)
                        Add-Line ('screenOn=' + $hs.screenOn + '  screenW=' + $hs.screenW + '  screenH=' + $hs.screenH)
                    }
                } catch { }
            }
        } else {
            Add-Line 'guiToken not found in data.json'
        }
    } else {
        Add-Line ('data.json not found (' + $cands.Count + ' paths checked)')
        try {
            $profs = @()
            Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $profs += $_.Name }
            Add-Line ('Profiles seen by the runner service: ' + ($profs -join ', '))
            Add-Line 'NOTE: the runner service runs as NETWORK SERVICE which cannot read user profiles (ACL).'
            Add-Line 'FIX: switch the runner service to log on as the NetMonitor user (services.msc -> actions.runner...SRV-NETMON -> Log On -> DESKTOP-RNCO16C\Igor), then restart the service.'
        } catch {
            Add-Line ('(profiles: ' + $_.Exception.Message + ')')
        }
    }
} catch {
    Add-Line ('API error: ' + $_.Exception.Message)
}
Add-Line '```'
Add-Line ''
Add-Line '_End of report_'

# ---- save local copy (always) ----
$report = ($out -join "`r`n")
try {
    $tmp = $env:RUNNER_TEMP
    if (-not $tmp) { $tmp = $env:TEMP }
    $local = Join-Path $tmp 'diag-report.md'
    [System.IO.File]::WriteAllText($local, $report, (New-Object System.Text.UTF8Encoding($true)))
    Write-Host ('Local copy: ' + $local)
} catch {
    Write-Host ('Local copy failed: ' + $_.Exception.Message)
}

# ---- commit report to the repository ----
try {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($report)
    $b64 = [Convert]::ToBase64String($bytes)
    $hdr = @{}
    $hdr['Authorization'] = 'Bearer ' + $env:GH_TOKEN
    $hdr['Accept'] = 'application/vnd.github+json'
    $hdr['User-Agent'] = 'netmonitor-diag'
    $api = 'https://api.github.com/repos/zigorminsk-debug/dashboard-client/contents/docs/diag-report.md'
    $sha = $null
    try {
        $ex = Invoke-RestMethod -Uri $api -Headers $hdr -Method GET
        $sha = $ex.sha
    } catch { }
    $body = @{}
    $body['message'] = 'diag: server report [skip ci]'
    $body['content'] = $b64
    $body['branch'] = 'main'
    if ($sha) { $body['sha'] = $sha }
    $json = ConvertTo-Json $body
    Invoke-RestMethod -Uri $api -Headers $hdr -Method PUT -Body $json | Out-Null
    Write-Host 'Report committed to docs/diag-report.md'
} catch {
    Write-Host ('Commit failed: ' + $_.Exception.Message)
}
Write-Host '== DONE =='
exit 0
