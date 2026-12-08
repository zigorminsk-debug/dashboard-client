//go:build windows

package agent

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// threatHeal — «🧹 Лечение угрозы» (1.0.90): the treatment the threat advice
// used to only describe in words — for every current finding with a live
// process:
//
//  1. kill the process, re-checking the PID against the file path (a reused
//     PID of another program is skipped);
//  2. move the file to quarantine (ProgramData\NetMonitorAgent\quarantine) —
//     a file in the Windows folder is left for a manual check;
//  3. remove the autostart: a service whose binary is this file, a scheduled
//     task that runs it, Run registry values;
//  4. turn Defender real-time protection back on and start a quick scan.
//
// Every step is reported line by line; a file that runs again within a day
// raises «лечение не помогло» (threat.go, healfail).
//
// The script stays PowerShell 2.0 compatible (Windows Server 2008 R2): WMI
// instead of CIM, no ConvertFrom-Json, Get-ScheduledTask behind a guard.
func threatHeal() (string, error) {
	if secMon == nil || secMon.threat == nil {
		return "", errors.New("защита не инициализирована")
	}
	secMon.mu.Lock()
	targets := secMon.threat.healTargets()
	secMon.mu.Unlock()
	if len(targets) == 0 {
		return "Активных угроз с работающими процессами не найдено", nil
	}
	var arr strings.Builder
	arr.WriteString("$targets = @(")
	for i, f := range targets {
		if i > 0 {
			arr.WriteString(",")
		}
		arr.WriteString("@{pid=" + strconv.Itoa(f.PID) + ";path=" + psQuote(f.Path) + "}")
	}
	arr.WriteString(")")
	script := healScriptP1 + arr.String() + "\n" + healScriptP2
	out, err := runPowerShell(script, 3*time.Minute)
	if err != nil {
		return strings.TrimSpace(string(out)), err
	}
	secMon.mu.Lock()
	paths := make([]string, 0, len(targets))
	for _, f := range targets {
		paths = append(paths, f.Path)
	}
	secMon.threat.markHealed(paths)
	secMon.mu.Unlock()
	return strings.TrimSpace(string(out)), nil
}

const healScriptP1 = `$ErrorActionPreference='Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
`

const healScriptP2 = `
$qdir = Join-Path $env:ProgramData 'NetMonitorAgent\quarantine'
New-Item -ItemType Directory -Force -Path $qdir | Out-Null
$killed = 0; $quar = 0; $auto = 0; $n = 0
foreach ($t in $targets) {
  $n++
  $path = [string]$t.path; $procId = [int]$t.pid; $lp = $path.ToLower()
  $out = @()
  $wp = $null
  try { $wp = Get-WmiObject Win32_Process -Filter ('ProcessId=' + $procId) -ErrorAction SilentlyContinue } catch {}
  if ($wp) {
    if (-not $wp.ExecutablePath) {
      $out += 'не удалось проверить путь процесса — пропущен'
    } elseif ($wp.ExecutablePath -ine $path) {
      $out += 'PID уже занят другим файлом — пропущен'
    } else {
      try { Stop-Process -Id $procId -Force -ErrorAction Stop } catch { $out += 'процесс завершить не удалось: ' + $_.Exception.Message }
      Start-Sleep -Milliseconds 700
      $alive = $null
      try { $alive = Get-Process -Id $procId -ErrorAction SilentlyContinue } catch {}
      if ($alive) { $out += 'процесс ещё работает' } else { $out += 'процесс завершён'; $killed++ }
    }
  } else { $out += 'процесс уже не работает' }
  if (Test-Path -LiteralPath $path) {
    if ($path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) {
      $out += 'файл в папке Windows — оставлен для ручной проверки'
    } else {
      $leaf = [IO.Path]::GetFileName($path)
      $dest = Join-Path $qdir ($leaf + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
      try { Move-Item -LiteralPath $path -Destination $dest -Force -ErrorAction Stop; $out += 'файл в карантин: ' + (Split-Path -Leaf $dest); $quar++ }
      catch { $out += 'файл переместить не удалось: ' + $_.Exception.Message }
    }
  }
  foreach ($s in @(Get-WmiObject Win32_Service -ErrorAction SilentlyContinue)) {
    if ($s.PathName -and $s.PathName.ToLower().Contains($lp)) {
      try { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue } catch {}
      & sc.exe delete $s.Name | Out-Null
      if ($LASTEXITCODE -eq 0) { $out += 'служба автозагрузки удалена: ' + $s.Name; $auto++ }
      else { $out += 'службу удалить не удалось: ' + $s.Name }
    }
  }
  if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
    foreach ($tk in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
      $hit = $false
      foreach ($a in @($tk.Actions)) { if ($a.Execute -and $a.Execute.Trim('"').ToLower().Contains($lp)) { $hit = $true } }
      if ($hit) {
        try { Unregister-ScheduledTask -TaskName $tk.TaskName -TaskPath $tk.TaskPath -Confirm:$false -ErrorAction Stop; $out += 'задача автозагрузки снята: ' + $tk.TaskPath + $tk.TaskName; $auto++ } catch {}
      }
    }
  }
  foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    $key = Get-Item $rk -ErrorAction SilentlyContinue
    if (-not $key) { continue }
    foreach ($vn in @($key.GetValueNames())) {
      $v = ([string]$key.GetValue($vn)).Replace('"','')
      if ($v -and $v.ToLower().Contains($lp)) {
        Remove-ItemProperty -Path $rk -Name $vn -ErrorAction SilentlyContinue
        $out += 'автозагрузка Run снята: ' + $rk + '\' + $vn; $auto++
      }
    }
  }
  Write-Output ($n.ToString() + '. ' + $path + ': ' + ($out -join '; ') + '.')
}
$scan = ''
try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop } catch {}
$mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (Test-Path $mp) {
  try { Start-Process -FilePath $mp -ArgumentList '-Scan','-ScanType','1' -WindowStyle Hidden -ErrorAction Stop; $scan = ' Быстрый скан Defender запущен.' } catch {}
}
Write-Output ('Итого: процессов завершено ' + $killed + ', файлов в карантине ' + $quar + ', автозагрузок снято ' + $auto + '.' + $scan)
`
