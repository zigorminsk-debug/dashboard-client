//go:build windows

package agent

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// psThreat lists the processes, TCP connections, adapter counters and the
// new process-creation / Defender / service events (see threat.go).
// PowerShell 2.0 compatible; Get-NetTCPConnection and Get-NetAdapterStatistics
// (Windows 2012+) with netstat / WMI fallbacks. __SINCE__ is replaced with the
// number of minutes since the previous run. The keyword list is split into
// pieces so that the script itself does not look like the commands it
// searches for.
const psThreat = `
$ErrorActionPreference = 'SilentlyContinue'
$T = [char]9
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += $T + $k + '=' + (([string]$v) -replace '[\t\r\n]+', ' ') }; Write-Output $l }
function ISO($d) { if ($d) { return $d.ToUniversalTime().ToString('o') }; return '' }
function CUT($s, $n) { $s = [string]$s; if ($s.Length -gt $n) { return $s.Substring(0, $n) }; return $s }
function ED($e) { $h = @{}; try { $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $h[[string]$n.Name] = [string]$n.InnerText } } } catch {}; return $h }
function HX($s) { try { $s = [string]$s; if ($s -match '^0x') { return [Convert]::ToInt64($s.Substring(2), 16) }; return [int64]$s } catch { return 0 } }
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$since = (Get-Date).AddMinutes(-__SINCE__)
$me = 0; try { $me = [int](Get-WmiObject Win32_Process -Filter ('ProcessId=' + $PID)).ParentProcessId } catch {}
O 'NCPU' @{n=[Environment]::ProcessorCount}
if (__AUDIT__ -eq 1) {
  $pa = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddDays(-2)} -MaxEvents 1).Count
  $cl = 0; try { $cl = [int](Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit').ProcessCreationIncludeCmdLine_Enabled } catch {}
  $sm = @(Get-Service -Name 'Sysmon*' | Where-Object { $_.Status -eq 'Running' }).Count
  O 'AUDP' @{any=$pa; cmd=$cl; sysmon=$sm}
}

foreach ($p in @(Get-WmiObject Win32_Process)) {
  if (-not $p) { continue }
  $st = ''; try { $st = ISO ([Management.ManagementDateTimeConverter]::ToDateTime($p.CreationDate)) } catch {}
  $cpu = ([double]$p.KernelModeTime + [double]$p.UserModeTime) / 10000000
  O 'P' @{pid=$p.ProcessId; ppid=$p.ParentProcessId; name=$p.Name; path=$p.ExecutablePath; cpu=$cpu; mem=[math]::Round([double]$p.WorkingSetSize / 1MB, 1); start=$st; cmd=(CUT $p.CommandLine 400)}
}

$n = 0
$tc = $null
try { $tc = @(Get-NetTCPConnection -ErrorAction Stop) } catch {}
if ($tc -ne $null) {
  foreach ($c in $tc) {
    if (-not $c) { continue }
    $s = [string]$c.State
    if ($s -eq 'Listen') { Write-Output ('L' + $T + $c.OwningProcess + $T + $c.LocalPort); continue }
    if ($s -ne 'Established' -and $s -ne 'SynSent') { continue }
    $ra = [string]$c.RemoteAddress
    if ($ra -eq '127.0.0.1' -or $ra -eq '::1' -or $ra -eq '0.0.0.0' -or $ra -eq '::') { continue }
    $n++
    if ($n -le 6000) { Write-Output ('C' + $T + $c.OwningProcess + $T + $s + $T + $c.LocalPort + $T + $ra + $T + $c.RemotePort) }
  }
} else {
  foreach ($l in @(netstat.exe -ano -p TCP)) { $l = ([string]$l).Trim(); if ($l -like 'TCP*') { $n++; if ($n -le 6000) { Write-Output ('NS' + $T + $l) } } }
}
O 'CT' @{n=$n}

$ok = 0
try {
  $bs = [decimal]0; $br = [decimal]0; $ps = [decimal]0; $pr = [decimal]0
  foreach ($a in @(Get-NetAdapterStatistics -ErrorAction Stop)) {
    if (-not $a) { continue }
    $bs += [decimal]$a.SentBytes; $br += [decimal]$a.ReceivedBytes
    $ps += [decimal]$a.SentUnicastPackets + [decimal]$a.SentBroadcastPackets + [decimal]$a.SentMulticastPackets
    $pr += [decimal]$a.ReceivedUnicastPackets + [decimal]$a.ReceivedBroadcastPackets + [decimal]$a.ReceivedMulticastPackets
  }
  if ($bs + $br -gt 0) { O 'NET' @{bs=$bs; br=$br; ps=$ps; pr=$pr}; $ok = 1 }
} catch {}
if ($ok -eq 0) {
  $bs = [decimal]0; $br = [decimal]0; $ps = [decimal]0; $pr = [decimal]0
  foreach ($a in @(Get-WmiObject Win32_PerfRawData_Tcpip_NetworkInterface)) {
    if (-not $a) { continue }
    $bs += [decimal]$a.BytesSentPersec; $br += [decimal]$a.BytesReceivedPersec; $ps += [decimal]$a.PacketsSentPersec; $pr += [decimal]$a.PacketsReceivedPersec
  }
  if ($bs + $br -gt 0) { O 'NET' @{bs=$bs; br=$br; ps=$ps; pr=$pr} }
}

$kw = '(vss' + 'admin|wm' + 'ic|bcd' + 'edit|wb' + 'admin|disk' + 'shadow|cip' + 'her|fs' + 'util|wevt' + 'util|mppref' + 'erence|wind' + 'efend|antisp' + 'yware|net' + 'sh|cert' + 'util|bits' + 'admin|msh' + 'ta|regs' + 'vr32|run' + 'dll32|proc' + 'dump|coms' + 'vcs|mimi' + 'katz|seku' + 'rlsa|lsa' + 'dump|ntds|reg(\.exe)?["'']?\s+sa' + 've|shadow' + 'copy|downl' + 'oad|webcl' + 'ient|invoke-web' + 'request|\s-e(c|nc|ncodedcommand)?\s|xm' + 'rig|min' + 'er|strat' + 'um|crypto' + 'night|rand' + 'omx|donate-' + 'level)'
# 1.0.127: цепочка «документ/браузер → шелл» (эксплойт): родитель-офис/PDF/
# браузер и ребёнок-шелл. Сплит по кускам — этот файл не должен целиком
# лежать в бинарнике как один литерал (см. синтаксис строк в этом же файле).
$expPar = '(?i)(^|\\)(wi' + 'nword|ex' + 'cel|pow' + 'erpnt|msac' + 'cess|out' + 'look|one' + 'note|vis' + 'io|pub' + 'lisher|acr' + 'ord32|acro' + 'bat|msed' + 'ge|chr' + 'ome|fire' + 'fox|iex' + 'plore|ope' + 'ra|br' + 'ave|thun' + 'derbird)(\.exe)?$'
$expChl = '(?i)(^|\\)(po' + 'wershell|pw' + 'sh|cmd|ws' + 'cript|cs' + 'cript|msht' + 'a|rundll' + '32|regsvr' + '32|wmi' + 'c|certu' + 'til|bits' + 'admin|msi' + 'exec|msb' + 'uild|inst' + 'allutil|rega' + 'sm|regsv' + 'cs|csi|hh|ve' + 'rclsid)(\.exe)?$'
# 1.0.128: запуск файла-скрипта (.ps1, .bat, .vbs …) — контроль исполнения;
# без kw-слов в команде, ловим по расширению, решает Go (scriptExecPath).
$scrRe = '(?i)\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta)([\s"''|]|$)'
$cmds = 0
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$since} -MaxEvents 3000)) {
  if (-not $e -or $cmds -ge 200) { continue }
  $pp = $e.Properties
  if ($pp.Count -lt 8) { continue }
  $img = [string]$pp[5].Value; $cl = ''; if ($pp.Count -gt 8) { $cl = [string]$pp[8].Value }
  $par = ''; if ($pp.Count -gt 13) { $par = [string]$pp[13].Value }
  # 1.0.127: без kw-слов ловим цепочку «документ/браузер → шелл» — родителя
  # задаёт само событие, дальше решает Go (exploitRule). 1.0.128: то же для
  # запусков скриптов ($scrRe) — контроль исполнения.
  if (($img + ' ' + $cl) -notmatch $kw -and $cl -notmatch $scrRe -and -not ($par -match $expPar -and $img -match $expChl)) { continue }
  $cr = HX $pp[7].Value
  if ($me -ne 0 -and $cr -eq $me) { continue }
  $cmds++
  O 'CMD' @{t=(ISO $e.TimeCreated); pid=(HX $pp[4].Value); ppid=$cr; proc=$img; cmd=(CUT $cl 2000); user=([string]$pp[2].Value + '\' + [string]$pp[1].Value); parent=$par; src='4688'}
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$since} -MaxEvents 3000)) {
  if (-not $e -or $cmds -ge 400) { continue }
  $d = ED $e
  $img = [string]$d['Image']; $cl = [string]$d['CommandLine']
  $par = [string]$d['ParentImage']
  if (($img + ' ' + $cl) -notmatch $kw -and $cl -notmatch $scrRe -and -not ($par -match $expPar -and $img -match $expChl)) { continue }
  $cr = 0; try { $cr = [int64]$d['ParentProcessId'] } catch {}
  if ($me -ne 0 -and $cr -eq $me) { continue }
  $cmds++
  O 'CMD' @{t=(ISO $e.TimeCreated); pid=$d['ProcessId']; ppid=$cr; proc=$img; cmd=(CUT $cl 2000); user=$d['User']; parent=$d['ParentImage']; src='sysmon'}
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=@(5001,5010,5012,5007); StartTime=$since} -MaxEvents 50)) {
  if (-not $e) { continue }
  $det = ''
  if ($e.Id -eq 5007) {
    $d = ED $e; $nv = [string]$d['New Value']
    if ($nv -notmatch 'Exclusions|DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|DisableIOAVProtection|TamperProtection') { continue }
    $det = $nv
  } else { $det = CUT $e.Message 300 }
  O 'DEF' @{t=(ISO $e.TimeCreated); id=$e.Id; detail=$det}
}
# 1.0.127: снимок автозагрузки — где вирус прописывается, чтобы запускаться
# при входе. Маркер ok=1 выставляется ТОЛЬКО после полного перечисления:
# без него состояние не трогаем (сбой скрипта не должен выглядеть как
# «всё исчезло»). Папки «Автозагрузка» ищем у всех пользователей — сервис
# работает от SYSTEM, $env:APPDATA указывал бы на профиль системы.
try {
  $arms = @()
  $rh = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\'
  $rc = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\'
  foreach ($hp in @(@('LM', $rh + 'Run'), @('LMO', $rh + 'RunOnce'), @('LM32', $rh + 'WOW6432Node\Run'), @('CU', $rc + 'Run'), @('CUO', $rc + 'RunOnce'))) {
    try {
      $kvp = Get-ItemProperty -Path $hp[1] -ErrorAction Stop
      foreach ($rp in $kvp.PSObject.Properties) {
        if ($rp.Name -like 'PS*') { continue }
        $arms += ('AR' + [char]9 + 'k=' + $hp[0] + ':' + [string]$rp.Name + [char]9 + 'v=' + [string]$rp.Value)
      }
    } catch { }
  }
  foreach ($sp in @('C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup')) {
    foreach ($f in Get-ChildItem $sp -ErrorAction SilentlyContinue) {
      if ($f.PSIsContainer) { continue }
      $arms += ('AR' + [char]9 + 'k=file:' + [string]$f.FullName + [char]9 + 'v=' + [string]$f.FullName)
    }
  }
  foreach ($ln in $arms) { O $ln }
  O ('AR' + [char]9 + 'ok=1')
} catch { }
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=7036; StartTime=$since} -MaxEvents 500)) {
  if (-not $e) { continue }
  $pp = $e.Properties
  if ($pp.Count -lt 2) { continue }
  if ([string]$pp[1].Value -match 'stop|останов') { O 'STOP' @{t=(ISO $e.TimeCreated); name=[string]$pp[0].Value} }
}
O 'END' @{}
`

// psProcAudit turns on the process-creation audit with command lines.
const psProcAudit = `
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$p = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
Set-ItemProperty -Path $p -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord
& auditpol.exe /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) { throw ('auditpol: ' + $LASTEXITCODE) }
Write-Output 'OK'
`

// enableProcAudit runs psProcAudit.
func enableProcAudit() error {
	out, err := runPowerShell(psProcAudit, time.Minute)
	if err != nil {
		return fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), "OK") {
		return fmt.Errorf("нет ответа: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

var threatRuns int

// collectThreatOS runs psThreat; sinceMin: minutes of events to read. The
// audit settings are read once an hour.
func collectThreatOS(sinceMin int) *threatRaw {
	if sinceMin < 2 {
		sinceMin = 2
	}
	if sinceMin > 60 {
		sinceMin = 60
	}
	script := strings.Replace(psThreat, "__SINCE__", strconv.Itoa(sinceMin), 1)
	audit := "0"
	if threatRuns%12 == 0 {
		audit = "1"
	}
	threatRuns++
	script = strings.Replace(script, "__AUDIT__", audit, 1)
	out, err := runPowerShell(script, 3*time.Minute)
	r := parseThreat(string(out), time.Now())
	if err != nil && len(out) == 0 {
		r.Errors = append(r.Errors, "PowerShell: "+err.Error())
	}
	if len(r.Procs) == 0 {
		return nil
	}
	return r
}

// psScripts (1.0.128): only the script-execution events of psThreat — the
// light check of the minute loop, so a new script alerts within a minute
// instead of threatEvery. Emits the same CMD lines; __SINCE__ is replaced
// with the number of minutes.
const psScripts = `
$ErrorActionPreference = 'SilentlyContinue'
$T = [char]9
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += $T + $k + '=' + (([string]$v) -replace '[\t\r\n]+', ' ') }; Write-Output $l }
function ISO($d) { if ($d) { return $d.ToUniversalTime().ToString('o') }; return '' }
function CUT($s, $n) { $s = [string]$s; if ($s.Length -gt $n) { return $s.Substring(0, $n) }; return $s }
function ED($e) { $h = @{}; try { $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $h[[string]$n.Name] = [string]$n.InnerText } } } catch {}; return $h }
function HX($s) { try { $s = [string]$s; if ($s -match '^0x') { return [Convert]::ToInt64($s.Substring(2), 16) }; return [int64]$s } catch { return 0 } }
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$since = (Get-Date).AddMinutes(-__SINCE__)
$me = 0; try { $me = [int](Get-WmiObject Win32_Process -Filter ('ProcessId=' + $PID)).ParentProcessId } catch {}
$scrRe = '(?i)\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta)([\s"''|]|$)'
# 41/2 (1.0.173): задания планировщика — ПЕРВЫМ блоком. Раньше стоял после
# тяжёлых запросов событий: таймаут 50с добивал его последним, а пустой
# catch скрывал причину — на сервере «Шедулер: reason=no-inventory, TasksAt=0».
# __INV__=1 — полный снимок TINV (расписание, кто, действие, LastRun/NextRun/
# Result) + маркер TINVK (успех) или TINF с текстом ошибки (идёт на сервер,
# поле tasksErr); иначе — старый поток действий TASK. Служебные задачи
# Microsoft пропускаются. Если cmdlet Get-ScheduledTask недоступен (Windows
# до 8/2012, урезанные системы) — фолбэк COM Schedule.Service: он есть на
# всех Windows и там, где модуля ScheduledTasks нет, и там, где cmdlet падает.
$invOk = $false
$invErr = ''
if (__INV__ -eq 1) {
  $buf = @()
  if ($null -ne (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
    try {
      $buf = @(& {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
          if ($t.TaskPath -match 'Microsoft') { continue }
          $info = $null; try { $info = $t | Get-ScheduledTaskInfo -ErrorAction Stop } catch {}
          $last = ''; $next = ''; $res = ''
          if ($info) {
            if ($info.LastRunTime -gt [datetime]::MinValue) { $last = ISO $info.LastRunTime }
            if ($info.NextRunTime -gt [datetime]::MinValue) { $next = ISO $info.NextRunTime }
            $res = [string]$info.LastTaskResult
          }
          foreach ($a in @($t.Actions)) {
            $ex = [string]$a.Execute
            if ($ex -eq '') { continue }
            O 'TINV' @{path=($t.TaskPath + $t.TaskName); user=([string]$t.Principal.UserId); run=([string]$t.Principal.RunLevel); state=([string]$t.State); exec=$ex; args=([string]$a.Arguments); dir=([string]$a.WorkingDirectory); last=$last; next=$next; result=$res}
          }
        }
      })
      $invOk = $true
    } catch { $invErr = 'Get-ScheduledTask: ' + $_.Exception.Message }
  } else {
    $invErr = 'нет команды Get-ScheduledTask'
  }
  if (-not $invOk) {
    try {
      $buf = @(& {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $stack = New-Object System.Collections.Stack
        $stack.Push($svc.GetFolder('\'))
        while ($stack.Count -gt 0) {
          $folder = $stack.Pop()
          foreach ($t in @($folder.GetTasks(0))) {
            if ($t.Path -match 'Microsoft') { continue }
            $d = $null; try { $d = $t.Definition } catch {}
            if (-not $d) { continue }
            $last = ''; $next = ''; $res = ''
            try {
              if ($t.LastRunTime -gt [datetime]::MinValue) { $last = ISO $t.LastRunTime }
              if ($t.NextRunTime -gt [datetime]::MinValue) { $next = ISO $t.NextRunTime }
              $res = [string]$t.LastTaskResult
            } catch {}
            $user = ''; $run = ''
            try { $user = [string]$d.Principal.UserId } catch {}
            try { if ([int]$d.Principal.RunLevel -eq 1) { $run = 'HighestAvailable' } else { $run = 'Limited' } } catch {}
            $stt = ''
            try { $stt = switch ([int]$t.State) { 1 {'Disabled'} 2 {'Queued'} 3 {'Ready'} 4 {'Running'} default {''} } } catch {}
            foreach ($a in @($d.Actions)) {
              $ex = [string]$a.Execute
              if ($ex -eq '') { continue }
              O 'TINV' @{path=$t.Path; user=$user; run=$run; state=$stt; exec=$ex; args=([string]$a.Arguments); dir=([string]$a.WorkingDirectory); last=$last; next=$next; result=$res}
            }
          }
          foreach ($f in @($folder.GetFolders(0))) { $stack.Push($f) }
        }
      })
      $invOk = $true
      $invErr = ''
    } catch { $invErr = $invErr + '; Schedule.Service: ' + $_.Exception.Message }
  }
  if ($invOk) {
    Write-Output $buf
    O 'TINVK' @{}
  } else {
    O 'TINF' @{e=(CUT $invErr 300)}
  }
} else {
  try {
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
      if ($t.TaskPath -match 'Microsoft') { continue }
      foreach ($a in @($t.Actions)) {
        $ex = [string]$a.Execute
        if ($ex -eq '') { continue }
        O 'TASK' @{exec=$ex; args=([string]$a.Arguments); task=($t.TaskPath + $t.TaskName)}
      }
    }
  } catch {}
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$since} -MaxEvents 600)) {
  if (-not $e) { continue }
  $pp = $e.Properties
  if ($pp.Count -lt 8) { continue }
  $img = [string]$pp[5].Value; $cl = ''; if ($pp.Count -gt 8) { $cl = [string]$pp[8].Value }
  if ($cl -notmatch $scrRe) { continue }
  $cr = HX $pp[7].Value
  if ($me -ne 0 -and $cr -eq $me) { continue }
  $par = ''; if ($pp.Count -gt 13) { $par = [string]$pp[13].Value }
  O 'CMD' @{t=(ISO $e.TimeCreated); pid=(HX $pp[4].Value); ppid=$cr; proc=$img; cmd=(CUT $cl 2000); user=([string]$pp[2].Value + '\' + [string]$pp[1].Value); parent=$par; src='4688'}
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$since} -MaxEvents 600)) {
  if (-not $e) { continue }
  $d = ED $e
  $img = [string]$d['Image']; $cl = [string]$d['CommandLine']
  if ($cl -notmatch $scrRe) { continue }
  $cr = 0; try { $cr = [int64]$d['ParentProcessId'] } catch {}
  if ($me -ne 0 -and $cr -eq $me) { continue }
  O 'CMD' @{t=(ISO $e.TimeCreated); pid=$d['ProcessId']; ppid=$cr; proc=$img; cmd=(CUT $cl 2000); user=$d['User']; parent=[string]$d['ParentImage']; src='sysmon'}
}
O 'END' @{}
`

// collectScriptsOS (1.0.128): the light script check of the minute loop.
func collectScriptsOS(sinceMin int, inv bool) *threatRaw {
	if sinceMin < 2 {
		sinceMin = 2
	}
	if sinceMin > 15 {
		sinceMin = 15
	}
	invStr := "0"
	if inv {
		invStr = "1"
	}
	script := strings.Replace(psScripts, "__SINCE__", strconv.Itoa(sinceMin), 1)
	script = strings.Replace(script, "__INV__", invStr, -1)
	out, err := runPowerShell(script, 50*time.Second)
	r := parseThreat(string(out), time.Now())
	if err != nil && len(out) == 0 {
		r.Errors = append(r.Errors, "PowerShell: "+err.Error())
	}
	// Пустой вывод (ни команд, ни инвентаря) не несём; но инвентарь заданий
	// (TINVK → TasksOK) ценен сам по себе — тихий сервер без запусков
	// скриптов иначе никогда не пришлёт Шедулер, и клиент видит «нет данных»
	// вместо реальных заданий (просьба 1.0.162: «Шедулер так и не работает»).
	if !keepThreatRaw(r, inv) {
		return nil
	}
	return r
}
