//go:build windows

package agent

import (
	"strings"
	"time"
)

// psInquiry (1.0.288): автоматическое расследование находки — ТОЛЬКО ЧТЕНИЕ
// журналов и состояния системы вокруг момента события (inquiry.go разбирает
// вывод). Совместим с PowerShell 2.0+; каждая часть в своём try, отказ одной
// не мешает остальным. Подстановки: __AT__ — момент события (строка ISO в
// кавычках), __LUIDS__ — номера сеансов личных служб, __SVCS__ — остановленные
// службы, __IPS__ — адреса для проверки (всё — через psQuote, номера и адреса
// дополнительно проверены в Go).
const psInquiry = `
$ErrorActionPreference = 'SilentlyContinue'
$T = [char]9
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += $T + $k + '=' + (([string]$v) -replace '[\t\r\n]+', ' ') }; Write-Output $l }
function ISO($d) { if ($d) { return $d.ToUniversalTime().ToString('o') }; return '' }
function CUT($s, $n) { $s = [string]$s; if ($s.Length -gt $n) { return $s.Substring(0, $n) }; return $s }
function ED($e) { $h = @{}; try { $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $h[[string]$n.Name] = [string]$n.InnerText } } } catch {}; return $h }
function UD($e) { $h = @{}; try { $x = [xml]$e.ToXml(); $u = $x.Event.UserData; if ($u) { foreach ($c in @($u.FirstChild.ChildNodes)) { if ($c.LocalName) { $h[[string]$c.LocalName] = [string]$c.InnerText } } } } catch {}; return $h }
function PUB($ip) { $ip = [string]$ip; if ($ip -eq '' -or $ip -eq '-') { return $false }; if ($ip -match '^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|::1$|fe80:|fc|fd)') { return $false }; return $true }
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$at = [DateTime]::Parse(__AT__).ToLocalTime()
$w0 = $at.AddHours(-3); $w1 = $at.AddMinutes(15); $d0 = $at.AddHours(-24)
if ($w1 -gt (Get-Date)) { $w1 = Get-Date }
$luids = @(__LUIDS__)
$svcs = @(__SVCS__)
$ips = @{}
foreach ($i in @(__IPS__)) { if ($i) { $ips[[string]$i] = 1 } }
$skipU = '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+|.*\$)$'

# входы в окне события (интерактивные; сетевые — только с внешних адресов)
$seenL = @{}
try {
  $n = 0
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$w0; EndTime=$w1} -MaxEvents 5000)) {
    if (-not $e) { continue }
    $d = ED $e
    $u = [string]$d['TargetUserName']
    if ($u -match $skipU) { continue }
    $lt = [string]$d['LogonType']
    $ip = [string]$d['IpAddress']; if ($ip -eq '-') { $ip = '' }
    $lid = (([string]$d['TargetLogonId']).ToLower()) -replace '^0x', ''
    $want = ($luids -contains $lid)
    if (-not $want) {
      if ($lt -notmatch '^(2|7|10|11)$' -and -not ($lt -eq '3' -and (PUB $ip))) { continue }
      $n++
      if ($n -gt 60) { continue }
    }
    $seenL[$lid] = 1
    O 'LON' @{t=(ISO $e.TimeCreated); u=([string]$d['TargetDomainName'] + '\' + $u); lt=$lt; ip=$ip; ws=[string]$d['WorkstationName']; lid=$lid}
    if ($ip -and $lt -ne '3') { $ips[$ip] = 1 }
    if ($ip -and $lt -eq '3') { $ips[$ip] = 1 }
  }
} catch {}
# сеансы личных служб, начатые раньше окна (неделя назад)
foreach ($l in $luids) {
  if ($seenL.ContainsKey($l)) { continue }
  try {
    $xp = "*[System[EventID=4624] and EventData[Data[@Name='TargetLogonId']='0x" + $l + "']]"
    foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 1)) {
      if (-not $e) { continue }
      $d = ED $e
      $ip = [string]$d['IpAddress']; if ($ip -eq '-') { $ip = '' }
      O 'LON' @{t=(ISO $e.TimeCreated); u=([string]$d['TargetDomainName'] + '\' + [string]$d['TargetUserName']); lt=[string]$d['LogonType']; ip=$ip; ws=[string]$d['WorkstationName']; lid=$l}
      if ($ip) { $ips[$ip] = 1 }
    }
  } catch {}
}
# выходы (4634 — сеанс завершён, 4647 — пользователь вышел сам)
try {
  $n = 0
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=@(4634,4647); StartTime=$at.AddHours(-1); EndTime=$w1} -MaxEvents 5000)) {
    if (-not $e) { continue }
    $d = ED $e
    $u = [string]$d['TargetUserName']
    if ($u -match $skipU) { continue }
    $lid = (([string]$d['TargetLogonId']).ToLower()) -replace '^0x', ''
    $want = ($luids -contains $lid)
    if (-not $want) {
      if ($e.Id -eq 4634 -and [string]$d['LogonType'] -notmatch '^(2|10|11)$') { continue }
      $n++
      if ($n -gt 40) { continue }
    }
    O 'LOFF' @{t=(ISO $e.TimeCreated); u=([string]$d['TargetDomainName'] + '\' + $u); lid=$lid; id=$e.Id}
  }
} catch {}
# RDP: проверка подлинности (1149) и сеансы (21 вход, 24 отключение, 25 переподключение)
try {
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id=1149; StartTime=$w0; EndTime=$w1} -MaxEvents 50)) {
    if (-not $e) { continue }
    $d = UD $e
    O 'RDP' @{t=(ISO $e.TimeCreated); id=1149; u=([string]$d['Param2'] + '\' + [string]$d['Param1']); ip=[string]$d['Param3']}
    if ($d['Param3']) { $ips[[string]$d['Param3']] = 1 }
  }
} catch {}
try {
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=@(21,24,25); StartTime=$w0; EndTime=$w1} -MaxEvents 60)) {
    if (-not $e) { continue }
    $d = UD $e
    $ip = [string]$d['Address']
    if ($ip -eq 'LOCAL' -or $ip -eq '') { continue }
    O 'RDP' @{t=(ISO $e.TimeCreated); id=$e.Id; u=[string]$d['User']; ip=$ip}
  }
} catch {}
# неудачные входы за сутки по адресам
try {
  $fc = @{}; $fu = @{}; $fl = @{}
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$d0} -MaxEvents 5000)) {
    if (-not $e) { continue }
    $d = ED $e
    $ip = [string]$d['IpAddress']; if ($ip -eq '-' -or $ip -eq '') { $ip = '(локально)' }
    $fc[$ip] = 1 + [int]$fc[$ip]
    if (-not $fl.ContainsKey($ip)) { $fl[$ip] = ISO $e.TimeCreated }
    $u = [string]$d['TargetUserName']
    if (-not $fu.ContainsKey($ip)) { $fu[$ip] = @() }
    if ($u -and $fu[$ip].Count -lt 4 -and $fu[$ip] -notcontains $u) { $fu[$ip] += $u }
  }
  foreach ($k in @($fc.Keys | Sort-Object { -$fc[$_] } | Select-Object -First 10)) { O 'FAIL' @{ip=$k; n=$fc[$k]; users=($fu[$k] -join ', '); last=$fl[$k]} }
} catch {}
# знаком ли адрес: успешные входы с него за 30 дней
$k = 0
foreach ($ip in @($ips.Keys)) {
  if ($ip -notmatch '^[0-9A-Fa-f:.]{3,45}$') { continue }
  $k++; if ($k -gt 4) { break }
  try {
    $xp = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= 2592000000]] and EventData[Data[@Name='IpAddress']='" + $ip + "']]"
    $ev = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 500)
    $first = ''; if ($ev.Count -gt 0) { $first = ISO $ev[$ev.Count - 1].TimeCreated }
    O 'IPH' @{ip=$ip; n=$ev.Count; first=$first}
  } catch { O 'IPH' @{ip=$ip; n=0; first=''} }
}
try { $old = @(Get-WinEvent -LogName Security -MaxEvents 1 -Oldest); if ($old.Count) { O 'LOGAGE' @{t=(ISO $old[0].TimeCreated)} } } catch {}
# остановленные службы — состояние сейчас
if ($svcs.Count -gt 0) {
  $all = @(Get-WmiObject Win32_Service)
  foreach ($s in $svcs) {
    $m = $null
    foreach ($w in $all) { if ($w.DisplayName -eq $s -or $w.Name -eq $s) { $m = $w; break } }
    if ($m) { O 'SVC' @{n=$s; st=$m.State; sm=$m.StartMode} } else { O 'SVC' @{n=$s; st=''; sm=''} }
  }
}
# теневые копии тома
try {
  $sc = @(Get-WmiObject Win32_ShadowCopy -ErrorAction Stop)
  $last = $null
  foreach ($c in $sc) { try { $d = [Management.ManagementDateTimeConverter]::ToDateTime($c.InstallDate); if (-not $last -or $d -gt $last) { $last = $d } } catch {} }
  O 'VSS' @{n=$sc.Count; last=(ISO $last)}
} catch { O 'VSS' @{n=-1} }
# учётные записи и группы за сутки
try {
  $n = 0
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=@(4720,4722,4724,4728,4732,4756); StartTime=$d0} -MaxEvents 200)) {
    if (-not $e) { continue }
    $n++; if ($n -gt 20) { break }
    $d = ED $e
    $mem = [string]$d['MemberName']; if ($mem -eq '-' -or $mem -eq '') { $mem = [string]$d['MemberSid'] }
    O 'ACC' @{t=(ISO $e.TimeCreated); id=$e.Id; s=([string]$d['SubjectDomainName'] + '\' + [string]$d['SubjectUserName']); tg=[string]$d['TargetUserName']; m=$mem}
  }
} catch {}
# задания планировщика за сутки (4698; иначе — журнал планировщика 106)
$tn = 0
try {
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698; StartTime=$d0} -MaxEvents 30)) {
    if (-not $e) { continue }
    $d = ED $e
    if ([string]$d['TaskName'] -match '^\\Microsoft\\') { continue }
    $tn++; if ($tn -gt 15) { break }
    O 'TSK' @{t=(ISO $e.TimeCreated); n=[string]$d['TaskName']; u=([string]$d['SubjectDomainName'] + '\' + [string]$d['SubjectUserName'])}
  }
} catch {}
if ($tn -eq 0) {
  try {
    foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106; StartTime=$d0} -MaxEvents 30)) {
      if (-not $e) { continue }
      $d = ED $e
      if ([string]$d['TaskName'] -match '^\\Microsoft\\') { continue }
      $tn++; if ($tn -gt 15) { break }
      O 'TSK' @{t=(ISO $e.TimeCreated); n=[string]$d['TaskName']; u=[string]$d['UserContext']}
    }
  } catch {}
}
# установленные службы за сутки (7045)
try {
  $n = 0
  foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=$d0} -MaxEvents 30)) {
    if (-not $e) { continue }
    $n++; if ($n -gt 15) { break }
    $d = ED $e
    O 'NSV' @{t=(ISO $e.TimeCreated); n=[string]$d['ServiceName']; p=(CUT $d['ImagePath'] 300); a=[string]$d['AccountName']}
  }
} catch {}
# очистка журналов за сутки
try { foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102; StartTime=$d0} -MaxEvents 5)) { if ($e) { O 'CLR' @{t=(ISO $e.TimeCreated); id=1102} } } } catch {}
try { foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=104; StartTime=$d0} -MaxEvents 5)) { if ($e) { O 'CLR' @{t=(ISO $e.TimeCreated); id=104} } } } catch {}
# новые программы и скрипты за сутки в общих и временных папках
$exe = '(?i)\.(exe|dll|scr|com|pif|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|jar)$'
$script:fn = 0
function SCAN($dir, $depth) {
  if ($script:fn -ge 25) { return }
  $items = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)
  foreach ($f in $items) {
    if ($script:fn -ge 25) { return }
    if ($f.PSIsContainer) {
      if ($depth -gt 0 -and -not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { SCAN $f.FullName ($depth - 1) }
      continue
    }
    if ($f.Name -match $exe -and $f.CreationTime -ge $d0) { $script:fn++; O 'FIL' @{p=$f.FullName; s=$f.Length; t=(ISO $f.CreationTime)} }
  }
}
$drv = $env:SystemDrive; if (-not $drv) { $drv = 'C:' }
SCAN ($drv + '\Users\Public') 2
SCAN $env:ProgramData 1
SCAN ($drv + '\Temp') 1
SCAN ($env:SystemRoot + '\Temp') 1
SCAN ($drv + '\PerfLogs') 1
foreach ($u in @(Get-ChildItem -LiteralPath ($drv + '\Users') -Force -ErrorAction SilentlyContinue)) {
  if ($u.PSIsContainer) { SCAN ($u.FullName + '\AppData\Local\Temp') 0; SCAN ($u.FullName + '\Downloads') 0 }
}
# записки вымогателя за сутки
$nn = 0
$noteRe = '(?i)(decrypt|restore[ _-]?files|recover|how[ _-]?to|readme|ransom|!!!).*\.(txt|html?|hta|url)$'
$nd = @(($drv + '\'), ($drv + '\Users\Public\Desktop'), $env:ProgramData)
foreach ($u in @(Get-ChildItem -LiteralPath ($drv + '\Users') -Force -ErrorAction SilentlyContinue)) { if ($u.PSIsContainer) { $nd += ($u.FullName + '\Desktop') } }
foreach ($dd in $nd) {
  foreach ($f in @(Get-ChildItem -LiteralPath $dd -Force -ErrorAction SilentlyContinue)) {
    if ($nn -ge 10) { break }
    if (-not $f.PSIsContainer -and $f.Name -match $noteRe -and $f.CreationTime -ge $d0) { $nn++; O 'NOTE' @{p=$f.FullName} }
  }
}
try { $mp = Get-MpComputerStatus -ErrorAction Stop; O 'DEF' @{rtp=[int][bool]$mp.RealTimeProtectionEnabled} } catch {}
O 'END' @{}
`

// inquireOS выполняет psInquiry для запроса q.
func inquireOS(q inqQuery) *inqRaw {
	list := func(items []string, ok func(string) bool) string {
		var parts []string
		for _, s := range items {
			if s != "" && ok(s) {
				parts = append(parts, psQuote(s))
			}
		}
		return strings.Join(parts, ",")
	}
	at := q.At
	if at.IsZero() {
		at = time.Now()
	}
	script := strings.Replace(psInquiry, "__AT__", psQuote(at.UTC().Format(time.RFC3339)), 1)
	script = strings.Replace(script, "__LUIDS__", list(q.LUIDs, inqHexRe.MatchString), 1)
	script = strings.Replace(script, "__SVCS__", list(q.Services, func(s string) bool { return len(s) < 260 }), 1)
	script = strings.Replace(script, "__IPS__", list(q.IPs, inqIPRe.MatchString), 1)
	out, err := runPowerShell(script, 2*time.Minute)
	if err != nil && len(out) == 0 {
		return nil
	}
	return parseInquiry(string(out))
}

// inquireFn: расследование доступно (Windows); вне Windows — nil.
var inquireFn = inquireOS
