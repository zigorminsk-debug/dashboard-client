//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// psSecurity reads the Windows Security log and the security settings.
// PowerShell 2.0 compatible; one record per line: SECTION<TAB>key=value...
// The agent service runs as LocalSystem, which may read the Security log.
const psSecurity = `
$ErrorActionPreference = 'SilentlyContinue'
$T = [char]9
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += $T + $k + '=' + (([string]$v) -replace '[\t\r\n]+', ' ') }; Write-Output $l }
function ISO($d) { if ($d) { return $d.ToUniversalTime().ToString('o') }; return '' }
function ED($e) { $h = @{}; try { $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $h[[string]$n.Name] = [string]$n.InnerText } }; if ($x.Event.UserData) { foreach ($c in @($x.Event.UserData.FirstChild.ChildNodes)) { if ($c) { $h[[string]$c.LocalName] = [string]$c.InnerText } } } } catch {}; return $h }
function V($s) { if ($s -eq $null) { return '' }; $s = ([string]$s).Trim(); if ($s -eq '-') { return '' }; return $s }
function DU($d, $p) { $u = V $d[$p + 'UserName']; $dm = V $d[$p + 'DomainName']; if ($u -ne '' -and $dm -ne '') { return $dm + '\' + $u }; return $u }
function SN($sid) { try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return '' } }

$now = Get-Date
$h1 = $now.AddHours(-1); $d1 = $now.AddDays(-1)

$aud = ''
try {
  $ap = @(auditpol.exe /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /r | Where-Object { $_ } | ConvertFrom-Csv)
  if ($ap.Count -gt 0) { $aud = [string](@($ap[0].PSObject.Properties)[4].Value) }
} catch {}
# auditpol prints in the OEM code page: read it before switching the output to UTF-8
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$any = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 1).Count
O 'AUD' @{set=$aud; any=$any}

# 1.0.129/1.0.130/1.0.133: инвентаризация сетевых дисков — ВСЕ общие папки с
# путём, как в net share: скрытые (Имя$), админские (C$/D$/ADMIN$); IPC$ без
# пути не попадает (прежний фильтр на «Имя$» выбрасывал почти всё — в отчёте
# было ~1% шар). Стоит в НАЧАЛЕ скрипта: тяжёлые запросы к Security-журналу
# ниже могут не уложиться в таймаут — блок стоял в конце, при таймауте SHRAT
# не печатался и шары не сохранялись вовсе.
# Пользователи с доступом: ACL шары (Get-SmbShareAccess) ПЛЮС NTFS-ACL самой
# папки (ограничение часто стоит только на NTFS — без этого «нет пользователей»),
# без дублей, до 40 записей. Get-SmbShare есть не везде (старые серверы) —
# запасной путь Win32_Share.
$shrOK = $false
$shr = @()
try {
  $shr = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_ -and $_.Path })
  $shrOK = $true
} catch {}
if (-not $shrOK) {
  try {
    $shr = @(Get-WmiObject Win32_Share | Where-Object { $_ -and $_.Path })
    $shrOK = $true
  } catch {}
}
foreach ($s in $shr) {
  $us = @()
  try {
    foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop)) {
      $who = [string]$a.IdentityName
      if ($who -eq '' -or $us.Count -ge 40) { continue }
      $us += ($who + ':' + [string]$a.AccessRight + '/' + [string]$a.AccessControlType)
    }
  } catch {}
  try {
    if ($us.Count -lt 40 -and $s.Path -and (Test-Path -LiteralPath $s.Path)) {
      foreach ($a in @((Get-Acl -LiteralPath $s.Path -ErrorAction Stop).Access)) {
        if ($us.Count -ge 40) { break }
        $who = [string]$a.IdentityReference
        if ($who -eq '' -or $who -eq 'NT AUTHORITY\SYSTEM') { continue }
        $dup = $false
        foreach ($e in $us) { if (($e.Split(':'))[0].ToLower() -eq $who.ToLower()) { $dup = $true; break } }
        if ($dup) { continue }
        $us += ($who + ':' + [string]$a.FileSystemRights + '/' + [string]$a.AccessControlType)
      }
    }
  } catch {}
  O 'SHR' @{name=$s.Name; path=$s.Path; users=[string]::Join('|', $us)}
}
if (-not $shrOK) { O 'ERR' @{msg='shares: не удалось получить список общих папок (Get-SmbShare и Win32_Share)'} }
O 'SHRAT' @{t=(ISO $now)}

$fails = @{}; $total = 0; $capped = 0
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$h1} -MaxEvents 3000)
if ($ev.Count -ge 3000) { $capped = 1 }
foreach ($e in $ev) {
  if (-not $e) { continue }
  $d = ED $e
  $lt = 0; try { $lt = [int](V $d['LogonType']) } catch {}
  if ($lt -ne 3 -and $lt -ne 8 -and $lt -ne 10) { continue }
  $ip = (V $d['IpAddress']) -replace '^::ffff:', ''
  if ($ip -eq '127.0.0.1' -or $ip -eq '::1') { continue }
  $ws = V $d['WorkstationName']
  $k = $ip; if ($k -eq '') { $k = 'ws:' + $ws }
  $u = DU $d 'Target'
  $total = $total + 1
  $a = $fails[$k]
  if (-not $a) { $a = @{ip=$ip; ws=$ws; n=0; users=@{}; types=@{}; first=$e.TimeCreated; last=$e.TimeCreated}; $fails[$k] = $a }
  $a.n = $a.n + 1
  if ($u -ne '' -and $a.users.Count -lt 8) { $a.users[$u] = 1 }
  $a.types[[string]$lt] = 1
  if ($e.TimeCreated -lt $a.first) { $a.first = $e.TimeCreated }
  if ($e.TimeCreated -gt $a.last) { $a.last = $e.TimeCreated }
}
$r140 = @{}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; Id=140; StartTime=$h1} -MaxEvents 3000)) {
  if (-not $e) { continue }
  $ip = ''; try { $ip = [string]$e.Properties[0].Value } catch {}
  $ip = (V $ip) -replace '^::ffff:', ''
  if ($ip -eq '') { continue }
  $a = $r140[$ip]
  if (-not $a) { $a = @{ip=$ip; ws=''; n=0; users=@{}; types=@{'10'=1}; first=$e.TimeCreated; last=$e.TimeCreated}; $r140[$ip] = $a }
  $a.n = $a.n + 1
  if ($e.TimeCreated -lt $a.first) { $a.first = $e.TimeCreated }
  if ($e.TimeCreated -gt $a.last) { $a.last = $e.TimeCreated }
}
foreach ($k in @($r140.Keys)) { if (-not $fails.ContainsKey($k)) { $fails[$k] = $r140[$k]; $total = $total + $r140[$k].n } }
O 'FAILT' @{total=$total; capped=$capped}
$top = @($fails.Values | Sort-Object { $_.n } -Descending | Select-Object -First 50)
foreach ($a in $top) { if ($a) { O 'FAIL' @{ip=$a.ip; ws=$a.ws; n=$a.n; users=(@($a.users.Keys) -join '|'); types=(@($a.types.Keys) -join ','); first=(ISO $a.first); last=(ISO $a.last)} } }

$ok = @{}
$q = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 86400000]] and EventData[Data[@Name='LogonType']='10']]"
$sel = @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 500)
foreach ($a in @($top | Where-Object { $_ -and $_.ip -ne '' -and $_.n -ge 5 } | Select-Object -First 10)) {
  $ip = $a.ip -replace "'", ''
  $q = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 3600000]] and EventData[Data[@Name='IpAddress']='" + $ip + "']]"
  $sel += @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 20)
}
foreach ($e in $sel) {
  if (-not $e) { continue }
  $d = ED $e
  $u = DU $d 'Target'; $n = V $d['TargetUserName']
  if ($n -eq '' -or $n -eq 'ANONYMOUS LOGON' -or $n.EndsWith('$')) { continue }
  $ip = (V $d['IpAddress']) -replace '^::ffff:', ''
  $lt = V $d['LogonType']
  $k = $u + '|' + $ip + '|' + $lt
  $a = $ok[$k]
  if (-not $a) { $a = @{user=$u; ip=$ip; type=$lt; n=0; last=$e.TimeCreated}; $ok[$k] = $a }
  $a.n = $a.n + 1
  if ($e.TimeCreated -gt $a.last) { $a.last = $e.TimeCreated }
}
foreach ($a in @($ok.Values)) { O 'LOGON' @{user=$a.user; ip=$a.ip; type=$a.type; n=$a.n; last=(ISO $a.last)} }

foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=@(4740,4720,4732,4728,4756,1102); StartTime=$d1} -MaxEvents 300)) {
  if (-not $e) { continue }
  $d = ED $e; $t = ISO $e.TimeCreated; $by = DU $d 'Subject'
  if ($e.Id -eq 4740) { O 'SEV' @{t=$t; kind='lockout'; id=4740; user=(V $d['TargetUserName']); detail=(V $d['TargetDomainName'])} }
  elseif ($e.Id -eq 4720) { O 'SEV' @{t=$t; kind='user-created'; id=4720; user=(DU $d 'Target'); by=$by} }
  elseif ($e.Id -eq 1102) { O 'SEV' @{t=$t; kind='log-cleared'; id=1102; by=$by; detail='Security'} }
  else {
    $m = ''; $sid = V $d['MemberSid']
    if ($sid -ne '') { $m = SN $sid }
    if ($m -eq '') { $m = V $d['MemberName']; if ($m -match '^CN=([^,]+)') { $m = $matches[1] } }
    if ($m -eq '') { $m = $sid }
    O 'SEV' @{t=$t; kind='group-add'; id=$e.Id; user=$m; group=(DU $d 'Target'); sid=(V $d['TargetSid']); by=$by}
  }
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(104,7045); StartTime=$d1} -MaxEvents 100)) {
  if (-not $e) { continue }
  $d = ED $e; $t = ISO $e.TimeCreated
  if ($e.Id -eq 104) {
    if ([string]$e.ProviderName -notlike '*Eventlog*') { continue }
    O 'SEV' @{t=$t; kind='log-cleared'; id=104; by=(DU $d 'Subject'); detail=(V $d['Channel'])}
  } else {
    O 'SEV' @{t=$t; kind='service'; id=7045; user=(V $d['AccountName']); detail=((V $d['ServiceName']) + ': ' + (V $d['ImagePath']))}
  }
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116; StartTime=$d1} -MaxEvents 50)) {
  if (-not $e) { continue }
  $d = ED $e
  # Severity: цифры 1..5 (1-4 или 1,2,4,5) либо слово (Low/Moderate/High/Severe)
  $raw = V $d['Severity']; if ($raw -eq '') { $raw = V $d['Severity ID'] }; if ($raw -eq '') { $raw = V $d['Severity Name'] }
  $sv = 0
  if ($raw -match '^\d+$') { $sv = [int]$raw }
  elseif ($raw -match 'sev') { $sv = 5 }
  elseif ($raw -match 'high|crit') { $sv = 4 }
  elseif ($raw -match 'mod|med') { $sv = 2 }
  elseif ($raw -match 'low') { $sv = 1 }
  O 'SEV' @{t=(ISO $e.TimeCreated); kind='av'; id=1116; sev=$sv; user=(V $d['Detection User']); detail=((V $d['Threat Name']) + ' ' + (V $d['Path']))}
}

# Kaspersky Endpoint Security (1.0.231): срабатки. KES пишет события в
# выделенный журнал приложений и служб «Kaspersky Event Log» и в журнал
# Application (источник «Kaspersky Endpoint Security…», ключ «Сохранять
# в журнале событий Windows»). Формат и язык сообщений зависят от версии —
# отбираем по тексту (обнаружение/действие), в деталь идёт само сообщение
# (вердикт, объект, действие); журнал может отсутствовать — ошибка глушится.
foreach ($ln in @('Kaspersky Event Log', 'Application')) {
  $kq = @{LogName=$ln; StartTime=$d1}
  if ($ln -eq 'Application') { $kq['ProviderName'] = '*Kaspersky*' }
  foreach ($e in @(Get-WinEvent -FilterHashtable $kq -MaxEvents 200 -ErrorAction SilentlyContinue)) {
    if (-not $e) { continue }
    $km = [string]$e.Message
    if ($km -notmatch '(?i)(обнаружен|вредонос|карантин|лечени|detected|malicious|quarantin|cured|risktool|not-a-virus|adware)') { continue }
    if ($km -match '(?i)(не\s*обнаружен|not\s*detected)') { continue }
    $kt = ($km -replace '\s+', ' ').Trim()
    if ($kt.Length -gt 300) { $kt = $kt.Substring(0, 300) }
    $ks = 2
    if ($kt -match '(?i)(not-a-virus|risktool|adware|рекламн)') { $ks = 1 }
    if ($kt -match '(?i)(троян|вирус|черв|бэкдор|backdoor|trojan|worm|virus|шифровальщик|ransom|кейлог|keylog|майнер|miner|exploit|rootkit)') { $ks = 3 }
    O 'SEV' @{t=(ISO $e.TimeCreated); kind='av'; id=$e.Id; sev=$ks; detail=('KES: ' + $kt)}
  }
}

$adm = 0
try {
  $an = (SN 'S-1-5-32-544').Split('\')[-1]
  if ($an -eq '') { $an = 'Administrators' }
  $g = [ADSI]('WinNT://./' + $an + ',group')
  foreach ($m in @($g.psbase.Invoke('Members'))) {
    if (-not $m) { continue }
    $p = [string]$m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
    $parts = @(($p -replace '^WinNT://', '') -split '/')
    if ($parts.Count -ge 2) { $n = $parts[$parts.Count - 2] + '\' + $parts[$parts.Count - 1] } else { $n = $parts[0] }
    O 'ADM' @{group=$an; name=$n}
  }
  $adm = 1
} catch {}
if ((Get-WmiObject Win32_ComputerSystem).DomainRole -ge 4) {
  try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $dom = Get-ADDomain
    foreach ($r in @('512', '519')) {
      try {
        $gsid = $dom.DomainSID.Value + '-' + $r
        $gn = (Get-ADGroup -Identity $gsid -ErrorAction Stop).Name
        foreach ($m in @(Get-ADGroupMember -Identity $gsid -Recursive -ErrorAction Stop)) { if ($m) { O 'ADM' @{group=$gn; name=($dom.NetBIOSName + '\' + $m.SamAccountName)} } }
      } catch {}
    }
  } catch { O 'ERR' @{msg='AD: ' + $_.Exception.Message} }
}
O 'ADMOK' @{ok=$adm}

$sc = -1; $so = ''; $sn = 0
try {
  $l = @(Get-WmiObject Win32_ShadowCopy -ErrorAction Stop | Where-Object { $_ }); $sc = $l.Count; $so = 0
  $lim = [DateTime]::UtcNow.AddDays(-3); $ep = New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)
  foreach ($s in $l) { try { $d = [Management.ManagementDateTimeConverter]::ToDateTime($s.InstallDate).ToUniversalTime(); if ($d -lt $lim) { $so++ }; $u = [int64]($d - $ep).TotalSeconds; if ($u -gt $sn) { $sn = $u } } catch {} }
} catch {}
O 'SHADOW' @{n=$sc; old=$so; newest=$sn}

$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rt = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
if ($ts) { O 'RDP' @{deny=$ts.fDenyTSConnections; port=$rt.PortNumber; nla=$rt.UserAuthentication} }

foreach ($s in @(Get-WmiObject Win32_Share -Filter 'Type=0')) {
  if ($s -and $s.Path -and @('SYSVOL', 'NETLOGON', 'print$') -notcontains $s.Name) { O 'SHARE' @{name=$s.Name; path=$s.Path} }
}
# 1.0.129: отказы в доступе к файлам и папкам (аудит доступа к объектам;
# любой4656 в журнале за месяц означает, что аудит включён)
$w = $now.AddMinutes(-7)
$da = 0
try { $da = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4656} -MaxEvents 1).Count } catch {}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4656; StartTime=$w} -MaxEvents 2000)) {
  if (-not $e) { continue }
  $d = @{}
  try { $d = ED $e } catch { continue }
  if (((V $d['Status']).ToLower()) -ne '0xc0000022') { continue }
  $obj = V $d['ObjectName']
  if ($obj -eq '') { continue }
  O 'DENYE' @{rec=$e.RecordId; t=(ISO $e.TimeCreated); user=(DU $d 'Subject'); obj=$obj}
}
O 'DENYAUD' @{any=$da}
O 'END' @{}
`

// collectSecurityOS runs psSecurity and returns the report and the local
// paths of the shared folders.
func collectSecurityOS() (*report.SecReport, []string) {
	out, err := runPowerShell(psSecurity, 3*time.Minute)
	r, shares := parseSecurity(string(out), time.Now())
	if err != nil && len(out) == 0 {
		r.Errors = append(r.Errors, "PowerShell: "+err.Error())
	}
	return r, shares
}

func hideFile(path string) {
	p, err := syscall.UTF16PtrFromString(path)
	if err == nil {
		syscall.SetFileAttributes(p, syscall.FILE_ATTRIBUTE_HIDDEN)
	}
}

// extraCanaryDirs: the public documents folder is attacked by every
// ransomware and exists on every server, also without shared folders.
func extraCanaryDirs() []string {
	pub := os.Getenv("PUBLIC")
	if pub == "" {
		pub = `C:\Users\Public`
	}
	return []string{filepath.Join(pub, "Documents")}
}
