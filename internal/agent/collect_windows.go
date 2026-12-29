//go:build windows

package agent

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The script is compatible with PowerShell 2.0 (Windows Server 2008 R2) and
// prints one record per line: SECTION<TAB>key=value<TAB>key=value...
const psScriptHead = `
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += "` + "`t" + `" + $k + '=' + ([string]$v -replace "[` + "`t`r`n" + `]+", ' ') }; Write-Output $l }
function D($w) { if ($w) { try { return ([Management.ManagementDateTimeConverter]::ToDateTime($w)).ToUniversalTime().ToString('o') } catch {} }; return '' }

$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem
$cpu = @(Get-WmiObject Win32_Processor)[0]
$bios = Get-WmiObject Win32_BIOS
# a UPS connected over USB is a battery for Windows (laptops are skipped)
if ($cs.PCSystemType -ne 2) { foreach ($b in @(Get-WmiObject Win32_Battery)) { if ($b) { O 'UPS' @{name=$b.Name; id=$b.DeviceID; charge=$b.EstimatedChargeRemaining; st=$b.BatteryStatus} } } }
O 'OS' @{caption=$os.Caption; version=$os.Version; build=$os.BuildNumber; sp=$os.CSDVersion; boot=(D $os.LastBootUpTime); manufacturer=$cs.Manufacturer; model=$cs.Model; domain=$cs.Domain; cpu=$cpu.Name; serial=$bios.SerialNumber}

if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
  foreach ($d in @(Get-PhysicalDisk)) {
    $r = $null
    try { $r = $d | Get-StorageReliabilityCounter } catch {}
    O 'PDISK' @{name=$d.FriendlyName; serial=$d.SerialNumber; media=$d.MediaType; bus=$d.BusType; size=$d.Size; health=$d.HealthStatus; op=(@($d.OperationalStatus) -join ','); temp=$r.Temperature; wear=$r.Wear; rerr=$r.ReadErrorsUncorrected; werr=$r.WriteErrorsUncorrected; hours=$r.PowerOnHours}
  }
} else {
  foreach ($d in @(Get-WmiObject Win32_DiskDrive)) { O 'PDISK' @{name=$d.Model; serial=$d.SerialNumber; media=$d.MediaType; bus=$d.InterfaceType; size=$d.Size; health=$d.Status} }
}
foreach ($p in @(Get-WmiObject -Namespace root\wmi -Class MSStorageDriver_FailurePredictStatus)) { if ($p) { O 'SMART' @{inst=$p.InstanceName; fail=$p.PredictFailure; reason=$p.Reason} } }
# raw S.M.A.R.T. attributes of SATA disks (1.0.271): 30 entries of 12 bytes
# from offset 2 — id, flags(2), value, worst, raw(6); the low 4 raw bytes.
# 5 reallocated, 187 reported uncorrectable, 197 pending, 198 offline
# uncorrectable, 199 CRC. The disk is matched by PNPDeviceID (= InstanceName
# without the _N suffix) to Win32_DiskDrive for the serial number.
$sdd = @{}
foreach ($sw in @(Get-WmiObject Win32_DiskDrive)) { if ($sw -and $sw.PNPDeviceID) { $sdd[([string]$sw.PNPDeviceID).ToUpper()] = $sw } }
foreach ($sp in @(Get-WmiObject -Namespace root\wmi -Class MSStorageDriver_FailurePredictData)) {
  if (-not $sp -or -not $sp.VendorSpecific) { continue }
  $sv = $sp.VendorSpecific
  $sa = @{inst=$sp.InstanceName}
  $sw = $sdd[(([string]$sp.InstanceName) -replace '_\d+$', '').ToUpper()]
  if ($sw) { $sa['serial'] = $sw.SerialNumber; $sa['model'] = $sw.Model }
  for ($si = 2; $si + 11 -lt $sv.Length; $si += 12) {
    $sid = [int]$sv[$si]
    if ($sid -eq 5 -or $sid -eq 187 -or $sid -eq 197 -or $sid -eq 198 -or $sid -eq 199) {
      $sa['a' + $sid] = [int64]$sv[$si + 5] + 256 * [int64]$sv[$si + 6] + 65536 * [int64]$sv[$si + 7] + 16777216 * [int64]$sv[$si + 8]
    }
  }
  O 'SMARTA' $sa
}

# certificates with a private key: personal (IIS, Exchange, 1C web server) and
# the IIS central certificate store; the RDP store is skipped — Windows
# renews its self-signed certificate itself
foreach ($sn in @('My','WebHosting')) {
  $path = 'Cert:\LocalMachine\' + $sn
  if (-not (Test-Path $path)) { continue }
  foreach ($c in @(Get-ChildItem $path)) {
    if (-not $c.HasPrivateKey) { continue }
    O 'CERT' @{store=$sn; thumb=$c.Thumbprint; subject=$c.Subject; issuer=$c.Issuer; notafter=$c.NotAfter.ToUniversalTime().ToString('o'); self=($c.Subject -eq $c.Issuer)}
  }
}

$since = (Get-Date).AddHours(-24)
$ev = @()
try { $ev = @(Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2; StartTime=$since} -MaxEvents 60 -ErrorAction Stop) } catch { $ev = @() }
# important events of any level: unexpected reboot, BSOD, disk errors, service crashes,
# 1C/SQL process crashes, SQL I/O errors and full log, deleted shadow copies
try { $ev += @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,6008,1001,7,11,51,153,55,98,129,7031,7034,25,33,36; StartTime=$since} -MaxEvents 80 -ErrorAction Stop) } catch {}
try { $ev += @(Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000,823,824,825,9002,1105; StartTime=$since} -MaxEvents 60 -ErrorAction Stop) } catch {}
$seen = @{}
foreach ($e in $ev) {
  $k = [string]$e.RecordId + '|' + $e.LogName; if ($seen[$k]) { continue }; $seen[$k] = 1
  $m = [string]$e.Message; if ($m.Length -gt 400) { $m = $m.Substring(0,400) }
  O 'EVT' @{time=$e.TimeCreated.ToUniversalTime().ToString('o'); log=$e.LogName; level=$e.Level; id=$e.Id; src=$e.ProviderName; msg=$m}
}

# hardware errors of WHEA-Logger for 7 days by event ID (1.0.272): 47 corrected
# memory error (ECC), 19 corrected machine check, 17 corrected PCI Express,
# 18 fatal (other IDs are counted as they are). Get-WinEvent returns the newest first: the text is taken
# from the newest event of each ID. "No events" is not an error.
$wheaW = (Get-Date).AddDays(-7)
$wheaD = (Get-Date).AddHours(-24)
$wheaE = @()
$wheaOK = $false
if (Get-Command Get-WinEvent -ErrorAction SilentlyContinue) {
  $wheaOK = $true
  try { $wheaE = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=$wheaW} -MaxEvents 3000 -ErrorAction Stop) } catch { if (-not ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*')) { $wheaOK = $false }; $wheaE = @() }
}
$wheaN = @{}
foreach ($wheaR in $wheaE) {
  if (-not $wheaR) { continue }
  $wheaK = [string]$wheaR.Id
  $wheaX = $wheaN[$wheaK]
  if (-not $wheaX) {
    $wheaM = [string]$wheaR.Message
    if ($wheaM.Length -gt 300) { $wheaM = $wheaM.Substring(0,300) }
    $wheaX = @{id=$wheaR.Id; day=0; week=0; last=$wheaR.TimeCreated.ToUniversalTime().ToString('o'); msg=$wheaM}
    $wheaN[$wheaK] = $wheaX
  }
  $wheaX.week = $wheaX.week + 1
  if ($wheaR.TimeCreated -ge $wheaD) { $wheaX.day = $wheaX.day + 1 }
}
if ($wheaOK) { O 'WHEAOK' @{n=$wheaE.Count} }
foreach ($wheaK in @($wheaN.Keys)) { O 'WHEA' $wheaN[$wheaK] }

foreach ($s in @(Get-WmiObject Win32_Service -Filter "StartMode='Auto'")) { if ($s) { O 'ASVC' @{name=$s.Name; display=$s.DisplayName; state=$s.State; desc=$s.Description} } }

$rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
O 'REBOOT' @{pending=$rb}

$hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)[0]
if ($hf) { O 'UPD' @{last=$hf.InstalledOn.ToString('yyyy-MM-dd'); kb=$hf.HotFixID} }

if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  $mp = Get-MpComputerStatus
  if ($mp -and $mp.AMServiceEnabled) { O 'AV' @{name='Microsoft Defender'; enabled=$mp.AntivirusEnabled; rt=$mp.RealTimeProtectionEnabled; age=$mp.AntivirusSignatureAge} }
}

# RDP: включён ли удалённый рабочий стол и NLA (1.0.51)
try { $rd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop; $rt = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication,PortNumber -ErrorAction Stop; O 'RDP' @{deny=$rd.fDenyTSConnections; nla=$rt.UserAuthentication; port=$rt.PortNumber} } catch {}
# AMSI (1.0.169): провайдеры подключённого сканирования — их список в
# HKLM\SOFTWARE\Microsoft\AMSI\Providers; пустой или удалённый ключ = AMSI выключено
try { $am = Get-Item 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction Stop; O 'AMSI' @{n=@($am.GetSubKeyNames()).Count} } catch { O 'AMSI' @{n=-1} }
`

// psRemoteIDs: RustDesk / AnyDesk ID — только в полной сборке (в лёгкой
// конфигурация программ удалённого доступа не читается, light_on.go).
const psRemoteIDs = `# ---- remote access IDs (1.0.90): RustDesk (config) and AnyDesk — the panel
# shows them in «Система» as links that open the administrator's program
# id: официальный сервис держит его в config\RustDesk.toml (1.0.110 — все
# типовые пути и обе кавычки: раньше искали только в двух файлах без config\);
# 1.0.114 — служба пишет профиль в AppData\Roaming (LocalService), опции и
# новые сборки — в RustDesk2.toml, кавычки могут отсутствовать
# RustDesk ≥1.2 больше не пишет открытый id — только enc_id (NaCl secretbox,
# ключ MachineGuid): отдаём enc_id + MachineGuid + pk key_pair, расшифровывает
# Go (rustdesk_id.go); старые сборки с открытым id работают как раньше
$id = ''
$encs = @()
$pk = ''
foreach ($f in @(
  "$env:ProgramData\RustDesk\config\RustDesk.toml",
  "$env:ProgramData\RustDesk\RustDesk.toml",
  "$env:ProgramData\RustDesk\config\RustDesk2.toml",
  "$env:ProgramData\RustDesk\RustDesk2.toml",
  "$env:APPDATA\RustDesk\config\RustDesk.toml",
  "$env:APPDATA\RustDesk\RustDesk.toml",
  "$env:APPDATA\RustDesk\config\RustDesk2.toml",
  "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml",
  "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\RustDesk.toml",
  "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml",
  "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Local\RustDesk\config\RustDesk.toml",
  "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Local\RustDesk\RustDesk.toml",
  "$env:ProgramFiles\RustDesk\config\RustDesk.toml",
  "${env:ProgramFiles(x86)}\RustDesk\config\RustDesk.toml"
)) {
  if (Test-Path -LiteralPath $f) {
    $c = [IO.File]::ReadAllText($f)
    if ($c -match "(?m)^\s*id\s*=\s*[\x27\x22]?(\d{4,20})\b") { $id = $Matches[1]; break }
    if ($c -match "(?m)^\s*enc_id\s*=\s*[\x27\x22]([^\x27\x22]+)[\x27\x22]") { $encs += $Matches[1] }
    if ($pk -eq '' -and $c -match "key_pair\s*=\s*\[\s*\[[^\]]*\]\s*,\s*\[([^\]]*)\]") { $pk = $Matches[1] -replace '\s', '' }
  }
}
if ($id) {
  O 'RID' @{rust=$id}
} elseif ($encs.Count) {
  $encs = @($encs | Select-Object -Unique)
  $guid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction SilentlyContinue).MachineGuid
  if ($guid) { O 'RID' @{enc=($encs -join '|'); guid=$guid; pk=$pk} }
}
$aid = ''
$adDir = "$env:ProgramData\AnyDesk"
if (Test-Path -LiteralPath $adDir) {
  foreach ($fc in @(Get-ChildItem -LiteralPath $adDir -Filter '*.cfg' -ErrorAction SilentlyContinue)) {
    $c = [IO.File]::ReadAllText($fc.FullName)
    if ($c -match '(?i)Anynet\.Id\s*=\s*(\d+)') { $aid = $Matches[1]; break }
    if (-not $aid -and $c -match '(?m)^\s*Id\s*=\s*(\d{9,12})\s*$') { $aid = $Matches[1] }
  }
}
if (-not $aid) { try { $rv = Get-ItemProperty 'HKLM:\SOFTWARE\AnyDesk' -ErrorAction Stop; if ("$($rv.ID)" -match '^\d{6,12}$') { $aid = $rv.ID } } catch {} }
if ($aid) { O 'AID' @{any=$aid} }

`

const psScriptTail = `foreach ($t in @(Get-WmiObject -Namespace root\wmi -Class MSAcpi_ThermalZoneTemperature)) { if ($t) { O 'TEMP' @{c=[math]::Round($t.CurrentTemperature / 10 - 273.15, 1)} } }

Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 | ForEach-Object { O 'PROC' @{name=$_.ProcessName; mem=[math]::Round($_.WorkingSet64 / 1MB, 1)} }
# ---- backups: Windows Server Backup
if (-not (Get-Command Get-WBSummary -ErrorAction SilentlyContinue)) { try { Add-PSSnapin Windows.ServerBackup -ErrorAction Stop } catch {} }
if (Get-Command Get-WBSummary -ErrorAction SilentlyContinue) {
  try {
    $wb = Get-WBSummary
    if ($wb -and $wb.LastBackupTime -and $wb.LastBackupTime.Year -gt 2000) {
      $ls = ''; if ($wb.LastSuccessfulBackupTime -and $wb.LastSuccessfulBackupTime.Year -gt 2000) { $ls = $wb.LastSuccessfulBackupTime.ToUniversalTime().ToString('o') }
      O 'WSB' @{last=$ls; lastrun=$wb.LastBackupTime.ToUniversalTime().ToString('o'); hr=$wb.LastBackupResultHR; detail=$wb.DetailedMessage; versions=$wb.NumberOfVersions}
    }
  } catch {}
}
# ---- backups: Veeam Agent / Veeam Backup & Replication (event 190 = job finished)
foreach ($ln in @('Veeam Agent', 'Veeam Backup')) {
  $evs = @()
  try { $evs = @(Get-WinEvent -FilterHashtable @{LogName=$ln; Id=190} -MaxEvents 300 -ErrorAction Stop) } catch { $evs = @() }
  $jobs = @{}
  foreach ($e in $evs) {
    $m = [string]$e.Message; $job = $ln
    if ($m -match "'([^']+)'") { $job = $matches[1] }
    if (-not $jobs.ContainsKey($job)) { $jobs[$job] = @{run=$e; ok=$null} }
    if ($e.Level -eq 4 -and -not $jobs[$job].ok) { $jobs[$job].ok = $e }
  }
  foreach ($job in $jobs.Keys) {
    $r = $jobs[$job].run; $okt = ''
    if ($jobs[$job].ok) { $okt = $jobs[$job].ok.TimeCreated.ToUniversalTime().ToString('o') }
    $m = [string]$r.Message; if ($m.Length -gt 300) { $m = $m.Substring(0,300) }
    O 'VEEAM' @{job=$job; lastrun=$r.TimeCreated.ToUniversalTime().ToString('o'); level=$r.Level; last=$okt; msg=$m}
  }
}
# ---- backups: Task Scheduler jobs that look like backups (1C/SQL dump scripts, archivers)
$script:tc = 0
function TF($f) {
  foreach ($t in @($f.GetTasks(1))) {
    if ($script:tc -ge 30) { return }
    if (-not $t -or -not $t.Enabled) { continue }
    $txt = $t.Name + ' ' + $t.Path; $robo = 0
    try {
      $txt += ' ' + $t.Definition.RegistrationInfo.Description
      foreach ($ac in $t.Definition.Actions) { if ($ac.Type -eq 0) { $txt += ' ' + $ac.Path + ' ' + $ac.Arguments } }
    } catch {}
    if ($txt -notmatch '(?i)backup|бэкап|бекап|резервн|архив|archiv|dump|выгрузк|wbadmin') { continue }
    # updaters of browsers and programs are not backups (admin/backups.go notBackupTasks)
    if ($t.Name -match '(?i)^(Firefox Background Update|Firefox Default Browser Agent|GoogleUpdate|MicrosoftEdgeUpdate|OneDrive (Standalone Update|Reporting|Per-Machine)|Adobe Acrobat Update|AdobeAAMUpdater|Opera scheduled Autoupdate)') { continue }
    if ($txt -match '(?i)robocopy') { $robo = 1 }
    $lr = $t.LastRunTime
    if (-not $lr -or $lr.Year -lt 2001) { continue }
    $nx = ''; try { if ($t.NextRunTime.Year -gt 2000) { $nx = $t.NextRunTime.ToUniversalTime().ToString('o') } } catch {}
    O 'TASK' @{name=$t.Name; path=$t.Path; lastrun=$lr.ToUniversalTime().ToString('o'); res=$t.LastTaskResult; next=$nx; missed=$t.NumberOfMissedRuns; robo=$robo}
    $script:tc++
  }
  foreach ($sf in @($f.GetFolders(0))) { if ($sf -and $sf.Path -notlike '\Microsoft*') { TF $sf } }
}
try { $sch = New-Object -ComObject Schedule.Service; $sch.Connect(); TF $sch.GetFolder('\') } catch {}
# ---- business services: 1C (server, RAS, repository, licences, HASP), SQL, PostgreSQL,
# Kerio, IIS/Apache (1C web publishing), RDS licensing / gateway, AD, DNS, DHCP + the client's list
if (-not $NMWatch) { $NMWatch = @() }
$wl = @($NMWatch | ForEach-Object { ([string]$_).ToLower() })
$apps = @(Get-WmiObject Win32_Service | Where-Object {
  $n = [string]$_.Name; $pn = [string]$_.PathName; $dn = [string]$_.DisplayName
  ($n -like 'MSSQL*' -and $n -notlike 'MSSQLFDLauncher*' -and $n -notlike 'MSSQLLaunchpad*') -or $n -like 'SQLAgent*' -or $n -eq 'SQLSERVERAGENT' -or $n -like 'postgresql*' -or
  $n -like '1C:*' -or $pn -match '(?i)\\(ragent|ras|crserver)\.exe|hasplms' -or (($dn + ' ' + $pn) -match '(?i)1C|1С' -and ($dn + ' ' + $pn) -match '(?i)licen|лиценз') -or
  ($dn + ' ' + $n) -match '(?i)kerio' -or $n -eq 'W3SVC' -or $n -like 'Apache*' -or $n -eq 'TermServLicensing' -or $n -eq 'TSGateway' -or $n -eq 'NTDS' -or $n -eq 'DNS' -or $n -eq 'DHCPServer' -or
  $wl -contains $n.ToLower() -or $wl -contains $dn.ToLower()
})
$found = @{}
foreach ($s in $apps) {
  $mem = 0
  if ($s.ProcessId) { try { $mem = [math]::Round((Get-Process -Id $s.ProcessId -ErrorAction Stop).WorkingSet64 / 1MB, 0) } catch {} }
  $w = 0; if ($wl -contains ([string]$s.Name).ToLower() -or $wl -contains ([string]$s.DisplayName).ToLower()) { $w = 1; $found[([string]$s.Name).ToLower()] = 1; $found[([string]$s.DisplayName).ToLower()] = 1 }
  O 'APP' @{name=$s.Name; display=$s.DisplayName; state=$s.State; mode=$s.StartMode; path=$s.PathName; mem=$mem; w=$w}
}
foreach ($n in $NMWatch) { if (-not $found[([string]$n).ToLower()]) { O 'APP' @{name=$n; display=$n; state='NotFound'; mode=''; path=''; mem=0; w=1} } }
$rp = @(Get-Process rphost -ErrorAction SilentlyContinue)
if ($rp.Count -gt 0) { $sum = 0; $mx = 0; foreach ($p in $rp) { $sum += $p.WorkingSet64; if ($p.WorkingSet64 -gt $mx) { $mx = $p.WorkingSet64 } }; O 'RPHOST' @{count=$rp.Count; mem=[math]::Round($sum / 1MB, 0); max=[math]::Round($mx / 1MB, 0)} }
function SD($v) { if ($v -is [DateTime]) { return $v.ToUniversalTime().ToString('o') }; return '' }
foreach ($s in $apps) {
  if ($s.State -ne 'Running') { continue }
  $inst = $null
  if ($s.Name -eq 'MSSQLSERVER') { $inst = '.' } elseif ($s.Name -like 'MSSQL$*') { $inst = '.\' + $s.Name.Substring(6) }
  if (-not $inst) { continue }
  try {
    $cn = New-Object System.Data.SqlClient.SqlConnection("Server=$inst;Integrated Security=SSPI;Connect Timeout=5;Application Name=NetMonitorAgent")
    $cn.Open()
    $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 30
    $cmd.CommandText = "SELECT ISNULL(HAS_PERMS_BY_NAME('msdb.dbo.backupset','OBJECT','SELECT'),0)"
    $bk = [int]$cmd.ExecuteScalar()
    $bsql = 'NULL, NULL'
    if ($bk -eq 1) { $bsql = "(SELECT MAX(b.backup_finish_date) FROM msdb.dbo.backupset b WHERE b.database_name=d.name AND b.type='D'), (SELECT MAX(b.backup_finish_date) FROM msdb.dbo.backupset b WHERE b.database_name=d.name AND b.type='L')" }
    $cmd.CommandText = "SELECT d.name, d.state_desc, d.recovery_model_desc, (SELECT SUM(CAST(f.size AS bigint))*8/1024.0 FROM sys.master_files f WHERE f.database_id=d.database_id AND f.type=0), (SELECT SUM(CAST(f.size AS bigint))*8/1024.0 FROM sys.master_files f WHERE f.database_id=d.database_id AND f.type=1), $bsql FROM sys.databases d WHERE d.database_id<>2"
    $rd = $cmd.ExecuteReader()
    while ($rd.Read()) { O 'DB' @{inst=$inst; name=$rd[0]; state=$rd[1]; rec=$rd[2]; data=$rd[3]; log=$rd[4]; full=(SD $rd[5]); lg=(SD $rd[6]); bk=$bk} }
    $rd.Close(); $cn.Close()
  } catch { O 'DBERR' @{inst=$inst; msg=$_.Exception.Message} }
}
O 'END' @{ok=1}
`

// heavyScript: скрипт тяжёлого сбора. Лёгкая сборка (light_on.go) — без
// чтения конфигурации RustDesk/AnyDesk; ветка отсекается при компиляции, и
// текст этого раздела в exe лёгкого агента не попадает.
func heavyScript() string {
	if Light {
		return psScriptHead + psScriptTail
	}
	return psScriptHead + psRemoteIDs + psScriptTail
}

func runPowerShell(script string, timeout time.Duration) ([]byte, error) {
	if Light {
		return runPowerShellPlain(script, timeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	if _, err := os.Stat(ps); err != nil {
		ps = "powershell.exe"
	}
	args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"}
	byStdin := psStdinBig(ps, script)
	if byStdin {
		// The script does not fit the command line as -EncodedCommand
		// (32767 limit): run from stdin («-Command -»). Раньше скрипт
		// писался во временный nm-ps-*.ps1 и запускался через -File —
		// антивирусы (Kaspersky) помечали файл как вредоносный скрипт и
		// карантинили его, сбор и команды ломались. Файла больше нет:
		// сканировать нечего (psrun.go).
		args = append(args, "-Command", "-")
	} else {
		args = append(args, "-EncodedCommand", psEncoded(script))
	}
	cmd := exec.CommandContext(ctx, ps, args...)
	if byStdin {
		cmd.Stdin = bytes.NewReader(psStdin(script))
	}
	// do not hang on pipes held open by child processes after the timeout
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	// where the switch to UTF-8 did not take effect the text is in CP866 (textenc.go)
	return fixEncoding(out.Bytes()), err
}

// runPowerShellPlain — запуск PowerShell в лёгкой сборке (1.0.293): текст
// скрипта как есть в командной строке («-Command <скрипт>»), без
// -EncodedCommand, base64 и Invoke-Expression — приёмов, по которым
// антивирусы узнают скрипты-загрузчики; антивирус и журнал процессов видят
// ровно тот скрипт, что выполняется. Командная строка — UTF-16: кириллица в
// скрипте (шаблоны поиска бэкапов, 1С) доходит без потерь, а stdin
// («-Command -») читается построчно в кодировке консоли — пустые строки
// внутри блока и кириллица там ломали скрипт сбора (проверка CI «сбор данных
// как у полного»). Предел — 32767 символов (psPlainArgs); скрипты сбора лёгкой
// версии в несколько раз меньше.
func runPowerShellPlain(script string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	if _, err := os.Stat(ps); err != nil {
		ps = "powershell.exe"
	}
	args, err := psPlainArgs(ps, script)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, ps, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	return fixEncoding(out.Bytes()), err
}

func mapEnum(v string, m map[string]string) string {
	if s, ok := m[strings.TrimSpace(v)]; ok {
		return s
	}
	return v
}

var (
	healthNames = map[string]string{"0": "Healthy", "1": "Warning", "2": "Unhealthy", "5": "Unknown"}
	mediaNames  = map[string]string{"0": "", "3": "HDD", "4": "SSD", "5": "SCM"}
	busNames    = map[string]string{"1": "SCSI", "2": "ATAPI", "3": "ATA", "6": "Fibre Channel", "7": "USB", "8": "RAID", "9": "iSCSI", "10": "SAS", "11": "SATA", "12": "SD", "13": "MMC", "15": "File Backed Virtual", "16": "Storage Spaces", "17": "NVMe"}
	opNames     = map[string]string{"2": "OK", "3": "Degraded", "5": "Predictive Failure", "6": "Error", "10": "Stopped", "53264": "Online"}
)

func collectHeavy() *heavyData {
	h := &heavyData{}
	var sattrs []smartAttrs
	out, err := runPowerShell(psWatchPrefix(watchServices())+heavyScript(), 120*time.Second)
	if err != nil && len(out) == 0 {
		h.Errors = append(h.Errors, "PowerShell: "+err.Error())
		return h
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.Split(line, "\t")
		if len(f) < 2 {
			continue
		}
		kv := map[string]string{}
		for _, p := range f[1:] {
			if i := strings.IndexByte(p, '='); i > 0 {
				kv[p[:i]] = strings.TrimSpace(p[i+1:])
			}
		}
		switch f[0] {
		case "OS":
			h.OS = strings.TrimSpace(kv["caption"] + " " + kv["sp"])
			h.OSVersion = kv["version"]
			h.Manufacturer, h.Model, h.Domain, h.CPUName, h.Serial = kv["manufacturer"], kv["model"], kv["domain"], strings.Join(strings.Fields(kv["cpu"]), " "), kv["serial"]
			if t, err := time.Parse(time.RFC3339Nano, kv["boot"]); err == nil {
				h.BootTime = t
			}
		case "UPS":
			h.USBUPS = append(h.USBUPS, parseUSBUPS(kv["name"], kv["id"]))
		case "PDISK":
			ops := strings.Split(kv["op"], ",")
			for i := range ops {
				ops[i] = mapEnum(ops[i], opNames)
			}
			h.PhysDisks = append(h.PhysDisks, report.PhysDisk{
				Name: kv["name"], Serial: strings.TrimSpace(kv["serial"]), Media: mapEnum(kv["media"], mediaNames), Bus: mapEnum(kv["bus"], busNames),
				Size: uint64(num(kv["size"])), Health: mapEnum(kv["health"], healthNames), OpStatus: strings.Join(ops, ","),
				Temperature: num(kv["temp"]), Wear: num(kv["wear"]), ReadErrors: inum(kv["rerr"]), WriteErrors: inum(kv["werr"]), PowerOnHours: inum(kv["hours"]),
				PredictFailure: strings.EqualFold(kv["health"], "Pred Fail"),
			})
		case "CERT":
			h.Certs = append(h.Certs, parseStoreCert(kv))
		case "SMART":
			if strings.EqualFold(kv["fail"], "True") {
				h.PhysDisks = append(h.PhysDisks, report.PhysDisk{Name: kv["inst"], Health: "Pred Fail", PredictFailure: true})
			}
		case "SMARTA":
			x := smartAttrs{Inst: kv["inst"], Serial: kv["serial"], Model: kv["model"], A: map[string]int64{}}
			for _, id := range []string{"5", "187", "197", "198", "199"} {
				if v, ok := kv["a"+id]; ok && v != "" {
					x.A[id] = inum(v)
				}
			}
			sattrs = append(sattrs, x)
		case "EVT":
			t, _ := time.Parse(time.RFC3339Nano, kv["time"])
			h.Events = append(h.Events, report.Event{Time: t, Log: kv["log"], Level: int(inum(kv["level"])), ID: int(inum(kv["id"])), Source: kv["src"], Message: kv["msg"]})
		case "SVC":
			h.StoppedSvcs = append(h.StoppedSvcs, report.Service{Name: kv["name"], Display: kv["display"], State: kv["state"], Desc: kv["desc"]})
		case "ASVC": // all auto-start services; the stopped ones are also StoppedSvcs
			sv := report.Service{Name: kv["name"], Display: kv["display"], State: kv["state"], Desc: kv["desc"]}
			h.AutoSvcs = append(h.AutoSvcs, sv)
			if !strings.EqualFold(sv.State, "Running") {
				h.StoppedSvcs = append(h.StoppedSvcs, sv)
			}
		case "REBOOT":
			h.PendingReboot = strings.EqualFold(kv["pending"], "True")
		case "UPD":
			h.LastUpdate = kv["last"] + " " + kv["kb"]
		case "AV":
			h.Antivirus = &report.Antivirus{Name: kv["name"], Enabled: strings.EqualFold(kv["enabled"], "True"), RealTime: strings.EqualFold(kv["rt"], "True"), SigAgeDay: int(inum(kv["age"]))}
		case "RDP":
			h.RDP = &report.RdpStatus{Enabled: kv["deny"] == "0", NLA: kv["nla"] == "1", Port: int(inum(kv["port"]))}
		case "AMSI":
			h.AMSI = &report.AmsiStatus{Providers: int(inum(kv["n"]))}
			h.AMSI.Enabled = h.AMSI.Providers > 0
		case "RID":
			if Light {
				break // лёгкая сборка RustDesk не читает (и строк RID не выводит)
			}
			h.RustDeskID = kv["rust"]
			if h.RustDeskID == "" {
				h.RustDeskID = decryptRustDeskID(kv["enc"], kv["guid"], kv["pk"])
			}
		case "AID":
			h.AnyDeskID = kv["any"]
		case "WHEAOK":
			h.WHEAChecked = true
		case "WHEA":
			h.WHEA = append(h.WHEA, report.WHEACount{ID: int(inum(kv["id"])), Day: int(inum(kv["day"])), Week: int(inum(kv["week"])),
				Last: ptime(kv["last"]), Msg: kv["msg"]})
		case "TEMP":
			if v := num(kv["c"]); v > 0 && v < 150 {
				h.Temps = append(h.Temps, v)
			}
		case "WSB":
			b := report.Backup{Name: "Windows Server Backup", Kind: "wsb", Last: ptime(kv["last"]), LastRun: ptime(kv["lastrun"]), Result: "Success"}
			if hr := strings.TrimSpace(kv["hr"]); hr != "" && hr != "0" {
				b.Result = "Failed"
			}
			b.Message = strings.TrimSpace(kv["detail"])
			if v := kv["versions"]; v != "" {
				b.Message = strings.TrimSpace(b.Message + " Копий: " + v)
			}
			h.Backups = append(h.Backups, b)
		case "VEEAM":
			b := report.Backup{Name: "Veeam: " + kv["job"], Kind: "veeam", Last: ptime(kv["last"]), LastRun: ptime(kv["lastrun"]), Message: kv["msg"]}
			switch kv["level"] {
			case "4", "0":
				b.Result = "Success"
			case "3":
				b.Result = "Warning"
			default:
				b.Result = "Failed"
			}
			h.Backups = append(h.Backups, b)
		case "TASK":
			h.Backups = append(h.Backups, taskBackup(kv))
		case "APP":
			h.Apps = append(h.Apps, report.AppService{Kind: appKind(kv["name"], kv["path"], kv["display"]), Name: kv["name"], Display: kv["display"], State: kv["state"],
				StartMode: kv["mode"], Version: versionRe.FindString(kv["path"]), MemMB: num(kv["mem"]), Watched: kv["w"] == "1"})
		case "RPHOST":
			h.Apps = append(h.Apps, report.AppService{Kind: "1c-rphost", Name: "rphost", Display: "Рабочие процессы 1С (rphost)", State: "Running",
				Count: int(inum(kv["count"])), MemMB: num(kv["mem"]), MaxMB: num(kv["max"])})
		case "DB":
			h.Databases = append(h.Databases, report.Database{Instance: kv["inst"], Name: kv["name"], State: kv["state"], Recovery: kv["rec"],
				DataMB: num(kv["data"]), LogMB: num(kv["log"]), LastFull: ptime(kv["full"]), LastLog: ptime(kv["lg"]), BackupKnown: kv["bk"] == "1"})
		case "DBERR":
			if h.DBError != "" {
				h.DBError += "; "
			}
			h.DBError += kv["inst"] + ": " + kv["msg"]
		case "PROC":
			h.TopProcs = append(h.TopProcs, report.Process{Name: kv["name"], MemMB: num(kv["mem"])})
		}
	}
	h.PhysDisks = mergeSmartAttrs(h.PhysDisks, sattrs)
	if err != nil {
		h.Errors = append(h.Errors, "PowerShell: "+err.Error())
	}
	return h
}
