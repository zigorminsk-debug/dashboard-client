//go:build windows

package agent

// Контроль локальной сети на Windows (1.0.309): чтение журнала Security с
// момента прошлого чтения. Агент работает как LocalSystem и журнал читает.
// События:
//   - 5140 — подключение к общей папке (подкатегория «Общий файловый
//     ресурс», успех): кто, с какого адреса, к какой папке;
//   - 5145 — отказ в доступе к файлу в общей папке («Сведения об общем
//     файловом ресурсе», только отказы — успешных проверок слишком много);
//   - 4625 — неудачный вход: сетевой (3), с открытым паролем (8), RDP (10);
//   - 4771 — неудачная проверка Kerberos (контроллер домена);
//   - 4740 — учётная запись заблокирована (контроллер домена);
//   - 1102 — журнал безопасности очищен (заметание следов).
// Общие папки — только выбранные в Zentrix CSL. Скрипт совместим с
// PowerShell 2.0; одна запись на строку: TAG<TAB>k=v… (как psLogons).
//
// Аудит Windows: без него событий 5140/5145/4625 нет. В полной версии агент
// по настройке «включать аудит» сам включает нужные подкатегории (auditpol,
// как аудит процессов — threat_windows.go); лёгкая версия аудит не меняет и
// журнал не читает (только хранит журнал и строит отчёты, если она —
// главный агент).

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Подкатегории аудита (GUID не зависят от языка Windows).
const (
	ngGUIDLogon    = "{0CCE9215-69AE-11D9-BED3-505054503030}" // Вход в систему
	ngGUIDShare    = "{0CCE9224-69AE-11D9-BED3-505054503030}" // Общий файловый ресурс
	ngGUIDDetailed = "{0CCE9244-69AE-11D9-BED3-505054503030}" // Сведения об общем файловом ресурсе
)

const psNetGuard = `
$ErrorActionPreference = 'SilentlyContinue'
$T = [char]9
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += $T + $k + '=' + (([string]$v) -replace '[\t\r\n]+', ' ') }; Write-Output $l }
function ISO($d) { if ($d) { return $d.ToUniversalTime().ToString('o') }; return '' }
function ED($e) { $h = @{}; try { $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $h[[string]$n.Name] = [string]$n.InnerText } }; if ($x.Event.UserData) { foreach ($c in @($x.Event.UserData.FirstChild.ChildNodes)) { if ($c) { $h[[string]$c.LocalName] = [string]$c.InnerText } } } } catch {}; return $h }
function V($s) { if ($s -eq $null) { return '' }; $s = ([string]$s).Trim(); if ($s -eq '-') { return '' }; return $s }
function DU($d, $p) { $u = V $d[$p + 'UserName']; $dm = V $d[$p + 'DomainName']; if ($u -ne '' -and $dm -ne '' -and $dm -ne $u) { return $dm + '\' + $u }; return $u }
function SH($s) { $s = V $s; return ($s -replace '^.*\\', '') }
function AP($g) { try { $a = @(auditpol.exe /get /subcategory:$g /r | Where-Object { $_ } | ConvertFrom-Csv); if ($a.Count -gt 0) { return [string](@($a[0].PSObject.Properties)[4].Value) } } catch {}; return '' }

$since = (Get-Date).AddDays(-1)
try { $since = [datetime]::Parse('SINCE').ToUniversalTime() } catch {}
$watch = @{}
foreach ($s in @(WATCH)) { if ($s) { $watch[([string]$s).ToLower()] = 1 } }
$max = 5000

# auditpol печатает в кодировке OEM: читать до переключения вывода на UTF-8
$aL = AP 'GUID_LOGON'; $aS = AP 'GUID_SHARE'; $aD = AP 'GUID_DETAILED'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
O 'AUD' @{logon=$aL; fileshare=$aS; detailed=$aD}

if ($watch.Count -gt 0) {
  $ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5140; StartTime=$since} -MaxEvents $max)
  if ($ev.Count -ge $max) { O 'ERR' @{msg='подключений к общим папкам больше ' + $max + ' за 5 минут: записана часть'} }
  foreach ($e in $ev) {
    if (-not $e) { continue }
    $d = ED $e
    $sh = SH $d['ShareName']
    if (-not $watch.ContainsKey($sh.ToLower())) { continue }
    $u = DU $d 'Subject'
    if ($u.EndsWith('$')) { continue }
    O 'EV' @{id='5140'; t=(ISO $e.TimeCreated); user=$u; ip=(V $d['IpAddress']); share=$sh}
  }
  # 5145: только отказы (ключевое слово «Аудит отказа»)
  $ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5145; StartTime=$since; Keywords=4503599627370496} -MaxEvents $max)
  if ($ev.Count -ge $max) { O 'ERR' @{msg='отказов в доступе к общим папкам больше ' + $max + ' за 5 минут: записана часть'} }
  foreach ($e in $ev) {
    if (-not $e) { continue }
    $d = ED $e
    $sh = SH $d['ShareName']
    if (-not $watch.ContainsKey($sh.ToLower())) { continue }
    O 'EV' @{id='5145'; t=(ISO $e.TimeCreated); user=(DU $d 'Subject'); ip=(V $d['IpAddress']); share=$sh; path=(V $d['RelativeTargetName']); mask=(V $d['AccessMask'])}
  }
}

$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$since} -MaxEvents $max)
if ($ev.Count -ge $max) { O 'ERR' @{msg='неудачных входов больше ' + $max + ' за 5 минут: записана часть (похоже на подбор пароля)'} }
foreach ($e in $ev) {
  if (-not $e) { continue }
  $d = ED $e
  $lt = V $d['LogonType']
  if ($lt -ne '3' -and $lt -ne '8' -and $lt -ne '10') { continue }
  $u = DU $d 'Target'
  if ($u.EndsWith('$')) { continue }
  O 'EV' @{id='4625'; t=(ISO $e.TimeCreated); user=$u; ip=(V $d['IpAddress']); ws=(V $d['WorkstationName']); lt=$lt; status=(V $d['Status']); sub=(V $d['SubStatus'])}
}
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4771; StartTime=$since} -MaxEvents $max)
foreach ($e in $ev) {
  if (-not $e) { continue }
  $d = ED $e
  $u = V $d['TargetUserName']
  if ($u -eq '' -or $u.EndsWith('$')) { continue }
  O 'EV' @{id='4771'; t=(ISO $e.TimeCreated); user=$u; ip=(V $d['IpAddress']); status=(V $d['Status'])}
}
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740; StartTime=$since} -MaxEvents 1000)
foreach ($e in $ev) {
  if (-not $e) { continue }
  $d = ED $e
  O 'EV' @{id='4740'; t=(ISO $e.TimeCreated); user=(V $d['TargetUserName']); ws=(V $d['TargetDomainName'])}
}
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102; StartTime=$since} -MaxEvents 100)
foreach ($e in $ev) {
  if (-not $e) { continue }
  $d = ED $e
  O 'EV' @{id='1102'; t=(ISO $e.TimeCreated); user=(DU $d 'Subject')}
}
O 'END' @{ok=1}
`

// ngScript подставляет момент чтения и список выбранных общих папок.
func ngScript(since time.Time, watch []string) string {
	q := make([]string, 0, len(watch))
	for _, s := range watch {
		if s = strings.TrimSpace(s); s != "" {
			q = append(q, psQuote(s))
		}
	}
	w := "''"
	if len(q) > 0 {
		w = strings.Join(q, ", ")
	}
	r := strings.NewReplacer("'SINCE'", "'"+since.UTC().Format(time.RFC3339)+"'", "@(WATCH)", "@("+w+")",
		"'GUID_LOGON'", "'"+ngGUIDLogon+"'", "'GUID_SHARE'", "'"+ngGUIDShare+"'", "'GUID_DETAILED'", "'"+ngGUIDDetailed+"'")
	return r.Replace(psNetGuard)
}

// ngCollectOS читает журнал и общие папки этого компьютера.
func ngCollectOS(since time.Time, watch []string) (*ngRead, error) {
	out, err := runPowerShell(ngScript(since, watch), 4*time.Minute)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	host, _ := os.Hostname()
	rd := parseNetGuard(out, host)
	if !strings.Contains(string(out), "END\tok=1") {
		rd.Errs = append(rd.Errs, "чтение журнала не завершилось (таймаут PowerShell)")
	}
	if list, err := winapi.ShareEnum(""); err == nil {
		for _, s := range list {
			if s.UserShare() {
				rd.Shares = append(rd.Shares, ngLocalShare(host, s))
			}
		}
	} else {
		rd.Errs = append(rd.Errs, "список общих папок: "+err.Error())
	}
	return rd, nil
}

// psNetGuardAudit включает аудит для контроля сети: неудачные входы, а при
// выбранных общих папках — подключения к ним и отказы в доступе.
const psNetGuardAudit = `
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
& auditpol.exe /set /subcategory:'GUID_LOGON' /failure:enable | Out-Null
if ($LASTEXITCODE -ne 0) { throw ('auditpol: ' + $LASTEXITCODE) }
if (SHARES) {
  & auditpol.exe /set /subcategory:'GUID_SHARE' /success:enable /failure:enable | Out-Null
  if ($LASTEXITCODE -ne 0) { throw ('auditpol: ' + $LASTEXITCODE) }
  & auditpol.exe /set /subcategory:'GUID_DETAILED' /failure:enable | Out-Null
  if ($LASTEXITCODE -ne 0) { throw ('auditpol: ' + $LASTEXITCODE) }
}
Write-Output 'OK'
`

// ngEnableAudit запускает psNetGuardAudit (только полная версия: вызов
// стоит в ветке !Light, и в exe лёгкого агента этот текст не попадает).
func ngEnableAudit(shares bool) error {
	sh := "$false"
	if shares {
		sh = "$true"
	}
	script := strings.NewReplacer("SHARES", sh, "'GUID_LOGON'", "'"+ngGUIDLogon+"'", "'GUID_SHARE'", "'"+ngGUIDShare+"'",
		"'GUID_DETAILED'", "'"+ngGUIDDetailed+"'").Replace(psNetGuardAudit)
	out, err := runPowerShell(script, time.Minute)
	if err != nil {
		return fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), "OK") {
		return fmt.Errorf("нет ответа: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// ngPlatform подключает чтение журнала, аудит и опрос общих папок.
func ngPlatform(m *ngMonitor) {
	if Light {
		return // лёгкая версия: только журнал и отчёты (light_on.go)
	}
	m.collect = ngCollectOS
	m.setAudit = ngEnableAudit
	m.enum = winapi.ShareEnum
}
