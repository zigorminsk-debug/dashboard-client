//go:build windows

package agent

// Сбор истории входов на Windows: журнал Security, события 4624
// (LogonType 2 — консоль, 10 — RDP) с момента последнего чтения, плюс
// выключения и перезагрузки сервера (1.0.177): System, 1074 (инициатор)
// и 6008 (внезапное выключение). Агент работает как LocalSystem и журналы
// Security и System читает. Скрипт совместим с PowerShell 2.0, одна запись
// на строку: TAG<TAB>k=v… (как psSecurity).

import (
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const psLogons = `
$ErrorActionPreference = 'SilentlyContinue'
$T = [char]9
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += $T + $k + '=' + (([string]$v) -replace '[\t\r\n]+', ' ') }; Write-Output $l }
function ISO($d) { if ($d) { return $d.ToUniversalTime().ToString('o') }; return '' }
function ED($e) { $h = @{}; try { $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $h[[string]$n.Name] = [string]$n.InnerText } } } catch {}; return $h }
function V($s) { if ($s -eq $null) { return '' }; $s = ([string]$s).Trim(); if ($s -eq '-') { return '' }; return $s }

$since = Get-Date
try { $since = [datetime]::Parse('SINCE').ToUniversalTime() } catch {}
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}

$ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$since} -MaxEvents 4000)
foreach ($e in $ev) {
  if (-not $e) { continue }
  $d = ED $e
  $lt = V $d['LogonType']
  if ($lt -ne '2' -and $lt -ne '10') { continue }
  $u = V $d['TargetUserName']
  if ($u -eq '' -or $u.EndsWith('$') -or $u -eq 'ANONYMOUS LOGON' -or $u.StartsWith('DWM-') -or $u.StartsWith('UMFD-')) { continue }
  $dm = V $d['TargetDomainName']
  if ($dm -eq 'NT AUTHORITY' -or $dm -eq 'NT SERVICE' -or $dm -eq 'Window Manager') { continue }
  $user = $u; if ($dm -ne '' -and $dm -ne $u) { $user = $dm + '\' + $u }
  $ip = (V $d['IpAddress']) -replace '^::ffff:', ''
  if ($ip -eq '127.0.0.1' -or $ip -eq '::1' -or $ip -eq '-') { $ip = '' }
  O 'LOGON' @{t=(ISO $e.TimeCreated); user=$user; type=$lt; ip=$ip}
}

# выключения и перезагрузки сервера (1.0.177): System, 1074 — кто и каким
# процессом инициировал завершение работы/перезагрузку, 6008 — внезапное
# выключение (сбой питания, кнопка). Инициатор: поля EventData, иначе текст
# события («on behalf of user X» / «от имени пользователя X» — буква ё в
# классе отдельно: вне диапазона а-я). SYSTEM и машинные учётки — «система».
$ev = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=1074; StartTime=$since} -MaxEvents 500)
foreach ($e in $ev) {
  if (-not $e) { continue }
  $d = ED $e
  $msg = [string]$e.Message
  $act = ((V $d['ActionType']) + ' ' + $msg).ToLower()
  $kind = 'off'
  if ($act -match 'restart|reboot|перезагруз') { $kind = 'reboot' }
  $u = ''
  foreach ($k in @('SubjectUserName','UserName')) { $x = V $d[$k]; if ($x -ne '') { $u = $x; break } }
  if ($u -eq '') {
    if ($msg -match 'on behalf of (?:user )?([A-Za-z0-9_.\-\\]+)') { $u = $Matches[1] }
    elseif ($msg -match 'от имени (?:пользователя )?([A-Za-z0-9_.\-а-яА-ЯёЁ\\]+)') { $u = $Matches[1] }
  }
  if ($u -eq '' -or $u.EndsWith('$') -or $u -match '^NT (AUTHORITY|SERVICE)') { $u = 'система' }
  $p = ''
  foreach ($k in @('ProcessPath','ProcessName','Application')) { $x = V $d[$k]; if ($x -ne '') { $p = $x; break } }
  if ($p -ne '') { $p = (($p -split '\s+')[0] -replace '^.*\\', '') }
  $rs = V $d['Reason']; $cm = V $d['Comment']
  $text = ''
  if ($p -ne '') { $text = 'процесс: ' + $p }
  if ($rs -ne '') { if ($text -ne '') { $text += ' · ' }; $text += 'причина: ' + $rs }
  if ($cm -ne '') { if ($text -ne '') { $text += ' · ' }; $text += 'комментарий: ' + $cm }
  O 'LOGON' @{t=(ISO $e.TimeCreated); type=$kind; user=$u; text=$text}
}
$ev = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=6008; StartTime=$since} -MaxEvents 500)
foreach ($e in $ev) {
  if (-not $e) { continue }
  O 'LOGON' @{t=(ISO $e.TimeCreated); type='emergency'; user=''; text=([string]$e.Message)}
}
O 'END' @{ok=1}
`

// collectLogonsOS runs the script and parses the output.
func collectLogonsOS(since time.Time) ([]report.LogonEvent, error) {
	out, err := runPowerShell(strings.Replace(psLogons, "'SINCE'", "'"+since.UTC().Format(time.RFC3339)+"'", 1), 3*time.Minute)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return parseLogonsOutput(string(out)), nil
}
