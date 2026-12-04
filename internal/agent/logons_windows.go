//go:build windows

package agent

// Сбор истории входов на Windows: журнал Security, события 4624
// (LogonType 2 — консоль, 10 — RDP) с момента последнего чтения. Агент
// работает как LocalSystem и журнал Security читает. Скрипт совместим с
// PowerShell 2.0, одна запись на строку: TAG<TAB>k=v… (как psSecurity).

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
