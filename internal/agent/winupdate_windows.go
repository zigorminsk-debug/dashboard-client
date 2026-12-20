//go:build windows

package agent

// wuSupported: см. winupdate_other.go.
const wuSupported = true

import (
	"strconv"
	"time"
)

// psWUPrelude: output in UTF-8, one record per line (as in psScript).
const psWUPrelude = `
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += "` + "`t" + `" + $k + '=' + ([string]$v -replace "[` + "`t`r`n" + `]+", ' ') }; Write-Output $l }
function E($e) { $c = ''; try { if ($e.Exception.HResult) { $c = '0x{0:X8}' -f $e.Exception.HResult } } catch {}; O 'ERR' @{msg=$e.Exception.Message; code=$c} }
`

// The scan: compatible with PowerShell 2.0. The dates of the history are
// in UTC. Security updates are those of
// the category «Security Updates» (0FA1201D-…) or with MsrcSeverity.
const psWUScan = psWUPrelude + `
try {
  $p = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
  $au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
  if ($au -and $au.UseWUServer -eq 1 -and $p.WUServer) { O 'SRC' @{wsus=$p.WUServer} }
} catch {}
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'Zentrix CSL'
  $q = $s.CreateUpdateSearcher()
  try {
    $n = $q.GetTotalHistoryCount()
    if ($n -gt 0) {
      foreach ($h in @($q.QueryHistory(0, [Math]::Min($n, 300)))) {
        if ($h.Operation -eq 1 -and ($h.ResultCode -eq 2 -or $h.ResultCode -eq 3) -and $h.Title -notmatch 'KB2267602|KB4052623|KB915597|Security Intelligence|аналитики системы безопасности') {
          O 'LAST' @{t=$h.Date.ToString('yyyy-MM-ddTHH:mm:ssZ'); title=$h.Title}
        }
      }
    }
  } catch {}
  $r = $q.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  foreach ($u in @($r.Updates)) {
    if (-not $u) { continue }
    $sec = 0
    foreach ($c in @($u.Categories)) { if ([string]$c.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441') { $sec = 1 } }
    O 'WU' @{title=$u.Title; kb=(@($u.KBArticleIDs) -join ','); sev=$u.MsrcSeverity; sec=$sec; size=$u.MaxDownloadSize; dl=[int]$u.IsDownloaded; rb=[int]$u.InstallationBehavior.RebootBehavior}
  }
  O 'END' @{ok=1}
} catch { E $_ }
`

// The installation: everything that does not need the user (EULAs are
// accepted), drivers are not installed.
const psWUInstall = psWUPrelude + `
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'Zentrix CSL'
  $q = $s.CreateUpdateSearcher()
  $r = $q.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $c = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in @($r.Updates)) {
    if (-not $u -or $u.InstallationBehavior.CanRequestUserInput) { continue }
    if (-not $u.EulaAccepted) { try { $u.AcceptEula() } catch {} }
    [void]$c.Add($u)
  }
  O 'FOUND' @{n=$c.Count}
  if ($c.Count -gt 0) {
    $d = $s.CreateUpdateDownloader(); $d.Updates = $c
    $dr = $d.Download()
    O 'DL' @{rc=$dr.ResultCode}
    $ic = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in @($c)) { if ($u.IsDownloaded) { [void]$ic.Add($u) } }
    if ($ic.Count -gt 0) {
      $i = $s.CreateUpdateInstaller(); $i.Updates = $ic
      $ir = $i.Install()
      for ($k = 0; $k -lt $ic.Count; $k++) { O 'RES' @{title=$ic.Item($k).Title; rc=$ir.GetUpdateResult($k).ResultCode} }
      O 'INST' @{rc=$ir.ResultCode; reboot=[int]$ir.RebootRequired}
    }
  }
  O 'END' @{ok=1}
} catch { E $_ }
`

func wuScanOS() (string, error) {
	out, err := runPowerShell(psWUScan, 30*time.Minute)
	return string(out), err
}

func wuInstallOS() (string, error) {
	out, err := runPowerShell(psWUInstall, 4*time.Hour)
	return string(out), err
}

// wuRebootOS: shutdown.exe shows the message to every logged-on user
// (console and remote desktop) and restarts after the timeout; reason
// «Operating system: security fix (planned)».
func wuRebootOS(warnMin int, text string) (string, error) {
	return runHidden(30*time.Second, sysExe("shutdown.exe"), "/r", "/t", strconv.Itoa(warnMin*60), "/d", "p:2:17", "/c", text)
}

func wuAbortOS() (string, error) {
	return runHidden(30*time.Second, sysExe("shutdown.exe"), "/a")
}
