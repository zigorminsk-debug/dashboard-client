//go:build windows

package agent

import (
	"strings"
	"time"
)

// psSWScan: compatible with PowerShell 2.0. Programs and Features of the
// machine (64- and 32-bit) and of the loaded user profiles (logged-on users);
// system components and updates are skipped. Activation: the products with
// a key in SoftwareLicensingProduct (Windows, Office 2013+) and
// OfficeSoftwareProtectionProduct (Office 2010).
const psSWScan = psWUPrelude + `
function P($k, $user) {
  $v = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
  if (-not $v -or -not $v.DisplayName) { return }
  if ($v.SystemComponent -eq 1 -or $v.ParentKeyName -or ([string]$v.ReleaseType) -match 'Update|Hotfix') { return }
  O 'SW' @{name=$v.DisplayName; ver=$v.DisplayVersion; pub=$v.Publisher; date=$v.InstallDate; user=$user}
}
try {
  foreach ($r in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
    if (Test-Path $r) { foreach ($k in @(Get-ChildItem $r -ErrorAction SilentlyContinue)) { P $k '' } }
  }
  foreach ($u in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    $sid = $u.PSChildName
    if ($sid -notmatch '^S-1-5-21-[0-9-]+$') { continue }
    $p = 'Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\Uninstall'
    if (-not (Test-Path $p)) { continue }
    $name = $sid
    try { $name = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch {}
    foreach ($k in @(Get-ChildItem $p -ErrorAction SilentlyContinue)) { P $k $name }
  }
} catch { E $_ }
foreach ($cls in @('SoftwareLicensingProduct', 'OfficeSoftwareProtectionProduct')) {
  try {
    $q = "SELECT Name, Description, LicenseStatus, GracePeriodRemaining, PartialProductKey, ApplicationID FROM $cls WHERE PartialProductKey IS NOT NULL"
    foreach ($l in @(Get-WmiObject -Query $q -ErrorAction Stop)) {
      if (-not $l) { continue }
      $kind = ''
      if ($l.ApplicationID -eq '55c92734-d682-4d71-983e-d6ec3f16059f') { $kind = 'windows' } elseif ($l.ApplicationID -eq '0ff1ce15-a989-479d-af46-f275c6370663' -or $l.ApplicationID -eq '59a52881-a989-479d-af46-f275c6370663') { $kind = 'office' } else { continue }
      $d = [string]$l.Description; $ch = ''
      if ($d -match 'KMSCLIENT') { $ch = 'Volume:KMS' } elseif ($d -match 'MAK') { $ch = 'Volume:MAK' } elseif ($d -match 'OEM') { $ch = 'OEM' } elseif ($d -match 'RETAIL') { $ch = 'Retail' } elseif ($d -match 'TIMEBASED|SUBSCRIPTION') { $ch = 'Subscription' } elseif ($d -match 'VOLUME') { $ch = 'Volume' }
      O 'ACT' @{kind=$kind; name=$l.Name; ch=$ch; st=$l.LicenseStatus; grace=$l.GracePeriodRemaining; key=$l.PartialProductKey}
    }
  } catch { if ($cls -eq 'SoftwareLicensingProduct') { O 'ACTERR' @{msg=$_.Exception.Message} } }
}
try { O 'PROC' @{n=((@(Get-Process -ErrorAction SilentlyContinue) | ForEach-Object { $_.ProcessName } | Sort-Object -Unique) -join ',')} } catch {}
O 'END' @{ok=1}
`

func swScanOS() (string, error) {
	out, err := runPowerShell(psSWScan, 10*time.Minute)
	return string(out), err
}

// swUninstallOS: the command «sw-uninstall» (1.0.175) — the uninstall entry of
// the exact DisplayName in the machine hives (64- and 32-bit), the quiet
// uninstaller when Windows offers one (QuietUninstallString, msiexec /x /qn),
// then a re-check that the entry is gone. Up to 10 minutes: installers of
// big products are slow.
func swUninstallOS(name string) (string, error) {
	out, err := runPowerShell(swUninstallScript(name), 10*time.Minute)
	return strings.TrimSpace(string(out)), err
}
