//go:build windows

package agent

import (
	"syscall"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// psHyperV lists the virtual machines of a Hyper-V host. One record per
// line: SECTION<TAB>key=value. Without the Hyper-V PowerShell module
// (Server Core without RSAT-Hyper-V-Tools) names and states are read over WMI.
const psHyperV = `
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$T = [char]9
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += $T + $k + '=' + (([string]$v) -replace '[\t\r\n]+', ' ') }; Write-Output $l }
function ISO($d) { if ($d) { try { return ([datetime]$d).ToUniversalTime().ToString('o') } catch {} }; return '' }

$svc = Get-Service vmms
O 'SVC' @{state=[string]$svc.Status}
if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
  O 'BASIC' @{}
  $map = @{2='Running'; 3='Off'; 6='Saved'; 9='Paused'; 32768='Paused'; 32769='Saved'; 32770='Starting'; 32773='Saving'; 32774='Stopping'; 32776='Pausing'; 32777='Resuming'}
  foreach ($c in @(Get-WmiObject -Namespace root\virtualization\v2 -Class Msvm_ComputerSystem -Filter "Caption='Virtual Machine'")) {
    if (-not $c) { continue }
    $st = $map[[int]$c.EnabledState]; if (-not $st) { $st = 'Other' }
    $hl = ''; if ($c.HealthState -eq 20 -or $c.HealthState -eq 25) { $hl = 'critical' }
    O 'VM' @{id=$c.Name; name=$c.ElementName; state=$st; health=$hl; up=[int64]($c.OnTimeInMilliseconds / 1000)}
  }
  O 'END' @{}
  exit
}

try {
  $h = Get-VMHost -ErrorAction Stop
  O 'HOST' @{lcpu=$h.LogicalProcessorCount; mem=$h.MemoryCapacity; vmpath=$h.VirtualMachinePath; vhdpath=$h.VirtualHardDiskPath}
} catch { O 'ERR' @{msg=[string]$_.Exception.Message} }

# guest data from the integration services (KVP): OS and the full name
$kvp = @{}
foreach ($k in @(Get-WmiObject -Namespace root\virtualization\v2 -Class Msvm_KvpExchangeComponent)) {
  if (-not $k) { continue }
  $d = @{}
  foreach ($x in @($k.GuestIntrinsicExchangeItems)) {
    if (-not $x) { continue }
    try { $xd = [xml]$x; $n = ''; $v = ''; foreach ($p in @($xd.INSTANCE.PROPERTY)) { if ($p.NAME -eq 'Name') { $n = [string]$p.VALUE }; if ($p.NAME -eq 'Data') { $v = [string]$p.VALUE } }; if ($n) { $d[$n] = $v } } catch {}
  }
  $kvp[([string]$k.SystemName).ToUpper()] = $d
}
$rep = @{}
foreach ($r in @(Get-VMReplication)) { if ($r) { $rep[[string]$r.VMName] = $r } }

$vms = @()
try { $vms = @(Get-VM -ErrorAction Stop) } catch { O 'ERR' @{msg=[string]$_.Exception.Message} }
foreach ($vm in $vms) {
  if (-not $vm) { continue }
  $id = ([string]$vm.Id).ToUpper()
  $g = $kvp[$id]; $os = ''; $fq = ''
  if ($g) { $os = (([string]$g['OSName']) + ' ' + ([string]$g['OSVersion'])).Trim(); $fq = [string]$g['FullyQualifiedDomainName'] }
  $rl = ''; $r = $rep[[string]$vm.Name]; if ($r) { $rl = ISO $r.LastReplicationTime }
  $up = 0; if ($vm.Uptime) { $up = [int64]$vm.Uptime.TotalSeconds }
  O 'VM' @{id=$id; name=$vm.Name; state=[string]$vm.State; status=[string]$vm.Status; cpu=$vm.CPUUsage; vcpu=$vm.ProcessorCount;
    mem=$vm.MemoryAssigned; mstart=$vm.MemoryStartup; mmin=$vm.MemoryMinimum; mmax=$vm.MemoryMaximum; mdem=$vm.MemoryDemand;
    dyn=$vm.DynamicMemoryEnabled; mst=[string]$vm.MemoryStatus; up=$up; gen=$vm.Generation; ver=$vm.Version;
    hb=[string]$vm.Heartbeat; is=[string]$vm.IntegrationServicesState; os=$os; fqdn=$fq;
    repl=[string]$vm.ReplicationState; rh=[string]$vm.ReplicationHealth; rm=[string]$vm.ReplicationMode; rl=$rl;
    as=[string]$vm.AutomaticStartAction; ast=[string]$vm.AutomaticStopAction; created=(ISO $vm.CreationTime); path=$vm.Path; notes=$vm.Notes}
  foreach ($n in @(Get-VMNetworkAdapter -VM $vm)) {
    if (-not $n) { continue }
    $vl = 0; try { $vv = Get-VMNetworkAdapterVlan -VMNetworkAdapter $n; if ($vv.AccessVlanId) { $vl = $vv.AccessVlanId } } catch {}
    O 'NIC' @{vm=$id; name=$n.Name; sw=$n.SwitchName; mac=$n.MacAddress; ips=(@($n.IPAddresses) -join ','); vlan=$vl; st=(@($n.Status) -join ',')}
  }
  foreach ($d in @(Get-VMHardDiskDrive -VM $vm)) {
    if (-not $d) { continue }
    $ctrl = [string]$d.ControllerType + ' ' + $d.ControllerNumber + ':' + $d.ControllerLocation
    $p = [string]$d.Path; $x = $null
    if ($p -and -not $d.DiskNumber) { $x = Get-VHD -Path $p }
    if ($x) { O 'DISK' @{vm=$id; path=$p; ctrl=$ctrl; type=[string]$x.VhdType; size=$x.Size; file=$x.FileSize; parent=$x.ParentPath} }
    else {
      $miss = 0; if ($p -and -not $d.DiskNumber -and -not (Test-Path -LiteralPath $p)) { $miss = 1 }
      if ($d.DiskNumber -ne $null) { $p = 'Физический диск ' + $d.DiskNumber }
      O 'DISK' @{vm=$id; path=$p; ctrl=$ctrl; miss=$miss}
    }
  }
  foreach ($s in @(Get-VMSnapshot -VM $vm | Sort-Object CreationTime | Select-Object -First 30)) {
    if ($s) { O 'SNAP' @{vm=$id; name=$s.Name; created=(ISO $s.CreationTime); type=[string]$s.SnapshotType} }
  }
}
O 'END' @{}
`

// hyperVInstalled: the Hyper-V management service is registered (the role
// is installed). Checked in the registry so that ordinary servers do not
// start PowerShell for nothing.
func hyperVInstalled() bool {
	var k syscall.Handle
	p, _ := syscall.UTF16PtrFromString(`SYSTEM\CurrentControlSet\Services\vmms`)
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_READ, &k) != nil {
		return false
	}
	syscall.RegCloseKey(k)
	return true
}

// collectHyperV returns nil when the server is not a Hyper-V host.
func collectHyperV() *report.HyperV {
	if !hyperVInstalled() {
		return nil
	}
	out, err := runPowerShell(psHyperV, 150*time.Second)
	hv := parseHyperV(string(out))
	if err != nil && len(hv.VMs) == 0 && hv.Error == "" {
		hv.Error = "PowerShell: " + err.Error()
	}
	return hv
}
