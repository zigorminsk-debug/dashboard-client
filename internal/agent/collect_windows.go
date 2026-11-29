//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The script is compatible with PowerShell 2.0 (Windows Server 2008 R2) and
// prints one record per line: SECTION<TAB>key=value<TAB>key=value...
const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
function O($s, $h) { $l = $s; foreach ($k in $h.Keys) { $v = $h[$k]; if ($v -eq $null) { $v = '' }; $l += "` + "`t" + `" + $k + '=' + ([string]$v -replace "[` + "`t`r`n" + `]+", ' ') }; Write-Output $l }
function D($w) { if ($w) { try { return ([Management.ManagementDateTimeConverter]::ToDateTime($w)).ToUniversalTime().ToString('o') } catch {} }; return '' }

$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem
$cpu = @(Get-WmiObject Win32_Processor)[0]
$bios = Get-WmiObject Win32_BIOS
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

$since = (Get-Date).AddHours(-24)
$ev = @()
try { $ev = @(Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2; StartTime=$since} -MaxEvents 60 -ErrorAction Stop) } catch { $ev = @() }
foreach ($e in $ev) { $m = [string]$e.Message; if ($m.Length -gt 400) { $m = $m.Substring(0,400) }; O 'EVT' @{time=$e.TimeCreated.ToUniversalTime().ToString('o'); log=$e.LogName; level=$e.Level; id=$e.Id; src=$e.ProviderName; msg=$m} }

foreach ($s in @(Get-WmiObject Win32_Service -Filter "StartMode='Auto' AND State<>'Running'")) { if ($s) { O 'SVC' @{name=$s.Name; display=$s.DisplayName; state=$s.State} } }

$rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
O 'REBOOT' @{pending=$rb}

$hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)[0]
if ($hf) { O 'UPD' @{last=$hf.InstalledOn.ToString('yyyy-MM-dd'); kb=$hf.HotFixID} }

if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  $mp = Get-MpComputerStatus
  if ($mp -and $mp.AMServiceEnabled) { O 'AV' @{name='Microsoft Defender'; enabled=$mp.AntivirusEnabled; rt=$mp.RealTimeProtectionEnabled; age=$mp.AntivirusSignatureAge} }
}

foreach ($t in @(Get-WmiObject -Namespace root\wmi -Class MSAcpi_ThermalZoneTemperature)) { if ($t) { O 'TEMP' @{c=[math]::Round($t.CurrentTemperature / 10 - 273.15, 1)} } }

Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 | ForEach-Object { O 'PROC' @{name=$_.ProcessName; mem=[math]::Round($_.WorkingSet64 / 1MB, 1)} }
O 'END' @{ok=1}
`

func runPowerShell(script string, timeout time.Duration) ([]byte, error) {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[i*2], b[i*2+1] = byte(v), byte(v>>8)
	}
	enc := base64.StdEncoding.EncodeToString(b)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	if _, err := os.Stat(ps); err != nil {
		ps = "powershell.exe"
	}
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	return out.Bytes(), err
}

func num(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(strings.Replace(s, ",", ".", 1)), 64)
	return f
}
func inum(s string) int64 { return int64(num(s)) }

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
	out, err := runPowerShell(psScript, 120*time.Second)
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
		case "SMART":
			if strings.EqualFold(kv["fail"], "True") {
				h.PhysDisks = append(h.PhysDisks, report.PhysDisk{Name: kv["inst"], Health: "Pred Fail", PredictFailure: true})
			}
		case "EVT":
			t, _ := time.Parse(time.RFC3339Nano, kv["time"])
			h.Events = append(h.Events, report.Event{Time: t, Log: kv["log"], Level: int(inum(kv["level"])), ID: int(inum(kv["id"])), Source: kv["src"], Message: kv["msg"]})
		case "SVC":
			h.StoppedSvcs = append(h.StoppedSvcs, report.Service{Name: kv["name"], Display: kv["display"], State: kv["state"]})
		case "REBOOT":
			h.PendingReboot = strings.EqualFold(kv["pending"], "True")
		case "UPD":
			h.LastUpdate = kv["last"] + " " + kv["kb"]
		case "AV":
			h.Antivirus = &report.Antivirus{Name: kv["name"], Enabled: strings.EqualFold(kv["enabled"], "True"), RealTime: strings.EqualFold(kv["rt"], "True"), SigAgeDay: int(inum(kv["age"]))}
		case "TEMP":
			if v := num(kv["c"]); v > 0 && v < 150 {
				h.Temps = append(h.Temps, v)
			}
		case "PROC":
			h.TopProcs = append(h.TopProcs, report.Process{Name: kv["name"], MemMB: num(kv["mem"])})
		}
	}
	if err != nil {
		h.Errors = append(h.Errors, "PowerShell: "+err.Error())
	}
	return h
}
