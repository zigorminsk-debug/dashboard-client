package agent

import (
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// parseHyperV reads the output of psHyperV: one record per line,
// SECTION<TAB>key=value… (SVC, BASIC, HOST, VM, NIC, DISK, SNAP, ERR, END).
func parseHyperV(out string) *report.HyperV {
	hv := &report.HyperV{VMs: []report.VM{}}
	idx := map[string]int{}
	svc, ended := "", false
	vmOf := func(kv map[string]string) *report.VM {
		if i, ok := idx[strings.ToUpper(kv["vm"])]; ok {
			return &hv.VMs[i]
		}
		return nil
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) == 0 || f[0] == "" {
			continue
		}
		kv := map[string]string{}
		for _, p := range f[1:] {
			if i := strings.IndexByte(p, '='); i > 0 {
				kv[p[:i]] = strings.TrimSpace(p[i+1:])
			}
		}
		switch f[0] {
		case "SVC":
			svc = kv["state"]
		case "BASIC":
			hv.Basic = true
		case "HOST":
			hv.LogicalCPUs, hv.MemTotal = int(inum(kv["lcpu"])), uint64(num(kv["mem"]))
			hv.VMPath, hv.VHDPath = kv["vmpath"], kv["vhdpath"]
		case "VM":
			id := strings.ToUpper(kv["id"])
			if id == "" || kv["name"] == "" {
				continue
			}
			vm := report.VM{ID: id, Name: kv["name"], State: vmState(kv["state"]), Status: kv["status"],
				CPU: num(kv["cpu"]), VCPU: int(inum(kv["vcpu"])),
				MemAssign: uint64(num(kv["mem"])), MemStartup: uint64(num(kv["mstart"])), MemMin: uint64(num(kv["mmin"])),
				MemMax: uint64(num(kv["mmax"])), MemDemand: uint64(num(kv["mdem"])), DynMem: isTrue(kv["dyn"]), MemStatus: kv["mst"],
				UptimeSec: inum(kv["up"]), Generation: int(inum(kv["gen"])), Version: kv["ver"],
				Heartbeat: kv["hb"], ISState: kv["is"], GuestOS: kv["os"], GuestFQDN: kv["fqdn"],
				ReplState: noneEmpty(kv["repl"]), ReplHealth: noneEmpty(kv["rh"]), ReplMode: noneEmpty(kv["rm"]), ReplLast: ptime(kv["rl"]),
				AutoStart: kv["as"], AutoStop: kv["ast"], Created: ptime(kv["created"]), Path: kv["path"], Notes: trimRunesA(kv["notes"], 300)}
			if strings.Contains(strings.ToLower(kv["health"]), "crit") && !strings.HasSuffix(vm.State, "Critical") {
				vm.State += "Critical"
			}
			if i, ok := idx[id]; ok {
				hv.VMs[i] = vm
			} else {
				idx[id] = len(hv.VMs)
				hv.VMs = append(hv.VMs, vm)
			}
		case "NIC":
			if vm := vmOf(kv); vm != nil {
				n := report.VMNIC{Name: kv["name"], Switch: kv["sw"], MAC: macColons(kv["mac"]), VLAN: int(inum(kv["vlan"])), Status: kv["st"]}
				for _, ip := range strings.Split(kv["ips"], ",") {
					if ip = strings.TrimSpace(ip); ip != "" {
						n.IPs = append(n.IPs, ip)
					}
				}
				vm.NICs = append(vm.NICs, n)
			}
		case "DISK":
			if vm := vmOf(kv); vm != nil {
				vm.Disks = append(vm.Disks, report.VMDisk{Path: kv["path"], Controller: kv["ctrl"], Type: kv["type"],
					Size: uint64(num(kv["size"])), File: uint64(num(kv["file"])), Parent: kv["parent"], Missing: kv["miss"] == "1"})
			}
		case "SNAP":
			if vm := vmOf(kv); vm != nil && len(vm.Snapshots) < 30 {
				vm.Snapshots = append(vm.Snapshots, report.VMSnapshot{Name: kv["name"], Created: ptime(kv["created"]), Type: kv["type"]})
			}
		case "ERR":
			if hv.Error == "" {
				hv.Error = kv["msg"]
			}
		case "END":
			ended = true
		}
	}
	if svc != "" && !strings.EqualFold(svc, "Running") && len(hv.VMs) == 0 {
		hv.Error = "служба управления Hyper-V (vmms) не работает: " + svc
	} else if !ended && hv.Error == "" && !hv.Basic {
		hv.Error = "сбор данных Hyper-V не завершился (превышено время ожидания)"
	}
	return hv
}

// vmState normalizes a state: "Running", "Off", "Saved", "Paused",
// "OffCritical" … (Get-VM prints them in English whatever the language).
func vmState(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "")
	s = strings.ReplaceAll(s, "-", "")
	if s == "" {
		return "Other"
	}
	return s
}

func noneEmpty(s string) string {
	if strings.EqualFold(s, "Disabled") || strings.EqualFold(s, "NotApplicable") || strings.EqualFold(s, "None") {
		return ""
	}
	return s
}

func isTrue(s string) bool { return strings.EqualFold(s, "True") || s == "1" }

// macColons formats 00155D010203 as 00:15:5D:01:02:03.
func macColons(m string) string {
	m = strings.ToUpper(strings.NewReplacer("-", "", ":", "").Replace(m))
	if len(m) != 12 {
		return m
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(m[i : i+2])
	}
	return b.String()
}

func trimRunesA(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
