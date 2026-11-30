package agent

import (
	"strings"
	"testing"
)

func TestParseHyperV(t *testing.T) {
	T := "\t"
	out := strings.Join([]string{
		"SVC" + T + "state=Running",
		"HOST" + T + "lcpu=16" + T + "mem=68719476736" + T + "vmpath=D:\\Hyper-V" + T + "vhdpath=D:\\VHD",
		"VM" + T + "id=1f2e3d4c-0000-0000-0000-000000000001" + T + "name=SRV-1C" + T + "state=Running" + T + "status=Работает нормально" + T + "cpu=12" + T + "vcpu=4" +
			T + "mem=8589934592" + T + "dyn=True" + T + "mdem=7000000000" + T + "up=86400" + T + "gen=2" + T + "ver=9.0" + T + "hb=OkApplicationsHealthy" +
			T + "os=Windows Server 2019 Standard 10.0.17763" + T + "fqdn=srv-1c.corp.local" + T + "repl=Replicating" + T + "rh=Critical" + T + "rm=Primary" + T + "rl=2026-11-30T08:00:00.0000000Z" +
			T + "as=StartIfRunning" + T + "created=2024-01-10T10:00:00.0000000Z",
		"VM" + T + "id=1F2E3D4C-0000-0000-0000-000000000002" + T + "name=TEST" + T + "state=Off" + T + "repl=Disabled" + T + "rh=NotApplicable",
		"NIC" + T + "vm=1F2E3D4C-0000-0000-0000-000000000001" + T + "name=Сетевой адаптер" + T + "sw=LAN" + T + "mac=00155D010203" + T + "ips=192.168.1.10,fe80::1" + T + "vlan=10",
		"DISK" + T + "vm=1f2e3d4c-0000-0000-0000-000000000001" + T + "path=D:\\VHD\\srv.vhdx" + T + "ctrl=SCSI 0:0" + T + "type=Dynamic" + T + "size=274877906944" + T + "file=107374182400",
		"DISK" + T + "vm=1F2E3D4C-0000-0000-0000-000000000002" + T + "path=D:\\VHD\\gone.vhdx" + T + "ctrl=SCSI 0:0" + T + "miss=1",
		"SNAP" + T + "vm=1F2E3D4C-0000-0000-0000-000000000001" + T + "name=Перед обновлением" + T + "created=2026-10-01T10:00:00.0000000Z" + T + "type=Standard",
		"END",
	}, "\r\n")
	hv := parseHyperV(out)
	if hv.Error != "" || hv.LogicalCPUs != 16 || len(hv.VMs) != 2 {
		t.Fatalf("%+v", hv)
	}
	a, b := hv.VMs[0], hv.VMs[1]
	if a.ID != "1F2E3D4C-0000-0000-0000-000000000001" || a.State != "Running" || a.VCPU != 4 || !a.DynMem || a.UptimeSec != 86400 || a.ReplHealth != "Critical" || a.ReplLast.IsZero() {
		t.Fatalf("vm a: %+v", a)
	}
	if len(a.NICs) != 1 || a.NICs[0].MAC != "00:15:5D:01:02:03" || len(a.NICs[0].IPs) != 2 || a.NICs[0].VLAN != 10 {
		t.Fatalf("nic: %+v", a.NICs)
	}
	if len(a.Disks) != 1 || a.Disks[0].Type != "Dynamic" || a.Disks[0].File != 107374182400 || len(a.Snapshots) != 1 {
		t.Fatalf("disks/snaps: %+v %+v", a.Disks, a.Snapshots)
	}
	if b.State != "Off" || b.ReplState != "" || b.ReplHealth != "" || len(b.Disks) != 1 || !b.Disks[0].Missing {
		t.Fatalf("vm b: %+v", b)
	}
	// no END: the script was cut by the timeout
	if hv := parseHyperV("SVC\tstate=Running\n"); hv.Error == "" {
		t.Fatal("timeout must be reported")
	}
	// vmms stopped
	if hv := parseHyperV("SVC\tstate=Stopped\nEND\n"); !strings.Contains(hv.Error, "vmms") {
		t.Fatalf("stopped service: %q", hv.Error)
	}
	// WMI fallback with a critical VM
	hv = parseHyperV("SVC\tstate=Running\nBASIC\nVM\tid=X1\tname=DC\tstate=Off\thealth=critical\nEND\n")
	if !hv.Basic || hv.VMs[0].State != "OffCritical" {
		t.Fatalf("basic: %+v", hv)
	}
}
