package admin

import (
	"os"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeTestFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
}

func sampleReport() *report.Report {
	now := time.Now()
	return &report.Report{
		AgentVersion: "1.0.3", Hostname: "SRV1", OS: "Windows Server 2019", CollectedAt: now,
		Disks:           []report.Disk{{Mount: "C:", Total: 100 << 30, Free: 50 << 30, FreePct: 50}},
		CommandsEnabled: true,
		StoppedSvcs:     []report.Service{{Name: "MSSQLSERVER", Display: "SQL Server (MSSQLSERVER)", State: "Stopped"}},
		Backups: []report.Backup{
			{Name: "1С", Kind: "folder", Path: `D:\Backup`, Last: now.Add(-80 * time.Hour), MaxAgeH: 26, Newest: "base.zip"},
			{Name: "Windows Server Backup", Kind: "wsb", Last: now.Add(-50 * time.Hour), LastRun: now.Add(-2 * time.Hour), Result: "Failed", Message: "Диск недоступен"},
		},
		Apps: []report.AppService{{Kind: "mssql", Name: "MSSQLSERVER", Display: "SQL Server (MSSQLSERVER)", State: "Stopped", StartMode: "Auto"}},
		Databases: []report.Database{
			{Instance: ".", Name: "Buh", State: "ONLINE", Recovery: "SIMPLE", DataMB: 5000, LogMB: 100, LastFull: now.Add(-30 * 24 * time.Hour), BackupKnown: true},
			{Instance: ".", Name: "Old", State: "SUSPECT", BackupKnown: true},
		},
	}
}

func reportResult(id string) report.CommandResult {
	return report.CommandResult{ID: id, Action: "service-restart", OK: true, Output: "Служба перезапущена", Time: time.Now()}
}
