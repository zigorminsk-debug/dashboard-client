package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestMatchMask(t *testing.T) {
	for _, c := range []struct {
		name, mask string
		want       bool
	}{
		{"base.ZIP", "*.zip", true}, {"base.bak", "*.zip;*.bak", true}, {"base.txt", "*.zip; *.bak", false},
		{"x", "", true}, {"x", "*.*", true}, {"1Cv8.1CD", "1cv8*", true},
	} {
		if got := matchMask(c.name, c.mask); got != c.want {
			t.Errorf("matchMask(%q,%q) = %v", c.name, c.mask, got)
		}
	}
}

func TestScanBackupFolder(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "2026", "11"), 0700)
	old := filepath.Join(dir, "old.zip")
	newest := filepath.Join(dir, "2026", "11", "new.zip")
	os.WriteFile(old, []byte("12345"), 0600)
	os.WriteFile(newest, []byte("123"), 0600)
	os.WriteFile(filepath.Join(dir, "log.txt"), []byte("x"), 0600)
	os.Chtimes(old, time.Now().Add(-72*time.Hour), time.Now().Add(-72*time.Hour))
	os.Chtimes(newest, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
	b := ScanBackupFolder(report.BackupTask{Name: "1С", Path: dir, Mask: "*.zip", MaxAgeHours: 26})
	if b.Error != "" || b.Files != 2 || b.Size != 8 || !strings.HasSuffix(b.Newest, "new.zip") {
		t.Fatalf("scan: %+v", b)
	}
	if age := time.Since(b.Last); age < time.Hour || age > 3*time.Hour {
		t.Fatalf("last = %v", b.Last)
	}
	if b := ScanBackupFolder(report.BackupTask{Path: dir, Mask: "*.bak"}); !strings.Contains(b.Error, "маске") {
		t.Fatalf("mask error: %+v", b)
	}
	if b := ScanBackupFolder(report.BackupTask{Path: filepath.Join(dir, "nope")}); b.Error != "папка не найдена" {
		t.Fatalf("missing: %+v", b)
	}
	if b := ScanBackupFolder(report.BackupTask{Path: old}); b.Files != 1 || b.Newest != "old.zip" {
		t.Fatalf("single file: %+v", b)
	}
}

func TestBackupTasksPersist(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.bak"), []byte("x"), 0600)
	SetBackupTasks([]report.BackupTask{{Name: "SQL", Path: dir, Mask: "*.bak", MaxAgeHours: 24}})
	if _, err := os.Stat(filepath.Join(Dir(), "tasks.json")); err != nil {
		t.Fatal("tasks not saved")
	}
	res, ok := scanBackups()
	if !ok || len(res) != 1 || res[0].Name != "SQL" || res[0].Files != 1 {
		t.Fatalf("scanBackups = %+v %v", res, ok)
	}
	// cached result: a new file is not seen until the cache is reset
	os.WriteFile(filepath.Join(dir, "b.bak"), []byte("x"), 0600)
	if res, _ := scanBackups(); res[0].Files != 1 {
		t.Fatal("cache not used")
	}
	resetScanCache()
	if res, _ := scanBackups(); res[0].Files != 2 {
		t.Fatal("cache not reset")
	}
	SetBackupTasks(nil)
	if res, ok := scanBackups(); !ok || len(res) != 0 {
		t.Fatal("tasks not cleared")
	}
}

func TestCommands(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("NM_AGENT_TEMP", tmp)
	old := filepath.Join(tmp, "old.tmp")
	fresh := filepath.Join(tmp, "fresh.tmp")
	os.WriteFile(old, make([]byte, 1024), 0600)
	os.WriteFile(fresh, []byte("x"), 0600)
	os.Chtimes(old, time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour))
	res := Execute(report.Command{ID: "1", Action: "clean-temp"}, nil)
	if !res.OK || !strings.Contains(res.Output, "Удалено файлов: 1") {
		t.Fatalf("clean-temp: %+v", res)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old file not removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh file removed")
	}
	if n, _ := CleanDir("C:", 0); n != 0 {
		t.Fatal("short paths must be refused")
	}
	if res := Execute(report.Command{ID: "2", Action: "rm -rf"}, nil); res.OK {
		t.Fatal("unknown command executed")
	}
	if res := Execute(report.Command{ID: "3", Action: "service-stop", Arg: "x;format c:"}, nil); res.OK || !strings.Contains(res.Output, "имя службы") {
		t.Fatalf("bad service name: %+v", res)
	}
	stop := make(chan struct{})
	defer close(stop)
	col := NewCollector(stop)
	if res := Execute(report.Command{ID: "4", Action: "refresh"}, col); !res.OK {
		t.Fatal("refresh failed")
	}
	col.mu.Lock()
	forced := col.force
	col.mu.Unlock()
	if !forced {
		t.Fatal("refresh must force heavy collection")
	}
}

// spooler-clean должна быть известной командой (не «неизвестная команда»).
// На Windows команда реально останавливает Spooler — там не запускаем.
func TestSpoolerCleanDispatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("команда останавливает реальный диспетчер печати")
	}
	res := Execute(report.Command{ID: "sc", Action: "spooler-clean"}, nil)
	if strings.Contains(res.Output, "неизвестная команда") {
		t.Fatalf("spooler-clean не распознана: %+v", res)
	}
	if res.OK || !strings.Contains(res.Output, "только в Windows") {
		t.Fatalf("spooler-clean вне Windows: %+v", res)
	}
}

func TestAppKind(t *testing.T) {
	for name, want := range map[string]string{"MSSQLSERVER": "mssql", "MSSQL$SQLEXPRESS": "mssql", "SQLAgent$X": "mssql-agent",
		"SQLSERVERAGENT": "mssql-agent", "postgresql-x64-15": "postgres", "1C:Enterprise 8.3 Server Agent (x86-64)": "1c"} {
		if got := appKind(name); got != want {
			t.Errorf("appKind(%q) = %s", name, got)
		}
	}
	if v := versionRe.FindString(`"C:\Program Files\1cv8\8.3.24.1548\bin\ragent.exe" -srvc`); v != "8.3.24.1548" {
		t.Errorf("version = %q", v)
	}
	if !ptime("2026-11-29T10:00:00.1234567Z").Equal(time.Date(2026, 11, 29, 10, 0, 0, 123456700, time.UTC)) {
		t.Error("ptime")
	}
}

func TestCommandsAllowed(t *testing.T) {
	c := &Config{Server: "https://1.2.3.4:8766", AllowCommands: true}
	if !c.CommandsAllowed() {
		t.Fatal("https + allow must permit commands")
	}
	c.Server = "http://1.2.3.4:8766"
	if c.CommandsAllowed() {
		t.Fatal("plain http must not permit commands")
	}
	c.Server, c.AllowCommands = "https://x", false
	if c.CommandsAllowed() {
		t.Fatal("disabled commands")
	}
}

// parseStoreCert: the CERT record of the PowerShell collector → report.StoreCert
func TestParseStoreCert(t *testing.T) {
	kv := map[string]string{"store": "My", "thumb": "AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12",
		"subject": "CN=vpn.office.by, OU=IT", "issuer": "CN=Example CA, DC=local",
		"notafter": "2027-03-01T00:00:00.0Z", "self": "False"}
	c := parseStoreCert(kv)
	if c.Store != "My" || c.Thumb != "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12" || c.Subject != "CN=vpn.office.by, OU=IT" ||
		c.Issuer != "CN=Example CA, DC=local" || c.Self || c.NotAfter.Year() != 2027 || c.NotAfter.Month() != 3 {
		t.Fatalf("store cert: %+v", c)
	}
	kv["self"] = "True"
	kv["thumb"] = ""
	if c := parseStoreCert(kv); !c.Self || c.Thumb != "" {
		t.Fatalf("self-signed: %+v", c)
	}
}

// normalizeMAC: форматы MAC для команды wol.
func TestNormalizeMAC(t *testing.T) {
	ok := map[string]string{
		"00:11:22:33:44:55":   "00:11:22:33:44:55",
		"00-11-22-33-44-55":   "00:11:22:33:44:55",
		"001122334455":        "00:11:22:33:44:55",
		" 00:11:22:33:44:55 ": "00:11:22:33:44:55",
		"AA-BB-CC-DD-EE-FF":   "AA:BB:CC:DD:EE:FF",
	}
	for in, want := range ok {
		got, err := normalizeMAC(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "00:11:22:33:44", "zz:11:22:33:44:55", "00:11:22:33:44:55:66", "магический"} {
		if _, err := normalizeMAC(bad); err == nil {
			t.Errorf("%q: must fail", bad)
		}
	}
	// неверный MAC — осмысленная ошибка без попытки отправки
	if _, err := wolSend("00:11:22:33:44"); err == nil || !strings.Contains(err.Error(), "неверный MAC") {
		t.Errorf("wolSend bad mac: %v", err)
	}
}

// threat-heal должна быть известной командой (не «неизвестная команда»).
// На Windows команда завершает процессы и перемещает файлы — не запускаем.
func TestThreatHealDispatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("команда обрабатывает реальные процессы и файлы")
	}
	res := Execute(report.Command{ID: "th", Action: "threat-heal"}, nil)
	if strings.Contains(res.Output, "неизвестная команда") {
		t.Fatalf("threat-heal не распознана: %+v", res)
	}
	if res.OK || !strings.Contains(res.Output, "только в Windows") {
		t.Fatalf("threat-heal вне Windows: %+v", res)
	}
}
