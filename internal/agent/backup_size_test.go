package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func writeAged(t *testing.T, dir, name string, size int, age time.Duration) {
	t.Helper()
	p := filepath.Join(dir, name)
	os.MkdirAll(filepath.Dir(p), 0755)
	if err := os.WriteFile(p, make([]byte, size), 0644); err != nil {
		t.Fatal(err)
	}
	mt := time.Now().Add(-age)
	os.Chtimes(p, mt, mt)
}

func TestNamePattern(t *testing.T) {
	if namePattern("Base_2026-11-28_0300.BAK") != namePattern("base_2026-11-29_0310.bak") {
		t.Fatal("same series expected")
	}
	if namePattern("base_2026-11-28.bak") == namePattern("zup_2026-11-28.bak") {
		t.Fatal("different series expected")
	}
}

func TestScanBackupFolderSizes(t *testing.T) {
	dir := t.TempDir()
	// the series "buh": 100 KB copies, the newest one only 10 KB
	for i, age := range []time.Duration{30, 54, 78, 102} {
		size := 100 << 10
		if i == 0 {
			size = 10 << 10
		}
		writeAged(t, dir, "buh_2026-11-"+string(rune('0'+i))+".zip", size, age*time.Hour/10)
	}
	// another series must not affect the typical size
	writeAged(t, dir, "sub/zup_1.zip", 5<<20, 20*time.Hour)
	writeAged(t, dir, "sub/zup_2.zip", 5<<20, 44*time.Hour)

	b := ScanBackupFolder(report.BackupTask{Name: "1C", Path: dir, Mask: "*.zip", MaxAgeHours: 26, MinMB: 1})
	if b.Error != "" || b.Files != 6 || !b.Sized {
		t.Fatalf("scan: %+v", b)
	}
	if b.Newest != "buh_2026-11-0.zip" || b.NewestSize != 10<<10 {
		t.Fatalf("newest: %q %d", b.Newest, b.NewestSize)
	}
	if b.TypicalSize != 100<<10 || b.Similar != 3 {
		t.Fatalf("typical: %d similar %d", b.TypicalSize, b.Similar)
	}
	if b.MinMB != 1 || b.Total == 0 || b.Growing {
		t.Fatalf("minMB/space/growing: %+v", b)
	}

	// a file written right now is "growing"
	writeAged(t, dir, "buh_2026-11-9.zip", 1, 0)
	b = ScanBackupFolder(report.BackupTask{Path: dir, Mask: "*.zip"})
	if !b.Growing || b.NewestSize != 1 {
		t.Fatalf("growing: %+v", b)
	}
}

func TestTaskBackupCodes(t *testing.T) {
	base := map[string]string{"name": "Выгрузка 1С", "path": `\Выгрузка 1С`, "lastrun": "2026-11-29T03:00:00Z", "next": "2026-11-30T03:00:00Z"}
	with := func(kv map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range kv {
			m[k] = v
		}
		return m
	}
	b := taskBackup(with(map[string]string{"res": "0"}))
	if b.Result != "Success" || b.Last.IsZero() || !b.NoAge || b.Kind != "task" || b.Name != "Задание: Выгрузка 1С" {
		t.Fatalf("ok: %+v", b)
	}
	b = taskBackup(with(map[string]string{"res": "1"}))
	if b.Result != "Failed" || b.Code != "1" || !b.Last.IsZero() {
		t.Fatalf("exit 1: %+v", b)
	}
	b = taskBackup(with(map[string]string{"res": "1", "robo": "1"}))
	if b.Result != "Success" {
		t.Fatalf("robocopy 1 is success: %+v", b)
	}
	b = taskBackup(with(map[string]string{"res": "-2147024894"})) // 0x80070002
	if b.Result != "Failed" || b.Code != "0x80070002" {
		t.Fatalf("not found: %+v", b)
	}
	b = taskBackup(with(map[string]string{"res": "267009"})) // running
	if b.Result != "Success" || b.Message == "" {
		t.Fatalf("running: %+v", b)
	}
}
