package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Формы записи путей контроля: файл, tsched:, reg:, proc:/pmem: — мимо.
func TestParseWatchEntry(t *testing.T) {
	cases := []struct {
		in     string
		kind   string
		target string
	}{
		{`C:\Windows\Temp\iis.exe`, "file", `C:\Windows\Temp\iis.exe`},
		{"  tsched:\\Mysal ", "task", "Mysal"},
		{`tsched:\\Microsoft\Windows\.NET Framework\NGEN v3.5`, "task", `Microsoft\Windows\.NET Framework\NGEN v3.5`},
		{`reg:\HKLM\SOFTWARE\X\{GUID}:Actions`, "reg", `HKLM\SOFTWARE\X\{GUID}:Actions`},
		{`proc:\Windows\SysWOW64\rundll32.exe`, "", ""},
		{`pmem:\Windows\System32\w3wp.exe`, "", ""},
		{"   ", "", ""},
	}
	for _, c := range cases {
		kind, target := parseWatchEntry(c.in)
		if kind != c.kind || target != c.target {
			t.Errorf("parseWatchEntry(%q) = (%q, %q), ждали (%q, %q)", c.in, kind, target, c.kind, c.target)
		}
	}
}

// Существующий файл → находка Kind "watch" critical; отсутствующий и
// proc:/pmem: — ничего.
func TestWatchFindingsFile(t *testing.T) {
	dir := t.TempDir()
	hit := filepath.Join(dir, "iis.exe")
	if err := os.WriteFile(hit, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	miss := filepath.Join(dir, "gov.vbs")
	fs := watchFindings([]string{hit, miss, `proc:\x`, `pmem:\y`}, time.Now())
	if len(fs) != 1 {
		t.Fatalf("watchFindings: %d находок, ждали 1", len(fs))
	}
	f := fs[0]
	if f.Kind != "watch" || f.Sev != "critical" {
		t.Errorf("находка: kind=%q sev=%q, ждали watch/critical", f.Kind, f.Sev)
	}
	if !strings.HasPrefix(f.Key, "watch:") {
		t.Errorf("ключ %q, ждали префикс watch:", f.Key)
	}
	if !strings.Contains(f.Title, hit) {
		t.Errorf("заголовок %q не содержит путь", f.Title)
	}
	if !f.Event || f.Time.IsZero() {
		t.Errorf("Event=%v Time=%v — ждали событие с временем", f.Event, f.Time)
	}
	// та же строка в другом регистре — тот же ключ (дедупликация в addEvent)
	fs2 := watchFindings([]string{strings.ToUpper(hit)}, time.Now())
	if len(fs2) != 1 || fs2[0].Key != f.Key {
		t.Errorf("ключ для другого регистра: %q, ждали %q", fs2[0].Key, f.Key)
	}
}
