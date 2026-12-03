package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// «🔕 Не отслеживать»: the pattern goes to IgnoredBackups, matching alerts close,
// updaters of programs are never backups (1.0.36).
func TestBackupIgnore(t *testing.T) {
	ff := "Задание: Firefox Background Update S-1-5-21-184887199-3452904252-1543938830-1780 308046B0AF4A39CB"
	s := Settings{}
	if !backupIgnored(report.Backup{Name: ff, Kind: "task"}, s) {
		t.Fatal("the Firefox updater is not a backup")
	}
	for _, n := range []string{"Задание: Backup1C", "Задание: Firefox profile backup", "Windows Server Backup"} {
		if backupIgnored(report.Backup{Name: n, Kind: "task"}, s) {
			t.Fatalf("%s must be watched", n)
		}
	}
	s.IgnoredBackups = "Выгрузка*"
	if !backupIgnored(report.Backup{Name: "Задание: Выгрузка базы", Kind: "task"}, s) {
		t.Fatal("a task may be named without «Задание: »")
	}
	if backupIgnored(report.Backup{Name: "Выгрузка-папка", Kind: "folder"}, Settings{IgnoredBackups: "Задание: *"}) {
		t.Fatal("«Задание: *» mutes tasks only")
	}
	if ignorePattern("a, b") != "a*" || ignorePattern(" * ") != "" || ignorePattern("x") != "x" {
		t.Fatal("ignorePattern")
	}

	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.IgnoredBackups = "old"
	a.raiseLocked(alertSpec{Key: "agent:a1:backup:Задание: Скрипт 1С S-1-5-21-1-2", AgentID: "a1", Severity: "warning", Title: "x"})
	a.raiseLocked(alertSpec{Key: "agent:a2:backup:Задание: Скрипт 1С S-1-5-21-3-4", AgentID: "a2", Severity: "warning", Title: "y"})
	a.raiseLocked(alertSpec{Key: "agent:a1:backup:Veeam", AgentID: "a1", Severity: "warning", Title: "z"})
	a.mu.Unlock()
	rw := httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/backupjobs/ignore", strings.NewReader(`{"name":"Задание: Скрипт 1С*"}`)))
	var res struct {
		Pattern string
		Closed  int
	}
	json.Unmarshal(rw.Body.Bytes(), &res)
	if rw.Code != 200 || res.Pattern != "Задание: Скрипт 1С*" || res.Closed != 2 {
		t.Fatalf("%d %s", rw.Code, rw.Body)
	}
	a.mu.RLock()
	got := a.data.Settings.IgnoredBackups
	active := 0
	for _, al := range a.alerts {
		if al.Active {
			active++
		}
	}
	a.mu.RUnlock()
	if got != "old, Задание: Скрипт 1С*" || active != 1 {
		t.Fatalf("settings %q, active %d", got, active)
	}
	// twice: not added again
	rw = httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/backupjobs/ignore", strings.NewReader(`{"name":"Задание: Скрипт 1С*"}`)))
	if a.Settings().IgnoredBackups != got {
		t.Fatal("duplicate")
	}
	rw = httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/backupjobs/ignore", strings.NewReader(`{"name":"*"}`)))
	if rw.Code != 400 {
		t.Fatal("«*» would mute everything")
	}
	if remoteForbidden("backupjobs/ignore", "POST", "view") == "" {
		t.Fatal("view role may not mute")
	}
}
