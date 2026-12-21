package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// TestBackupReconcile — «🔄 Сверить задания»: тревога задания, которого нет
// в последнем успешном опросе консоли Vinchin, закрывается; тревоги живых
// заданий остаются; сверка отменяется, если последний опрос консоли не удался
// (иначе обрыв связи выглядел бы как «все задания удалили»).
func TestBackupReconcile(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "ag1", ClientID: "c1", Hostname: "Vinchin.bf.local", LastSeen: time.Now(),
		Report: &report.Report{Backups: []report.Backup{
			{Name: "Vinchin: JOB-A", Kind: "vinchin", Last: time.Now().Add(-2 * time.Hour), LastRun: time.Now().Add(-2 * time.Hour), MaxAgeH: 26},
			{Name: "Vinchin: JOB-B", Kind: "vinchin", Last: time.Now().Add(-3 * time.Hour), LastRun: time.Now().Add(-3 * time.Hour), MaxAgeH: 26},
		}}}
	a.mu.Lock()
	a.agents[rec.ID] = rec
	a.raiseLocked(alertSpec{Key: "agent:ag1:backup:Vinchin: OLD-JOB", ClientID: "c1", AgentID: "ag1", Severity: "warning",
		Title: "Vinchin.bf.local: резервная копия «Vinchin: OLD-JOB» устарела", Message: "m"})
	a.raiseLocked(alertSpec{Key: "agent:ag1:backup:Vinchin: JOB-A", ClientID: "c1", AgentID: "ag1", Severity: "critical",
		Title: "Vinchin.bf.local: ошибка резервного копирования «Vinchin: JOB-A»", Message: "m"})
	a.mu.Unlock()

	resolved, _, err := a.reconcileBackups("ag1")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(resolved) != 1 || !strings.Contains(resolved[0], "OLD-JOB") {
		t.Fatalf("resolved: %v, ждали только OLD-JOB", resolved)
	}
	a.mu.Lock()
	for _, al := range a.alerts {
		if !al.Active {
			continue
		}
		switch al.Key {
		case "agent:ag1:backup:Vinchin: OLD-JOB":
			t.Fatal("тревога исчезнувшего задания осталась активной")
		case "agent:ag1:backup:Vinchin: JOB-A":
			// живое задание — тревога осталась, так и надо
		default:
			t.Fatalf("неожиданная активная тревога: %s", al.Key)
		}
	}
	a.mu.Unlock()

	// неизвестный агент — ошибка, без паники
	if _, _, err := a.reconcileBackups("nope"); err == nil {
		t.Fatal("ожидали ошибку для неизвестного агента")
	}
	// последний опрос консоли не удался (все записи с Error) — сверка отменяется
	a.agents["ag2"] = &AgentRec{ID: "ag2", Report: &report.Report{Backups: []report.Backup{
		{Name: "Vinchin: JOB-A", Kind: "vinchin", Error: "timeout"},
	}}}
	if _, _, err := a.reconcileBackups("ag2"); err == nil {
		t.Fatal("сверка при неработающем опросе консоли должна отменяться")
	}
	// folder-источники не попадают в сверку Vinchin-заданий
	a.agents["ag3"] = &AgentRec{ID: "ag3", Report: &report.Report{Backups: []report.Backup{
		{Name: "Бэкап 1С", Kind: "folder", Last: time.Now().Add(-2 * time.Hour)},
	}}}
	if _, _, err := a.reconcileBackups("ag3"); err == nil {
		t.Fatal("сверка без Vinchin-заданий должна отменяться (нет успешного опроса консоли)")
	}
}
