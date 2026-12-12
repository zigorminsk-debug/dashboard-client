package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.132: инвентарь заданий планировщика — первый снимок без тревог (база),
// дальше diff: новое задание → тревога + журнал, изменённое действие →
// тревога, удаление → журнал; подозрительная команда (-enc) → critical.
func TestAnalyzeTasks(t *testing.T) {
	a := newTestApp(t)
	st := &SecState{}
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	mk := func(at time.Time, tasks ...report.SecTask) *report.SecReport {
		return &report.SecReport{At: at, TasksAt: at, Tasks: tasks}
	}
	var raised []string
	raise := func(key, sev, title, msg string, oneShot bool) {
		raised = append(raised, sev+"|"+key)
	}
	base1 := report.SecTask{Path: "Backup/Job", Exec: "C:/tools/b.ps1", User: "SYSTEM", Src: "windows"}

	// первый снимок — база, без тревог
	a.analyzeTasksLocked(st, mk(t0, base1), "agent:a1:", raise, t0)
	if len(raised) != 0 {
		t.Fatalf("baseline raised: %v", raised)
	}
	if len(st.Tasks) != 1 || st.TasksAt.IsZero() {
		t.Fatalf("baseline stored: %+v at %v", st.Tasks, st.TasksAt)
	}
	// повтор того же снимка — тихо
	a.analyzeTasksLocked(st, mk(t0, base1), "agent:a1:", raise, t0.Add(time.Minute))
	if len(raised) != 0 {
		t.Fatalf("resend raised: %v", raised)
	}

	// появилось новое задание с обходной командой — critical + журнал
	t1 := t0.Add(5 * time.Minute)
	evil := report.SecTask{Path: "Updater", Exec: "powershell.exe", Args: "-enc SQBFAFgA", User: "SYSTEM", Src: "windows"}
	a.analyzeTasksLocked(st, mk(t1, base1, evil), "agent:a1:", raise, t1)
	if len(raised) != 1 || !strings.Contains(raised[0], "critical|agent:a1:task:updater") {
		t.Fatalf("new task: %v", raised)
	}
	found := false
	for _, n := range st.Journal {
		if n.Kind == "task" && strings.Contains(n.Text, "Появилось") && strings.Contains(n.Text, "Updater") {
			found = true
		}
	}
	if !found {
		t.Fatalf("journal new: %+v", st.Journal)
	}

	// изменено действие существующего задания — тревога taskchg + журнал
	t2 := t0.Add(10 * time.Minute)
	changed := report.SecTask{Path: "Backup/Job", Exec: "C:/tools/other.ps1", User: "SYSTEM", Src: "windows"}
	a.analyzeTasksLocked(st, mk(t2, changed, evil), "agent:a1:", raise, t2)
	if len(raised) != 2 || !strings.Contains(raised[1], "agent:a1:taskchg:backup/job") {
		t.Fatalf("changed task: %v", raised)
	}
	found = false
	for _, n := range st.Journal {
		if n.Kind == "task" && strings.Contains(n.Text, "Изменено") {
			found = true
		}
	}
	if !found {
		t.Fatalf("journal changed: %+v", st.Journal)
	}

	// удаление — только журнал, новых тревог нет
	t3 := t0.Add(15 * time.Minute)
	a.analyzeTasksLocked(st, mk(t3, changed), "agent:a1:", raise, t3)
	if len(raised) != 2 {
		t.Fatalf("removed raised: %v", raised)
	}
	found = false
	for _, n := range st.Journal {
		if n.Kind == "task" && strings.Contains(n.Text, "Удалено") && strings.Contains(n.Text, "Updater") {
			found = true
		}
	}
	if !found {
		t.Fatalf("journal removed: %+v", st.Journal)
	}
	if len(st.Tasks) != 1 || st.Tasks[0].Path != "Backup/Job" {
		t.Fatalf("stored final: %+v", st.Tasks)
	}
}
