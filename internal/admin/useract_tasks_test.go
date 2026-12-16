package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.132: инвентарь заданий планировщика — первый снимок без тревог (база),
// дальше diff: новое задание → тревога + журнал, изменённое действие →
// тревога, удаление → тревога + журнал; подозрительная команда (-enc) → critical.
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

	// удаление — журнал + тревога taskdel
	t3 := t0.Add(15 * time.Minute)
	a.analyzeTasksLocked(st, mk(t3, changed), "agent:a1:", raise, t3)
	if len(raised) != 3 || !strings.Contains(raised[2], "warning|agent:a1:taskdel:updater") {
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

// Отключение/включение задания — вносимое изменение шедулера: журнал + тревога
// («задание планировщика отключено/включено»); переходы Ready/Running —
// нормальная работа, молчат; смена уровня прав — изменение действия (taskchg).
func TestAnalyzeTasksState(t *testing.T) {
	a := newTestApp(t)
	st := &SecState{}
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	mk := func(at time.Time, tasks ...report.SecTask) *report.SecReport {
		return &report.SecReport{At: at, TasksAt: at, Tasks: tasks}
	}
	var raised []string
	raise := func(key, sev, title, msg string, oneShot bool) {
		raised = append(raised, sev+"|"+key+"|"+title)
	}
	ready := report.SecTask{Path: "Backup/Job", Exec: "C:/tools/b.ps1", User: "SYSTEM", State: "Ready", Src: "windows"}

	// база — без тревог
	a.analyzeTasksLocked(st, mk(t0, ready), "agent:a1:", raise, t0)

	// Ready → Running: штатный запуск, тихо
	running := ready
	running.State = "Running"
	t1 := t0.Add(5 * time.Minute)
	a.analyzeTasksLocked(st, mk(t1, running), "agent:a1:", raise, t1)
	if len(raised) != 0 {
		t.Fatalf("running state must be silent: %v", raised)
	}

	// Running → Disabled: отключение — тревога + журнал
	disabled := ready
	disabled.State = "Disabled"
	t2 := t0.Add(10 * time.Minute)
	a.analyzeTasksLocked(st, mk(t2, disabled), "agent:a1:", raise, t2)
	if len(raised) != 1 || !strings.Contains(raised[0], "warning|agent:a1:taskstate:backup/job") || !strings.Contains(raised[0], "отключено") {
		t.Fatalf("disabled: %v", raised)
	}

	// Disabled → Ready: включение — тревога
	t3 := t0.Add(15 * time.Minute)
	a.analyzeTasksLocked(st, mk(t3, ready), "agent:a1:", raise, t3)
	if len(raised) != 2 || !strings.Contains(raised[1], "warning|agent:a1:taskstate:backup/job") || !strings.Contains(raised[1], "включено") {
		t.Fatalf("enabled: %v", raised)
	}

	// смена уровня прав — изменение действия → taskchg
	elevated := ready
	elevated.Run = "Highest"
	t4 := t0.Add(20 * time.Minute)
	a.analyzeTasksLocked(st, mk(t4, elevated), "agent:a1:", raise, t4)
	if len(raised) != 3 || !strings.Contains(raised[2], "agent:a1:taskchg:backup/job") {
		t.Fatalf("runlevel: %v", raised)
	}

	// каждое изменение отражено в журнале
	note := func(sub string) bool {
		for _, n := range st.Journal {
			if n.Kind == "task" && strings.Contains(n.Text, sub) {
				return true
			}
		}
		return false
	}
	if !note("Состояние задания планировщика") || !note("Изменено задание планировщика") {
		t.Fatalf("journal: %+v", st.Journal)
	}
}

// Включение подозрительного задания (обходная команда) — critical, как новое.
func TestAnalyzeTasksSuspiciousEnable(t *testing.T) {
	a := newTestApp(t)
	st := &SecState{}
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	mk := func(at time.Time, tasks ...report.SecTask) *report.SecReport {
		return &report.SecReport{At: at, TasksAt: at, Tasks: tasks}
	}
	var raised []string
	raise := func(key, sev, title, msg string, oneShot bool) {
		raised = append(raised, sev+"|"+key+"|"+title)
	}
	evil := report.SecTask{Path: "Updater", Exec: "powershell.exe", Args: "-enc SQBFAFgA", User: "SYSTEM", State: "Disabled", Src: "windows"}
	a.analyzeTasksLocked(st, mk(t0, evil), "agent:a1:", raise, t0) // база
	on := evil
	on.State = "Ready"
	t1 := t0.Add(5 * time.Minute)
	a.analyzeTasksLocked(st, mk(t1, on), "agent:a1:", raise, t1)
	if len(raised) != 1 || !strings.Contains(raised[0], "critical|agent:a1:taskstate:updater") {
		t.Fatalf("suspicious enable: %v", raised)
	}
}

// Вкладка «Шедулер»: GET clients/<id>/tasks — задания только этого клиента,
// служебные Microsoft отфильтрованы, known=true когда инвентарь собран.
func TestApiClientTasks(t *testing.T) {
	a := newTestApp(t)
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	a.mu.Lock()
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "srv1", ClientID: "c1",
		Sec: &SecState{TasksAt: at, Tasks: []report.SecTask{
			{Path: `\Backup\Job`, Exec: "C:/b.ps1", State: "Ready", Src: "windows"},
			{Path: `\Updater`, Exec: "powershell.exe", State: "Disabled", Src: "windows"},
			{Path: `\Microsoft\Windows\Defender\Windows Defender Cache Maintenance`, Exec: "x", Src: "windows"},
		}}}
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "srv2", ClientID: "c2",
		Sec: &SecState{TasksAt: at, Tasks: []report.SecTask{
			{Path: `\Other\Job`, Exec: "o.ps1", Src: "windows"},
		}}}
	a.mu.Unlock()

	w := httptest.NewRecorder()
	a.apiClientTasks(w, httptest.NewRequest("GET", "/api/clients/c1/tasks", nil), "c1")
	if w.Code != 200 {
		t.Fatalf("code %d", w.Code)
	}
	var resp struct {
		At    time.Time  `json:"at"`
		Known bool       `json:"known"`
		Tasks []taskView `json:"tasks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Known {
		t.Fatal("known must be true when the inventory exists")
	}
	if len(resp.Tasks) != 2 {
		t.Fatalf("tasks: %+v", resp.Tasks)
	}
	paths := map[string]bool{}
	for _, x := range resp.Tasks {
		paths[x.Path] = true
		if x.ClientID != "c1" {
			t.Fatalf("foreign client's task: %+v", x)
		}
	}
	if !paths[`\Backup\Job`] || !paths[`\Updater`] {
		t.Fatalf("own tasks missing: %v", paths)
	}
	if paths[`\Microsoft\Windows\Defender\Windows Defender Cache Maintenance`] {
		t.Fatalf("Microsoft task must be filtered: %v", paths)
	}
}

// Полная цепочка: отчёт агента с инвентарём → handleReport → вкладка «Шедулер».
func TestSchedIngestChain(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	at := time.Now().UTC()
	rep := sampleReport()
	rep.CollectedAt = at
	rep.Security = &report.SecReport{At: at, TasksAt: at, Tasks: []report.SecTask{
		{Path: `\Backup\Job`, Exec: "C:/b.ps1", State: "Ready", Src: "windows"},
	}}
	if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.apiClientTasks(w, httptest.NewRequest("GET", "/api/clients/c1/tasks", nil), "c1")
	var resp struct {
		Known  bool       `json:"known"`
		Reason string     `json:"reason"`
		Tasks  []taskView `json:"tasks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Known || resp.Reason != "" || len(resp.Tasks) != 1 || resp.Tasks[0].Path != `\Backup\Job` {
		t.Fatalf("chain: %+v", resp)
	}
}

// Диагностика пустого инвентаря: reason называет причину («почему не собрано»),
// а не общее «ждите пять минут».
func TestApiClientTasksReason(t *testing.T) {
	call := func(t *testing.T, a *App) (string, bool) {
		t.Helper()
		w := httptest.NewRecorder()
		a.apiClientTasks(w, httptest.NewRequest("GET", "/api/clients/c1/tasks", nil), "c1")
		var resp struct {
			Known  bool   `json:"known"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Reason, resp.Known
	}
	withAgent := func(a *App, ver string, sec *SecState) {
		a.mu.Lock()
		a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "s1", ClientID: "c1",
			Report: &report.Report{AgentVersion: ver}, Sec: sec}
		a.mu.Unlock()
	}

	t.Run("sec-off", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1", SecOff: true}}
		withAgent(a, "1.0.155", nil)
		if r, known := call(t, a); known || r != "sec-off" {
			t.Fatalf("got %q known=%v", r, known)
		}
	})
	t.Run("threat-off", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		a.data.Settings.SecThreatOff = true
		withAgent(a, "1.0.155", nil)
		if r, known := call(t, a); known || r != "threat-off" {
			t.Fatalf("got %q known=%v", r, known)
		}
	})
	t.Run("no-agents", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		if r, known := call(t, a); known || r != "no-agents" {
			t.Fatalf("got %q known=%v", r, known)
		}
	})
	t.Run("old-agent", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		withAgent(a, "1.0.100", nil)
		if r, known := call(t, a); known || r != "old-agent" {
			t.Fatalf("got %q known=%v", r, known)
		}
	})
	t.Run("no-sec", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		withAgent(a, "1.0.155", nil)
		if r, known := call(t, a); known || r != "no-sec" {
			t.Fatalf("got %q known=%v", r, known)
		}
	})
	t.Run("no-inventory", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		withAgent(a, "1.0.155", &SecState{})
		if r, known := call(t, a); known || r != "no-inventory" {
			t.Fatalf("got %q known=%v", r, known)
		}
	})
	t.Run("known", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		withAgent(a, "1.0.155", &SecState{TasksAt: time.Now(), Tasks: []report.SecTask{{Path: `\J`, Exec: "x"}}})
		if r, known := call(t, a); !known || r != "" {
			t.Fatalf("got %q known=%v", r, known)
		}
	})
	// 41/2: агент прислал TINF (обе попытки сбора упали) — причина называется
	// tasks-error с текстом ошибки, а не безликий no-inventory.
	t.Run("tasks-error", func(t *testing.T) {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		withAgent(a, "1.0.155", &SecState{TasksErr: "нет команды Get-ScheduledTask; Schedule.Service: отказ"})
		w := httptest.NewRecorder()
		a.apiClientTasks(w, httptest.NewRequest("GET", "/api/clients/c1/tasks", nil), "c1")
		var resp struct {
			Known    bool   `json:"known"`
			Reason   string `json:"reason"`
			TasksErr string `json:"tasksErr"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Known || resp.Reason != "tasks-error" {
			t.Fatalf("got reason=%q known=%v", resp.Reason, resp.Known)
		}
		if !strings.Contains(resp.TasksErr, "Schedule.Service") {
			t.Fatalf("tasksErr: %q", resp.TasksErr)
		}
	})
}

// 41/2: полная цепочка ошибки сбора — отчёт с TasksErr (маркер TINF) →
// handleReport → вкладка «Шедулер» отвечает reason=tasks-error с текстом.
func TestSchedTasksErrChain(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	at := time.Now().UTC()
	rep := sampleReport()
	rep.AgentVersion = "1.0.173" // не старше 1.0.132 — иначе old-agent перебивает tasks-error
	rep.CollectedAt = at
	rep.Security = &report.SecReport{At: at, TasksErr: "нет команды Get-ScheduledTask; Schedule.Service: отказ"}
	if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.apiClientTasks(w, httptest.NewRequest("GET", "/api/clients/c1/tasks", nil), "c1")
	var resp struct {
		Known    bool   `json:"known"`
		Reason   string `json:"reason"`
		TasksErr string `json:"tasksErr"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Known || resp.Reason != "tasks-error" || !strings.Contains(resp.TasksErr, "Schedule.Service") {
		t.Fatalf("chain: %+v", resp)
	}
	// успешный снимок позже стирает ошибку
	at2 := at.Add(5 * time.Minute)
	rep2 := sampleReport()
	rep2.AgentVersion = "1.0.173"
	rep2.CollectedAt = at2
	rep2.Security = &report.SecReport{At: at2, TasksAt: at2, Tasks: []report.SecTask{{Path: `\J`, Exec: "x", Src: "windows"}}}
	if _, err := a.handleReport("k1", "1.2.3.4", rep2); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	a.apiClientTasks(w, httptest.NewRequest("GET", "/api/clients/c1/tasks", nil), "c1")
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Known || resp.Reason != "" || resp.TasksErr != "" {
		t.Fatalf("after recovery: %+v", resp)
	}
}
