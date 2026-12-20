package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestCheckCatOf(t *testing.T) {
	cases := map[string]string{
		"agent:x:disk:C:":                "disks",
		"agent:x:forecast:D:":            "disks",
		"agent:x:smart:PD0":              "smart",
		"agent:x:cpu":                    "load",
		"agent:x:services":               "services",
		"agent:x:evt:svc-crash:2026-11":  "services",
		"agent:x:evt:bsod:2026-11":       "events",
		"agent:x:events:2026":            "events",
		"agent:x:app:MSSQLSERVER":        "apps",
		"agent:x:sqlbackup":              "sqlbackup",
		"agent:x:backup:Veeam":           "backups",
		"agent:x:av":                     "av",
		"agent:x:avthreat:2026":          "security",
		"agent:x:brute":                  "security",
		"agent:x:vm:ABC:state":           "hyperv",
		"agent:x:isploss":                "isp",
		"agent:x:offline":                "offline",
		"agent:x:something-unknown":      "",
		"agent:y:disk:C:":                "",
		"host:x:disk:C:":                 "",
		"agent:x:availability-not-av-ok": "",
	}
	for key, want := range cases {
		if got := checkCatOf(key, "x"); got != want {
			t.Errorf("%s: got %q, want %q", key, got, want)
		}
	}
}

func activeAgentAlerts(a *App, id string) string {
	var out []string
	for _, al := range a.alerts {
		if al.Active && al.AgentID == id {
			out = append(out, strings.TrimPrefix(al.Key, "agent:"+id+":")+" | "+al.Title+" | "+al.Message)
		}
	}
	return strings.Join(out, "\n")
}

// The rt_client case: a service crashing every few seconds is unchecked on
// one server — no stopped-service and no crash alerts for it, other services
// still raise alerts; a switched-off group closes its alert at once.
func TestWatchSelection(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	rep := &report.Report{Hostname: "SRV-DC01", AgentVersion: "1.0.18",
		Disks: []report.Disk{{Mount: "C:", Total: 100 << 30, Free: 1 << 30, FreePct: 1}},
		AutoSvcs: []report.Service{{Name: "rt_client", Display: "RT Client", State: "Stopped"}, {Name: "Spooler", Display: "Диспетчер печати", State: "Stopped"},
			{Name: "W32Time", Display: "Служба времени Windows", State: "Running"}},
		StoppedSvcs: []report.Service{{Name: "rt_client", Display: "RT Client", State: "Stopped"}, {Name: "Spooler", Display: "Диспетчер печати", State: "Stopped"}},
		Events: []report.Event{
			{Time: now.Add(-3 * time.Minute), Log: "System", Source: "Service Control Manager", ID: 7034, Level: 2, Message: "Служба \"RT Client\" неожиданно завершилась. Это произошло 169195 раз."},
			{Time: now.Add(-2 * time.Minute), Log: "System", Source: "Service Control Manager", ID: 7034, Level: 2, Message: "Служба \"RT Client\" неожиданно завершилась. Это произошло 169196 раз."},
		}}
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-DC01", ClientID: "", FirstSeen: now, LastEventTime: now.Add(-24 * time.Hour), Report: rep}
	a.mu.Lock()
	a.agents["ag1"] = rec
	a.analyzeLocked(rec, a.data.Settings)
	before := activeAgentAlerts(a, "ag1")
	if !strings.Contains(before, "RT Client") || !strings.Contains(before, "disk:C:") {
		a.mu.Unlock()
		t.Fatalf("without a choice everything is watched:\n%s", before)
	}
	ch := a.svcChoicesLocked(rec, a.data.Settings)
	// фиксированный алфавитный порядок (просьба 1.0.174): падавшая служба
	// не подпрыгивает наверх; слияние событий падения — по display-имени
	if len(ch) != 3 || ch[0].Name != "rt_client" || ch[1].Name != "Spooler" || ch[2].Name != "W32Time" {
		a.mu.Unlock()
		t.Fatalf("alphabetical order: %+v", ch)
	}
	if ch[0].Crashes != 2 {
		a.mu.Unlock()
		t.Fatalf("crash events merged by display name: %+v", ch[0])
	}
	if s := a.summarizeAgent(rec, a.data.Settings); !s.ChecksTodo {
		a.mu.Unlock()
		t.Fatal("a new agent without a choice shows «выбрать проверки»")
	}
	a.mu.Unlock()

	rw := httptest.NewRecorder()
	a.apiAgentChecks(rw, httptest.NewRequest("POST", "/api/agents/ag1/checks", strings.NewReader(`{"checksOff":["disks","bogus"],"svcOff":["rt_client"]}`)), "ag1")
	if rw.Code != 200 {
		t.Fatalf("save: %d %s", rw.Code, rw.Body.String())
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !rec.ChecksSet || len(rec.ChecksOff) != 1 || rec.ChecksOff[0] != "disks" {
		t.Fatalf("stored choice: %+v %+v", rec.ChecksSet, rec.ChecksOff)
	}
	after := activeAgentAlerts(a, "ag1")
	if strings.Contains(after, "disk:C:") || strings.Contains(after, "svc-crash") || strings.Contains(after, "RT Client") {
		t.Fatalf("switched-off alerts must be closed at once:\n%s", after)
	}
	rec.LastEventTime, rec.RuleEventTime = now.Add(-24*time.Hour), time.Time{}
	a.analyzeLocked(rec, a.data.Settings)
	after = activeAgentAlerts(a, "ag1")
	if strings.Contains(after, "disk:C:") || strings.Contains(after, "RT Client") || strings.Contains(after, "svc-crash") {
		t.Fatalf("no alerts for the disks group and rt_client:\n%s", after)
	}
	if !strings.Contains(after, "Диспетчер печати") {
		t.Fatalf("other services are still watched:\n%s", after)
	}
	if s := a.summarizeAgent(rec, a.data.Settings); s.ChecksTodo {
		t.Fatal("after the choice the badge disappears")
	}
}

// The client's defaults (chosen in the client form) apply to its servers
// until a server gets its own choice; the client's ignored services too.
func TestClientWatchDefaults(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	c := &Client{ID: "c1", Name: "HBB", ChecksOff: []string{"load"}, IgnoreServices: "rt_*"}
	a.data.Clients = append(a.data.Clients, c)
	rep := &report.Report{Hostname: "SRV1", CPU: 99, CPUMax: 100, MemPct: 99,
		StoppedSvcs: []report.Service{{Name: "rt_client", Display: "RT Client", State: "Stopped"}}}
	rec := &AgentRec{ID: "ag2", Hostname: "SRV1", ClientID: "c1", FirstSeen: time.Now(), Report: rep,
		CPUHistory: []float64{99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99}, MemHistory: []float64{99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99}}
	a.agents["ag2"] = rec
	a.analyzeLocked(rec, a.data.Settings)
	got := activeAgentAlerts(a, "ag2")
	if strings.Contains(got, "cpu |") || strings.Contains(got, "mem |") || strings.Contains(got, "RT Client") {
		t.Fatalf("client defaults: no load alerts and no rt_* services:\n%s", got)
	}
	ch := a.svcChoicesLocked(rec, a.data.Settings)
	if len(ch) != 1 || !ch[0].Client {
		t.Fatalf("the service ignored by the client is marked: %+v", ch)
	}
	// the server's own choice wins over the client's defaults
	a.applyChecksLocked(rec, nil, nil)
	if off := a.checksOffLocked(rec); len(off) != 0 {
		t.Fatalf("own choice: %v", off)
	}
}

// Фиксированный порядок списка «Что мониторить» (просьба 1.0.174): строки
// идут по алфавиту — раньше падавшая/остановленная служба перепрыгивала
// наверх, и список менял порядок при каждом изменении состояния. Состояние
// видно по значкам, описание службы (Win32_Service) доходит до подсказки.
func TestSvcChoicesAlphabetical(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	rep := &report.Report{Hostname: "SRV1", AgentVersion: "1.0.18",
		AutoSvcs: []report.Service{
			{Name: "Zulu", Display: "Zulu Service", State: "Running", Desc: "Служба Zulu, делает Z"},
			{Name: "Beta", Display: "Beta Agent", State: "Stopped"},
		},
		Events: []report.Event{
			{Time: now.Add(-time.Minute), Log: "System", Source: "Service Control Manager", ID: 7034, Level: 2,
				Message: `Служба "Zulu Service" неожиданно завершилась. Это произошло 5 раз.`},
		},
	}
	rec := &AgentRec{ID: "ag1", Hostname: "SRV1", FirstSeen: now, Report: rep}
	a.mu.Lock()
	a.agents["ag1"] = rec
	ch := a.svcChoicesLocked(rec, a.data.Settings)
	a.mu.Unlock()
	// раньше падавшая Zulu была бы первой; теперь — строго по алфавиту
	if len(ch) != 2 || ch[0].Name != "Beta" || ch[1].Name != "Zulu" {
		t.Fatalf("alphabetical: %+v", ch)
	}
	if ch[1].Crashes == 0 {
		t.Fatalf("crashes still counted: %+v", ch[1])
	}
	if ch[1].Desc != "Служба Zulu, делает Z" {
		t.Fatalf("desc not passed through: %+v", ch[1])
	}
}

// TestCheckCatsForLinux — у Linux-агента в «⚙ Что мониторить» не показываются
// Windows-only группы (1.0.203: «службы Windows, 1С и прочая ерунда от винды»
// на Vinchin и других Linux-серверах). Универсальные группы остаются: диски,
// загрузка, резервные копии, качество интернета, связь агента.
func TestCheckCatsForLinux(t *testing.T) {
	full := checkCatsFor("Microsoft Windows Server 2022")
	if len(full) != len(checkCats) {
		t.Fatalf("у Windows-агента все группы: %d из %d", len(full), len(checkCats))
	}
	lin := checkCatsFor("Rocky Linux 9.2 (Blue Onyx)")
	for _, c := range lin {
		if c.WinOnly {
			t.Errorf("у Linux-агента Windows-only группа %q", c.ID)
		}
	}
	need := map[string]bool{"disks": false, "load": false, "backups": false, "isp": false, "offline": false}
	for _, c := range lin {
		delete(need, c.ID)
	}
	for id := range need {
		t.Errorf("у Linux-агента нет универсальной группы %q", id)
	}
	if len(lin) >= len(checkCats) {
		t.Fatalf("фильтр ничего не убрал: %d из %d", len(lin), len(checkCats))
	}
}
