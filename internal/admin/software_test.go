package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func swInv(items []report.SWItem, running []string, act []report.Activation) *report.SoftwareInv {
	return &report.SoftwareInv{CheckedAt: time.Now().UTC(), Sum: report.SoftwareSum(items), Full: true, Count: len(items), Items: items, Running: running, Activation: act}
}

func swReport(inv *report.SoftwareInv) *report.Report {
	rep := sampleReport()
	rep.StoppedSvcs, rep.Backups, rep.Apps, rep.Databases = nil, nil, nil, nil
	rep.Software = inv
	return rep
}

var swItems = []report.SWItem{
	{Name: "7-Zip 23.01 (x64)", Version: "23.01", Publisher: "Igor Pavlov"},
	{Name: "AnyDesk", Version: "8.0.9", Publisher: "AnyDesk Software GmbH", Installed: "20261102"},
	{Name: "TeamViewer 15", Version: "15.60", Publisher: "TeamViewer", User: `OFFICE\ivanov`},
}

func TestSoftwareBannedAndActivation(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1", SWBanned: "RustDesk", SWAllowed: "TeamViewer"}}
	a.data.Settings.SWBanned = "AnyDesk\nTeamViewer"
	a.mu.Unlock()
	act := []report.Activation{
		{Kind: "windows", Name: "Windows(R), Professional edition", Channel: "Retail", Status: 1, Key: "3V66T"},
		{Kind: "office", Name: "Office 16, Office16ProPlusVL_KMS_Client edition", Channel: "Volume:KMS", Status: 5, Key: "WFG99"},
		{Kind: "office", Name: "Office 15, old", Status: 0},
	}
	reply, err := a.handleReport("k1", "10.0.0.5", swReport(swInv(swItems, []string{"svchost", "rustdesk", "anydesk"}, act)))
	if err != nil {
		t.Fatal(err)
	}
	id := firstAgentID(a)
	if reply.SoftwareSum != report.SoftwareSum(swItems) {
		t.Fatalf("reply sum %q", reply.SoftwareSum)
	}
	al := activeAlert(a, "agent:"+id+":swban")
	if al == nil || !strings.Contains(al.Title, "AnyDesk") || !strings.Contains(al.Title, "rustdesk") || strings.Contains(al.Title, "TeamViewer") {
		t.Fatalf("swban: %+v", al)
	}
	if !strings.Contains(al.Message, "установлена и запущена") || !strings.Contains(al.Message, "переносная") || !strings.Contains(al.Message, "02.11.2026") {
		t.Fatalf("swban message: %s", al.Message)
	}
	if activeAlert(a, "agent:"+id+":act:windows") != nil {
		t.Fatal("Windows is activated")
	}
	if o := activeAlert(a, "agent:"+id+":act:office"); o == nil || !strings.Contains(o.Title, "Office не активирован") || !strings.Contains(o.Message, "…WFG99") {
		t.Fatalf("office: %+v", o)
	}
	// the next report carries only the sum: the list is kept
	inv := swInv(swItems, []string{"svchost"}, act[:1])
	inv.Items, inv.Full = nil, false
	reply, _ = a.handleReport("k1", "10.0.0.5", swReport(inv))
	a.mu.RLock()
	kept := a.agents[id].Report.Software
	a.mu.RUnlock()
	if !kept.Full || len(kept.Items) != 3 || reply.SoftwareSum == "" {
		t.Fatalf("list not kept: %+v %q", kept, reply.SoftwareSum)
	}
	if activeAlert(a, "agent:"+id+":act:office") != nil {
		t.Fatal("office alert must close")
	}
	if al := activeAlert(a, "agent:"+id+":swban"); al == nil || strings.Contains(al.Title, "rustdesk") {
		t.Fatalf("rustdesk stopped: %+v", al)
	}
	// a report without the inventory (light) keeps it; an unknown sum is
	// not taken — Zentrix CSL asks for the list (empty SoftwareSum)
	reply, _ = a.handleReport("k1", "10.0.0.5", swReport(nil))
	if reply.SoftwareSum == "" {
		t.Fatal("inventory lost on a report without it")
	}
	inv2 := swInv(swItems[:1], nil, nil)
	inv2.Items, inv2.Full = nil, false
	reply, _ = a.handleReport("k1", "10.0.0.5", swReport(inv2))
	if reply.SoftwareSum != "" {
		t.Fatal("unknown list: the agent must send it")
	}
	// KMS about to run out
	st := activationState(&report.SoftwareInv{Activation: []report.Activation{{Kind: "windows", Name: "Windows(R), ServerStandard edition", Channel: "Volume:KMS", Status: 1, GraceMin: 3 * 1440}}})
	if len(st) != 1 || st[0].State != "kms" || !strings.Contains(st[0].Text, "3 дн") {
		t.Fatalf("%+v", st)
	}
}

func TestSoftwareAPI(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	a.data.Settings.SWBanned = "anydesk"
	a.mu.Unlock()
	if _, err := a.handleReport("k1", "10.0.0.5", swReport(swInv(swItems, []string{"anydesk", "teamviewer_service", "rustdesk"}, nil))); err != nil {
		t.Fatal(err)
	}
	get := func(q string) swResult {
		w := httptest.NewRecorder()
		a.apiSoftware(w, httptest.NewRequest("GET", "/api/software?"+q, nil))
		var res swResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(w.Body.String(), "null") {
			t.Fatalf("nil slice: %s", w.Body.String())
		}
		return res
	}
	res := get("")
	if len(res.Computers) != 1 || len(res.Programs) != 3 || len(res.Installs) != 0 || res.Computers[0].Count != 3 || len(res.Computers[0].Banned) != 1 {
		t.Fatalf("%+v", res)
	}
	for _, p := range res.Programs {
		if p.Name == "AnyDesk" && !p.Banned {
			t.Error("AnyDesk must be marked")
		}
	}
	res = get("q=teamviewer")
	if len(res.Installs) != 1 || !res.Installs[0].Running || res.Installs[0].User != `OFFICE\ivanov` {
		t.Fatalf("%+v", res.Installs)
	}
	res = get("q=rust")
	if len(res.Installs) != 1 || !res.Installs[0].Portable || res.Installs[0].Name != "rustdesk.exe" {
		t.Fatalf("portable: %+v", res.Installs)
	}
	w := httptest.NewRecorder()
	a.apiSoftwareCSV(w, httptest.NewRequest("GET", "/api/software.csv?q=any", nil))
	if b := w.Body.String(); !strings.Contains(b, "AnyDesk;8.0.9") || !strings.Contains(b, "02.11.2026") || strings.Contains(b, "7-Zip") || !strings.HasSuffix(strings.TrimSpace(b), "да") {
		t.Fatalf("csv: %s", b)
	}
	// sw-scan
	id := firstAgentID(a)
	a.mu.Lock()
	_, err1 := a.queueCommandLocked(id, "sw-scan", "x")
	_, err2 := a.queueCommandLocked(id, "sw-scan", "")
	a.agents[id].Report.Software = nil
	_, err3 := a.queueCommandLocked(id, "sw-scan", "")
	a.mu.Unlock()
	if err1 == nil || err2 != nil || err3 == nil {
		t.Fatalf("%v / %v / %v", err1, err2, err3)
	}
}

func TestSWLists(t *testing.T) {
	if got := cleanSWList(" AnyDesk, TeamViewer;\nanydesk\nab\n RustDesk "); got != "AnyDesk\nTeamViewer\nRustDesk" {
		t.Fatalf("%q", got)
	}
	if !swRunning([]string{"teamviewer_service"}, "TeamViewer 15") || swRunning([]string{"explorer"}, "7-Zip") || !swRunning([]string{"anydesk"}, "AnyDesk") {
		t.Fatal("swRunning")
	}
}

// sw-uninstall (1.0.175): команда ставится только новым агентам и только на
// имя машинальной программы из описи этого компьютера.
func TestSWUninstallQueue(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	a.mu.Unlock()
	if _, err := a.handleReport("k1", "10.0.0.5", swReport(swInv(swItems, nil, nil))); err != nil {
		t.Fatal(err)
	}
	id := firstAgentID(a)
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.agents[id]
	rec.Report.AgentVersion = "1.0.174"
	if _, err := a.queueCommandLocked(id, "sw-uninstall", "AnyDesk"); err == nil || !strings.Contains(err.Error(), "1.0.175") {
		t.Fatalf("старый агент: %v", err)
	}
	rec.Report.AgentVersion = "1.0.175"
	if cl, err := a.queueCommandLocked(id, "sw-uninstall", "AnyDesk"); err != nil || cl.Action != "sw-uninstall" {
		t.Fatalf("валидная команда: %v", err)
	}
	if _, err := a.queueCommandLocked(id, "sw-uninstall", "TeamViewer 15"); err == nil || !strings.Contains(err.Error(), "пользователя") {
		t.Fatalf("программа одного пользователя: %v", err)
	}
	if _, err := a.queueCommandLocked(id, "sw-uninstall", "Notepad++"); err == nil {
		t.Fatal("нет ошибки для программы вне описи")
	}
	for _, bad := range []string{"", strings.Repeat("x", 201), "Any\rDesk"} {
		if _, err := a.queueCommandLocked(id, "sw-uninstall", bad); err == nil {
			t.Fatalf("недопустимый аргумент %q прошёл", bad)
		}
	}
	// автоматика (rules.go) программы не удаляет — только вручную из панели
	if _, ok := ruleCommands["sw-uninstall"]; ok {
		t.Fatal("sw-uninstall не должен быть в ruleCommands")
	}
}

// Роль «view» на рабочем месте не удаляет программы.
func TestSWUninstallViewRole(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: time.Now(),
			Report: &report.Report{Hostname: "SRV", CommandsEnabled: true, AgentVersion: "1.0.175",
				Software: swInv(swItems, nil, nil)}},
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/agents/a1/command", strings.NewReader(`{"action":"sw-uninstall","arg":"AnyDesk"}`))
	r.Header.Set("X-NM-Role", "view")
	a.apiAgentCommand(w, r, "a1")
	if w.Code != 403 {
		t.Fatalf("view role: %d %s", w.Code, w.Body.String())
	}
}
