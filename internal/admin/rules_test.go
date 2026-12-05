package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func ruleTestAgent(a *App, clientID string) {
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "SRV-1C", ClientID: clientID,
		Report: &report.Report{CommandsEnabled: true}}
}

func TestRuleFires(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа"}
	a.data.Clients = []*Client{c}
	ruleTestAgent(a, "c1")
	a.data.Rules = []*Rule{{ID: "r1", Name: "Перезапуск spooler", Enabled: true,
		Match: "служба spooler", Action: "service-restart", Arg: "Spooler", CooldownMin: 30}}

	// тревога по условию — команда в очереди, состояние правила обновлено
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "svc:c1:spooler", ClientID: "c1", AgentID: "a1", Severity: "warning",
		Title: "Служба Spooler остановлена", Message: "требует внимания"})
	n := len(a.commands)
	res := a.data.Rules[0].LastResult
	cnt := a.data.Rules[0].FireCount
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("commands queued: %d", n)
	}
	if cnt != 1 || !strings.Contains(res, "SRV-1C") {
		t.Fatalf("rule state: count=%d result=%q", cnt, res)
	}
	cmd := a.commands[0]
	if cmd.Action != "service-restart" || cmd.Arg != "Spooler" || cmd.AgentID != "a1" {
		t.Fatalf("command: %+v", cmd.Command)
	}

	// вторая тревога в пределах перезарядки — новой команды нет
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "svc:c1:spooler2", ClientID: "c1", AgentID: "a1", Severity: "warning",
		Title: "Служба Spooler остановлена", Message: ""})
	n = len(a.commands)
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("cooldown ignored: %d commands", n)
	}

	// эскалация warning → critical тоже срабатывает (после перезарядки)
	a.mu.Lock()
	a.data.Rules[0].LastFired = time.Now().Add(-time.Hour)
	var al *Alert
	for _, x := range a.alerts {
		if x.Key == "svc:c1:spooler" && x.Active {
			al = x
		}
	}
	al.Severity = "warning"
	a.raiseLocked(alertSpec{Key: "svc:c1:spooler", ClientID: "c1", AgentID: "a1", Severity: "critical",
		Title: "Служба Spooler остановлена", Message: ""})
	n = len(a.commands)
	a.mu.Unlock()
	if n != 2 {
		t.Fatalf("escalation did not fire: %d commands", n)
	}

	// не совпавшая с условием тревога не срабатывает
	a.mu.Lock()
	a.data.Rules[0].LastFired = time.Now().Add(-time.Hour)
	a.raiseLocked(alertSpec{Key: "disk:c1:c", ClientID: "c1", Severity: "critical", Title: "Диск C: заполнен", Message: ""})
	n = len(a.commands)
	a.mu.Unlock()
	if n != 2 {
		t.Fatalf("non-matching alert fired: %d commands", n)
	}

	// выключенное правило молчит
	a.mu.Lock()
	a.data.Rules[0].Enabled = false
	a.data.Rules[0].LastFired = time.Time{}
	a.raiseLocked(alertSpec{Key: "svc:c1:spooler3", ClientID: "c1", AgentID: "a1", Severity: "warning",
		Title: "Служба Spooler остановлена", Message: ""})
	n = len(a.commands)
	a.mu.Unlock()
	if n != 2 {
		t.Fatalf("disabled rule fired: %d commands", n)
	}
}

func TestRuleNoAgent(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа"}
	a.data.Clients = []*Client{c}
	a.data.Rules = []*Rule{{ID: "r1", Name: "Сообщить", Enabled: true, Match: "диск",
		Action: "msg", Arg: "Диск переполнен — пришлите данные"}}
	// агент есть, но команды запрещены → правило честно пишет «нет агента»
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "SRV", ClientID: "c1", Report: &report.Report{}}
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "disk:c1:c", ClientID: "c1", Severity: "warning", Title: "Диск C: заполнен"})
	res := a.data.Rules[0].LastResult
	a.mu.Unlock()
	if res != "нет агента с удалёнными командами" || len(a.commands) != 0 {
		t.Fatalf("no-agent case: result=%q commands=%d", res, len(a.commands))
	}
	// обслуживание клиента: тревога не поднимается, правило не запускается
	ruleTestAgent(a, "c1")
	c.Paused = true
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "disk:c1:c2", ClientID: "c1", Severity: "warning", Title: "Диск C: заполнен"})
	cnt := a.data.Rules[0].FireCount
	a.mu.Unlock()
	if cnt != 0 {
		t.Fatal("paused client fired the rule")
	}
}

func TestRuleValidateAndAPI(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа"}
	a.data.Clients = []*Client{c}

	if err := a.ruleValidate(&Rule{Name: "x", Match: "svc", Action: "reboot"}); err == nil || !strings.Contains(err.Error(), "недопустимое действие") {
		t.Fatalf("reboot must be forbidden: %v", err)
	}
	if err := a.ruleValidate(&Rule{Name: "x", Match: "svc", Action: "service-restart", Arg: "bad/name!"}); err == nil {
		t.Fatal("bad service name accepted")
	}
	if err := a.ruleValidate(&Rule{Name: "", Match: "svc", Action: "refresh"}); err == nil {
		t.Fatal("empty name accepted")
	}
	if err := a.ruleValidate(&Rule{Name: "x", Match: "svc", Action: "msg"}); err == nil || !strings.Contains(err.Error(), "текст") {
		t.Fatalf("msg without text: %v", err)
	}
	if err := a.ruleValidate(&Rule{Name: "x", Match: "svc", Action: "refresh", ClientID: "nope"}); err == nil {
		t.Fatal("unknown client accepted")
	}

	// API: добавить, получить, выключить, удалить
	req := func(method, path string, in interface{}, view bool) *httptest.ResponseRecorder {
		var body *bytes.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		r := httptest.NewRequest(method, "http://x/api/"+path, body)
		if view {
			r.Header.Set("X-NM-Role", "view")
		}
		w := httptest.NewRecorder()
		var seg []string
		if i := strings.IndexByte(path, '/'); i >= 0 {
			seg = strings.Split(path, "/")
		} else {
			seg = []string{path}
		}
		a.apiRules(w, r, seg)
		return w
	}
	w := req("POST", "rules", &Rule{Name: "Перезапуск SQL", Match: "mssql", Action: "service-restart", Arg: "MSSQLSERVER"}, false)
	if w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	var saved Rule
	json.Unmarshal(w.Body.Bytes(), &saved)
	if saved.ID == "" || !saved.Enabled {
		t.Fatalf("saved: %+v", saved)
	}
	w = req("GET", "rules", nil, false)
	if !strings.Contains(w.Body.String(), "Перезапуск SQL") {
		t.Fatalf("list: %s", w.Body.String())
	}
	if req("POST", "rules", &Rule{Name: "v", Match: "m", Action: "refresh"}, true).Code != 403 {
		t.Fatal("view must not edit rules")
	}
	if w := req("POST", "rules/"+saved.ID+"/toggle", nil, false); w.Code != 200 {
		t.Fatalf("toggle: %d %s (id=%q)", w.Code, w.Body.String(), saved.ID)
	}
	if a.data.Rules[0].Enabled { // было включено → после toggle выключено
		t.Fatal("toggle did not disable")
	}
	if req("DELETE", "rules/"+saved.ID, nil, false).Code != 200 {
		t.Fatal("delete failed")
	}
	if len(a.data.Rules) != 0 {
		t.Fatal("rule not deleted")
	}
	if req("DELETE", "rules/none", nil, false).Code != 404 {
		t.Fatal("delete unknown must be 404")
	}
}

// Общий переключатель «Разрешать удалённые команды на агентах»: сервер
// присылает его каждому агенту в ответе (Reply.CommandsSet/AllowCommands).
func TestReplyCommandsSet(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа", AgentKey: "k1"}
	a.data.Clients = []*Client{c}

	r := &report.Report{Hostname: "PC73", MachineID: "mid-1"}
	rep, err := a.handleReport("k1", "192.168.10.33", r)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.CommandsSet || !rep.AllowCommands {
		t.Fatalf("default: commandsSet=%v allowCommands=%v", rep.CommandsSet, rep.AllowCommands)
	}

	a.data.Settings.AgentCommands = false
	rep, err = a.handleReport("k1", "192.168.10.33", r)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.CommandsSet || rep.AllowCommands {
		t.Fatalf("off: commandsSet=%v allowCommands=%v", rep.CommandsSet, rep.AllowCommands)
	}
}
