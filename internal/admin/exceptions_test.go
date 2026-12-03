package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// «Отложить» and «Снять с себя» (1.0.43)
func TestSnoozeUntake(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "host:h1", HostID: "h1", Severity: "critical", Title: "SRV не отвечает"})
	al := a.alerts[len(a.alerts)-1]
	a.mu.Unlock()

	rw := httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/snooze", strings.NewReader(`{"id":"`+al.ID+`","minutes":60}`)))
	if rw.Code != 200 {
		t.Fatalf("snooze: %d %s", rw.Code, rw.Body)
	}
	a.mu.Lock()
	if !al.Acked || al.SnoozeUntil == nil || time.Until(*al.SnoozeUntil) < 59*time.Minute {
		a.mu.Unlock()
		t.Fatalf("snoozed: acked=%v until=%v", al.Acked, al.SnoozeUntil)
	}
	// not yet: stays acknowledged
	a.snoozeTickLocked(time.Now())
	if !al.Acked {
		a.mu.Unlock()
		t.Fatal("must stay acked before the time")
	}
	// time is up: new again
	a.snoozeTickLocked(time.Now().Add(61 * time.Minute))
	if al.Acked || al.SnoozeUntil != nil {
		a.mu.Unlock()
		t.Fatal("must be new after the snooze")
	}
	a.mu.Unlock()

	// the minimum is 5 minutes; an explicit ack ends the snooze
	if until, ok := a.SnoozeAlert(al.ID, 1, "x"); !ok || time.Until(until) < 4*time.Minute {
		t.Fatal("minimum 5 min")
	}
	if _, ok := a.SnoozeAlert(al.ID, -1, "x"); !ok || al.Acked || al.SnoozeUntil != nil {
		t.Fatal("cancel the snooze")
	}
	a.SnoozeAlert(al.ID, 30, "x")
	a.Ack(al.ID)
	if al.SnoozeUntil != nil || !al.Acked {
		t.Fatal("ack ends the snooze")
	}

	// untake: only a taken alert; it becomes new
	if a.UntakeAlert(al.ID, "Иван") {
		t.Fatal("not taken yet")
	}
	a.TakeAlert(al.ID, "Иван", "ui")
	rw = httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/untake", strings.NewReader(`{"id":"`+al.ID+`"}`)))
	if rw.Code != 200 || al.TakenBy != "" || al.Acked {
		t.Fatalf("untake: %d taken=%q acked=%v", rw.Code, al.TakenBy, al.Acked)
	}
	if _, ok := a.SnoozeAlert("nope", 60, ""); ok {
		t.Fatal("unknown id")
	}
	// the operational actions are allowed to a «view» workstation
	for _, p := range []string{"snooze", "untake"} {
		if remoteForbidden(p, "POST", "view") != "" {
			t.Fatal(p + " must be allowed to the duty administrator")
		}
	}
}

func TestExceptionsJSON(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Белгруз", Paused: true,
		Hosts: []*Host{{ID: "h1", Name: "Принтер", Enabled: false}, {ID: "h2", Name: "GW", Enabled: true}}},
		&Client{ID: "c2", Name: "Чистый", Hosts: []*Host{{ID: "h3", Name: "R", Enabled: true}}})
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "SRV-1C", ClientID: "c1", ChecksSet: true, ChecksOff: []string{"backups"},
		DiskRules: map[string]DiskRule{"D:": {Mode: "off"}}}
	a.agents["a2"] = &AgentRec{ID: "a2", Hostname: "SRV-OK", ClientID: "c1", ChecksSet: true}
	a.mu.Unlock()
	rw := httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("GET", "/api/exceptions", nil))
	var res struct {
		Agents  []excAgent  `json:"agents"`
		Clients []excClient `json:"clients"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &res); err != nil {
		t.Fatal(err, rw.Body.String())
	}
	if len(res.Agents) != 1 || res.Agents[0].Hostname != "SRV-1C" || res.Agents[0].Client != "Белгруз" || res.Agents[0].DiskRules["D:"].Mode != "off" {
		t.Fatalf("agents: %+v", res.Agents)
	}
	if len(res.Clients) != 1 || !res.Clients[0].Paused || len(res.Clients[0].DisabledHosts) != 1 || res.Clients[0].DisabledHosts[0].Name != "Принтер" {
		t.Fatalf("clients: %+v", res.Clients)
	}
	if !strings.Contains(rw.Body.String(), `"svcOff":[]`) {
		t.Fatal("nil slices must be []")
	}
}
