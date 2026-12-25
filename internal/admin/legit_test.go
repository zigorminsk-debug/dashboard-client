package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAlertLegitSig(t *testing.T) {
	cases := map[[2]string]string{
		{"agent:a1:disk:C:", "warning"}:      "agent:*:disk:C:|warning",
		{"agent:a2:disk:C:", "warning"}:      "agent:*:disk:C:|warning",
		{"agent:a1:backup:X: y", "critical"}: "agent:*:backup:X: y|critical",
		{"host:h1", "critical"}:              "host:h1|critical",
		{"call:a1:n1", "critical"}:           "",
		{"", "warning"}:                      "",
	}
	for in, want := range cases {
		if got := alertLegitSig(in[0], in[1]); got != want {
			t.Fatalf("%v: %q, want %q", in, got, want)
		}
	}
}

// «Подтвердить» у тревоги (1.0.266): сработка легитимна для всех клиентов —
// в базе, закрыта у всех, новые не поднимаются; важность выше — появится;
// снятие подтверждения возвращает отслеживание; заявки не легитимируются.
func TestAlertLegitByAck(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "agent:a1:av", ClientID: "c1", AgentID: "a1", Severity: "warning", Title: "SRV1: защита выключена"})
	a.raiseLocked(alertSpec{Key: "agent:a2:av", ClientID: "c2", AgentID: "a2", Severity: "warning", Title: "SRV2: защита выключена"})
	a.raiseLocked(alertSpec{Key: "agent:a1:cpu", ClientID: "c1", AgentID: "a1", Severity: "warning", Title: "SRV1: CPU"})
	a.raiseLocked(alertSpec{Key: "call:a1:n1", ClientID: "c1", AgentID: "a1", Severity: "critical", Title: "заявка"})
	ids := map[string]string{}
	for _, al := range a.alerts {
		ids[al.Key] = al.ID
	}
	a.mu.Unlock()

	post := func(path, body string) *httptest.ResponseRecorder {
		rw := httptest.NewRecorder()
		a.apiRouter(rw, httptest.NewRequest("POST", path, strings.NewReader(body)))
		return rw
	}
	rw := post("/api/ack", `{"id":"`+ids["agent:a1:av"]+`"}`)
	var res struct{ Closed int }
	json.Unmarshal(rw.Body.Bytes(), &res)
	if rw.Code != 200 || res.Closed != 2 {
		t.Fatalf("ack: %d %s", rw.Code, rw.Body)
	}
	active := func() map[string]bool {
		a.mu.RLock()
		defer a.mu.RUnlock()
		m := map[string]bool{}
		for _, al := range a.alerts {
			if al.Active {
				m[al.Key] = true
			}
		}
		return m
	}
	act := active()
	if act["agent:a1:av"] || act["agent:a2:av"] || !act["agent:a1:cpu"] || !act["call:a1:n1"] {
		t.Fatalf("после подтверждения: %v", act)
	}
	if l := a.Settings().AlertLegit; len(l) != 1 || l[0].Sig != "agent:*:av|warning" {
		t.Fatalf("база: %+v", l)
	}

	// новый сервер, та же сработка — не поднимается
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "agent:a3:av", ClientID: "c3", AgentID: "a3", Severity: "warning", Title: "SRV3: защита выключена"})
	// та же проверка, но КРИТИЧНО — новая сработка, должна появиться
	a.raiseLocked(alertSpec{Key: "agent:a2:av", ClientID: "c2", AgentID: "a2", Severity: "critical", Title: "SRV2: защита выключена"})
	a.mu.Unlock()
	act = active()
	if act["agent:a3:av"] || !act["agent:a2:av"] {
		t.Fatalf("после повторов: %v", act)
	}

	// заявку легитимировать нельзя
	post("/api/ack", `{"id":"`+ids["call:a1:n1"]+`"}`)
	if len(a.Settings().AlertLegit) != 1 {
		t.Fatalf("заявка попала в базу: %+v", a.Settings().AlertLegit)
	}

	// сохранение настроек из формы базу не затирает
	// (как форма: GET настроек → POST тех же, без alertLegit в теле)
	g := httptest.NewRecorder()
	a.apiRouter(g, httptest.NewRequest("GET", "/api/settings", nil))
	var sm map[string]interface{}
	json.Unmarshal(g.Body.Bytes(), &sm)
	delete(sm, "alertLegit")
	sb, _ := json.Marshal(sm)
	post("/api/settings", string(sb))
	if len(a.Settings().AlertLegit) != 1 {
		t.Fatal("apiSaveSettings стёр подтверждённые сработки")
	}

	// снять подтверждение — снова отслеживается
	if rw := post("/api/alerts/legit/remove", `{"sig":"agent:*:av|warning"}`); rw.Code != 200 || !strings.Contains(rw.Body.String(), "true") {
		t.Fatalf("remove: %d %s", rw.Code, rw.Body)
	}
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "agent:a3:av", ClientID: "c3", AgentID: "a3", Severity: "warning", Title: "SRV3: защита выключена"})
	a.mu.Unlock()
	if !active()["agent:a3:av"] {
		t.Fatal("после снятия подтверждения тревога не поднялась")
	}
}

// снятие подтверждения копии убирает и её статус «подтверждено»
func TestAlertLegitBackupRemove(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "agent:a1:backup:Vinchin: SRV", AgentID: "a1", Severity: "critical", Title: "x"})
	id := a.alerts[len(a.alerts)-1].ID
	a.mu.Unlock()
	rw := httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/ack", strings.NewReader(`{"id":"`+id+`"}`)))
	if a.Settings().LegitBackups != "Vinchin: SRV" || len(a.Settings().AlertLegit) != 1 {
		t.Fatalf("legit: %q %+v", a.Settings().LegitBackups, a.Settings().AlertLegit)
	}
	rw = httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/alerts/legit/remove", strings.NewReader(`{"sig":"agent:*:backup:Vinchin: SRV|critical"}`)))
	if a.Settings().LegitBackups != "" || len(a.Settings().AlertLegit) != 0 {
		t.Fatalf("после снятия: %q %+v", a.Settings().LegitBackups, a.Settings().AlertLegit)
	}
	if dropPattern("a, b*, c", "b*") != "a, c" {
		t.Fatal("dropPattern")
	}
}
