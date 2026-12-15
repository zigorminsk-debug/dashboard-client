package admin

import "testing"

// TestApproveAlert — «✅ ОК»: одобряется только эта сработка. Тревога уходит
// из state и счётчиков, инцидент закрывается, повтор той же проблемы новую
// тревогу не создаёт, а после исчезновения проблемы она резолвится молча.
func TestApproveAlert(t *testing.T) {
	a := newTestApp(t)
	spec := alertSpec{Key: "agent:ag1:threat:evil", AgentID: "ag1", Severity: "critical",
		Title: "подозрительная команда", Message: "certutil", OneShot: false}

	a.mu.Lock()
	a.raiseLocked(spec)
	if len(a.alerts) != 1 {
		t.Fatalf("после raise: %d тревог", len(a.alerts))
	}
	if a.alerts[0].IncidentID == "" {
		t.Fatal("неоткрытая тревога должна получить инцидент")
	}
	id := a.alerts[0].ID
	if n := a.newIncidentCountLocked(); n != 1 {
		t.Fatalf("новых инцидентов до ОК: %d, ждали 1", n)
	}
	a.mu.Unlock()

	a.Approve(id)

	a.mu.Lock()
	al := a.alerts[0]
	if !al.Approved || !al.Acked || !al.Active {
		t.Fatalf("после Approve: approved=%v acked=%v active=%v", al.Approved, al.Acked, al.Active)
	}
	in := a.findIncident(al.IncidentID)
	if in == nil || in.End == nil || in.Closed != "approved" {
		t.Fatalf("инцидент после ОК: %+v", in)
	}
	if n := a.newIncidentCountLocked(); n != 0 {
		t.Fatalf("новых инцидентов после ОК: %d, ждали 0", n)
	}
	// повтор той же проблемы: тревога поглощается — новая не создаётся
	a.raiseLocked(spec)
	if len(a.alerts) != 1 {
		t.Fatalf("повтор создания тревоги после ОК: %d, ждали 1", len(a.alerts))
	}
	// проблема исчезла — резолвится, причём молча (без «Восстановлено»)
	a.resolveLocked(spec.Key, "", false)
	if a.alerts[0].Active {
		t.Fatal("одобренная тревога должна закрыться после исчезновения проблемы")
	}
	a.mu.Unlock()

	// state не отдаёт одобренную тревогу — из списков и счётчиков ушла
	// (stateJSONFor берёт блокировку сам — вне секции a.mu)
	st := a.stateJSONFor(false).(map[string]interface{})
	if got := st["alerts"].([]*Alert); len(got) != 0 {
		t.Fatalf("state.alerts: %d, ждали 0", len(got))
	}
}
