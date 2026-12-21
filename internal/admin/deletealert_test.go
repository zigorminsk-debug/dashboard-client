package admin

import "testing"

// TestDeleteAlert — «🗑 Удалить»: тревога исчезает из журнала совсем
// (в отличие от «✅ ОК», запись не остаётся), инцидент закрывается с
// пометкой «deleted». Если проблема ещё существует — новая проверка создаст
// тревогу заново (по ключу это новый алерт).
func TestDeleteAlert(t *testing.T) {
	a := newTestApp(t)
	spec := alertSpec{Key: "agent:ag1:disk:c", AgentID: "ag1", Severity: "warning",
		Title: "диск почти заполнен", Message: "C: свободно 3%", OneShot: false}

	a.mu.Lock()
	a.raiseLocked(spec)
	if len(a.alerts) != 1 {
		t.Fatalf("после raise: %d тревог", len(a.alerts))
	}
	id := a.alerts[0].ID
	incidentID := a.alerts[0].IncidentID
	a.mu.Unlock()

	a.DeleteAlert(id)

	a.mu.Lock()
	if len(a.alerts) != 0 {
		t.Fatalf("после удаления в журнале %d тревог, ждали 0", len(a.alerts))
	}
	if in := a.findIncident(incidentID); in == nil || in.End == nil || in.Closed != "deleted" {
		t.Fatalf("инцидент после удаления: %+v", in)
	}
	// проблема ещё есть: проверка поднимает тревогу заново — уже новую запись
	a.raiseLocked(spec)
	if len(a.alerts) != 1 || a.alerts[0].ID == id {
		t.Fatalf("повторная тревога: %d записей, старый ID %v", len(a.alerts), a.alerts[0].ID == id)
	}
	a.mu.Unlock()

	// повторное удаление несуществующей — без паники и без изменений
	a.DeleteAlert("no-such-id")
	a.DeleteAlert(id)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.alerts) != 1 {
		t.Fatalf("после лишних удалений: %d тревог, ждали 1", len(a.alerts))
	}
}
