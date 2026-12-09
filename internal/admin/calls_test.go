package admin

// Тесты заявок «позвать администратора» (calls.go): приём отчёта — тревога,
// инцидент, снимок экрана; повторная доставка не создаёт дублей; обслуживание
// клиента заявку не глушит; напоминание через 15 минут; закрытие заявки.

import (
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestAssistCalls(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	rec := &AgentRec{ID: "a1", Hostname: "PC02", ClientID: "c1", LastSeen: now}
	a.agents = map[string]*AgentRec{"a1": rec}
	shot := "AAECAw" // не JPEG: тревога будет, снимка не будет
	calls := []report.AssistCall{
		{Time: now, User: "DOMINA\tiv", Phone: "291234567", RustDeskID: "123456789", Text: "Не печатает принтер\nи не открывается 1С", Nonce: strings.Repeat("a", 16)},
		{Time: now, Text: "второй без пользователя", Nonce: strings.Repeat("b", 16)},
		{Time: now, Text: "с плохим снимком", Nonce: strings.Repeat("c", 16), Shot: shot},
		{Time: now, Text: "плохой nonce не пройдёт", Nonce: "zzz"},
		{Time: now, Text: "пустой nonce не пройдёт", Nonce: ""},
	}
	a.mu.Lock()
	a.assistCallsLocked(rec, calls, now)
	alerts := 0
	var first *Alert
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "call:") {
			alerts++
			if first == nil {
				first = al
			}
		}
	}
	// снимок с невалидным JPEG не сохраняется
	a.mu.Unlock()
	if alerts != 3 {
		t.Fatalf("тревог «позвать»: %d, должно быть 3", alerts)
	}
	if first.Title != "Позвать администратора: Альфа / PC02" {
		t.Errorf("заголовок: %q", first.Title)
	}
	if !strings.Contains(first.Message, "Не печатает принтер") || !strings.Contains(first.Message, "Пользователь: DOMINA iv") {
		t.Errorf("текст заявки: %q", first.Message)
	}
	if first.Severity != "warning" || first.CallUser != "DOMINA iv" || first.CallShot || first.CallNonce != strings.Repeat("a", 16) {
		t.Errorf("поля заявки: %+v", first)
	}
	if first.CallPhone != "+375 29 123-45-67" {
		t.Errorf("телефон заявки: %q, want +375 29 123-45-67", first.CallPhone)
	}
	if first.CallRustDeskID != "123456789" {
		t.Errorf("RustDesk ID заявки: %q, want 123456789", first.CallRustDeskID)
	}
	if first.IncidentID == "" || a.findIncident(first.IncidentID) == nil {
		t.Errorf("инцидент не открыт: %q", first.IncidentID)
	}
	// повторная доставка того же отчёта не создаёт дублей
	a.mu.Lock()
	a.assistCallsLocked(rec, calls, now)
	a.mu.Unlock()
	a.mu.Lock()
	dupes := 0
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "call:") {
			dupes++
		}
	}
	a.mu.Unlock()
	if dupes != 3 {
		t.Errorf("после повторной доставки тревог: %d", dupes)
	}
	// заявка попала в журнал (лог)
	a.mu.RLock()
	found := false
	for _, e := range a.events {
		if strings.Contains(e.Title, "Позвать администратора") {
			found = true
		}
	}
	a.mu.RUnlock()
	if !found {
		t.Error("заявки нет в журнале")
	}
}

func TestAssistCallsPauseAndShot(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", Paused: true}}
	rec := &AgentRec{ID: "a1", Hostname: "PC02", ClientID: "c1", LastSeen: now}
	a.agents = map[string]*AgentRec{"a1": rec}
	// обслуживание клиента заявку не глушит: человек нажал кнопку сам
	a.mu.Lock()
	a.assistCallsLocked(rec, []report.AssistCall{{Time: now, Text: "не работает интернет", Nonce: strings.Repeat("d", 16)}}, now)
	n := 0
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "call:") && al.Active {
			n++
		}
	}
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("заявка при обслуживании: %d", n)
	}
	// настоящий JPEG сохраняется и отдаётся снимком
	a.mu.Lock()
	nonce := strings.Repeat("e", 16)
	key := rec.ID + "/" + nonce
	a.callSeen = map[string]time.Time{key: now}
	a.callShots = map[string][]byte{key: []byte(shotB64)}
	a.mu.Unlock()
	w := httptest.NewRecorder()
	a.apiCallShot(w, rec.ID, nonce)
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("снимок: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if w.Body.Bytes()[0] != 0xff || w.Body.Bytes()[1] != 0xd8 {
		t.Error("отдан не JPEG")
	}
	// неизвестный снимок — 404, кривой nonce — 400
	w = httptest.NewRecorder()
	a.apiCallShot(w, rec.ID, strings.Repeat("f", 16))
	if w.Code != 404 {
		t.Errorf("нет снимка: %d", w.Code)
	}
	w = httptest.NewRecorder()
	a.apiCallShot(w, rec.ID, "zz")
	if w.Code != 400 {
		t.Errorf("кривой nonce: %d", w.Code)
	}
	// закрытие заявки
	a.mu.Lock()
	var callAlert *Alert
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "call:") && al.Active {
			callAlert = al
		}
	}
	a.mu.Unlock()
	if !a.CloseCall(callAlert.ID) {
		t.Fatal("CloseCall не закрыл заявку")
	}
	if a.CloseCall(callAlert.ID) {
		t.Error("CloseCall закрыл уже закрытую")
	}
	a.mu.RLock()
	active := callAlert.Active
	inc := a.findIncident(callAlert.IncidentID)
	a.mu.RUnlock()
	if active || inc == nil || inc.End == nil {
		t.Errorf("заявка не закрыта: active=%v inc=%+v", active, inc)
	}
}

// shotB64: валидный JPEG в base64 (начало и конец файла).
var shotB64 = base64.StdEncoding.EncodeToString([]byte{0xff, 0xd8, 0xff, 0xd9, 0x00, 0x01})

func TestAssistCallReminder(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	rec := &AgentRec{ID: "a1", Hostname: "PC02", ClientID: "c1", LastSeen: now}
	a.agents = map[string]*AgentRec{"a1": rec}
	a.mu.Lock()
	a.assistCallsLocked(rec, []report.AssistCall{{Time: now.Add(-16 * time.Minute), Text: "заявка", Nonce: strings.Repeat("a", 16)}}, now.Add(-16*time.Minute))
	var al *Alert
	for _, x := range a.alerts {
		if strings.HasPrefix(x.Key, "call:") {
			al = x
		}
	}
	al.Since = now.Add(-16 * time.Minute)
	// Telegram выключен: отметка о напоминании всё равно ставится
	a.callRemindLocked(now)
	remindAt := al.RemindAt
	a.callRemindLocked(now.Add(time.Minute)) // второй раз не напоминание
	a.mu.Unlock()
	if remindAt == nil {
		t.Fatal("напоминание не отмечено")
	}
	// подтверждённая заявка напоминания не требует
	a.mu.Lock()
	al2 := &Alert{ID: "x2", Key: "call:a1:" + strings.Repeat("f", 16), ClientID: "c1", AgentID: "a1",
		Severity: "warning", Title: "Заявка 2", Active: true, Acked: true, Since: now.Add(-20 * time.Minute)}
	a.alerts = append(a.alerts, al2)
	a.callRemindLocked(now)
	if al2.RemindAt != nil {
		t.Error("подтверждённой заявке напоминание не нужно")
	}
	a.mu.Unlock()
}

// «Подтвердить все» (Ack("")) не трогает заявки «позвать администратора» (1.0.65):
// у заявок своё подтверждение — «✅ Выполнено», молча прятать их из отдельной
// вкладки «Help me please» нельзя. Заявки по одной подтверждаются как раньше.
func TestAckAllSkipsCalls(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	rec := &AgentRec{ID: "a1", Hostname: "PC02", ClientID: "c1", LastSeen: now}
	a.agents = map[string]*AgentRec{"a1": rec}
	a.mu.Lock()
	a.assistCallsLocked(rec, []report.AssistCall{{Time: now, Text: "принтер", Nonce: strings.Repeat("a", 16)}}, now)
	// обычная тревога
	a.raiseLocked(alertSpec{Key: "svc:test", ClientID: "c1", AgentID: "a1", Severity: "critical", Title: "Служба остановлена"})
	a.mu.Unlock()
	var callID, otherID string
	a.mu.RLock()
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "call:") {
			callID = al.ID
		} else {
			otherID = al.ID
		}
	}
	a.mu.RUnlock()
	if callID == "" || otherID == "" {
		t.Fatal("тревоги не созданы")
	}
	a.Ack("") // «Подтвердить все»
	a.mu.RLock()
	acked := map[string]bool{}
	for _, al := range a.alerts {
		acked[al.ID] = al.Acked
	}
	a.mu.RUnlock()
	if !acked[otherID] {
		t.Error("обычная тревога не подтверждена")
	}
	if acked[callID] {
		t.Error("заявка подтверждена «Подтвердить все» — её нельзя прятать молча")
	}
	a.Ack(callID) // по одной — можно
	a.mu.RLock()
	for _, al := range a.alerts {
		if al.ID == callID && !al.Acked {
			t.Error("заявка по одной не подтверждается")
		}
	}
	a.mu.RUnlock()
}
