package admin

// Тесты паузы сигналов после обновления (grace.go, 1.0.66): снимок «кто был
// на связи» пишется и читается, уведомления глушатся на время и не глушат
// заявки «позвать администратора», пауза кончается по связи со всеми агентами
// или по 5 минутам; команда «⬆ Обновить» ставит агенту персональную паузу
// «агент не выходит на связь», отчёт агента её снимает; маршрут
// POST /api/clients/<id>/msg больше не отвечает «not found».

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

func TestUpdateGraceLifecycle(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "PC01", ClientID: "c1", LastSeen: now.Add(-time.Minute)},
		"a2": {ID: "a2", Hostname: "PC02", ClientID: "c1", LastSeen: now.Add(-2 * time.Minute)},
	}
	a.mu.Lock()
	a.writeUpdateGraceLocked()
	a.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(a.dir, "update-grace.json"))
	if err != nil || !strings.Contains(string(b), `"a1"`) {
		t.Fatalf("снимок не записан: %v %s", err, b)
	}
	// новый процесс: читает снимок, пауза активна ≤ 5 минут
	a2 := newTestApp(t)
	a2.dir = a.dir
	a2.loadUpdateGrace()
	if a2.grace == nil || !a2.grace.Agents["a1"] || !a2.grace.Agents["a2"] {
		t.Fatalf("снимок не прочитан: %+v", a2.grace)
	}
	if _, err := os.Stat(filepath.Join(a.dir, "update-grace.json")); !os.IsNotExist(err) {
		t.Fatal("снимок не удалён после чтения")
	}
	a2.mu.RLock()
	active := a2.graceActiveLocked(now)
	a2.mu.RUnlock()
	if !active {
		t.Fatal("пауза должна быть активна сразу после чтения снимка")
	}
	// уведомления новых тревог глушатся, заявка «позвать администратора» — нет
	a2.mu.RLock()
	muted := a2.notificationsMutedLocked(now, "svc:x:y")
	callMuted := a2.notificationsMutedLocked(now, "call:a1:abc")
	a2.mu.RUnlock()
	if !muted {
		t.Fatal("новые тревоги должны молчать во время паузы")
	}
	if callMuted {
		t.Fatal("заявку «позвать администратора» глушить нельзя")
	}
	// граница паузы = момент снимка + 5 минут
	if !a2.graceUntil.Equal(a2.grace.At.Add(updateGraceMax)) {
		t.Fatalf("границы паузы: %+v", a2.grace)
	}
	// старый снимок (> 10 мин) не глушит
	old := newTestApp(t)
	old.dir = a.dir
	os.WriteFile(filepath.Join(a.dir, "update-grace.json"), []byte(`{"at":"`+now.Add(-updateGraceMaxAge-time.Minute).Format(time.RFC3339)+`","agents":["a1"]}`), 0o600)
	old.loadUpdateGrace()
	if old.grace != nil {
		t.Fatal("снимок старше 10 минут не должен включать паузу")
	}
	// досрочное окончание: все агенты снимка отчитались
	a2.mu.Lock()
	a2.agents = map[string]*AgentRec{ // агенты нового процесса (снимок ссылается на них по ID)
		"a1": {ID: "a1", Hostname: "PC01", LastSeen: now.Add(time.Second)},
		"a2": {ID: "a2", Hostname: "PC02", LastSeen: now.Add(time.Second)},
	}
	a2.checkGraceLocked(now.Add(2 * time.Second))
	left := a2.graceActiveLocked(now.Add(2 * time.Second))
	a2.mu.Unlock()
	if left {
		t.Fatal("пауза должна закончиться, когда все агенты снимка отчитались")
	}
	// не все отчитались — пауза остаётся до максимума
	a3 := newTestApp(t)
	a3.dir = a.dir
	os.WriteFile(filepath.Join(a.dir, "update-grace.json"),
		[]byte(`{"at":"`+now.Format(time.RFC3339)+`","agents":["a1","a2"]}`), 0o600)
	a3.loadUpdateGrace()
	a3.mu.Lock()
	a3.agents = map[string]*AgentRec{"a1": {ID: "a1", LastSeen: now.Add(time.Second)}}
	a3.checkGraceLocked(now.Add(time.Second))
	still := a3.graceActiveLocked(now.Add(time.Second))
	a3.mu.Unlock()
	if !still {
		t.Fatal("a2 ещё не отчитался — пауза остаётся")
	}
}

func TestAgentUpdateGrace(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "test-agent-key"}}
	key := "test-agent-key"
	// агент выходит на связь обычным отчётом
	if _, err := a.handleReportVia(key, "192.0.2.10:8766", "", "", &report.Report{Hostname: "PC01", MachineID: "m-grace"}); err != nil {
		t.Fatalf("первый отчёт: %v", err)
	}
	a.mu.Lock()
	var rec *AgentRec
	for _, r := range a.agents {
		if r.Hostname == "PC01" {
			rec = r
		}
	}
	if rec == nil {
		a.mu.Unlock()
		t.Fatal("агент не создан")
	}
	// связь пропала 3 минуты назад (лимит 2) и агенту ушла команда «⬆ Обновить»
	rec.LastSeen = now.Add(-3 * time.Minute)
	rec.Report = &report.Report{CommandsEnabled: true, AgentVersion: "1.0.64"} // TLS-агент, команды разрешены
	a.data.Settings.AgentOfflineMin = 2
	if _, err := a.queueCommandLocked(rec.ID, "update-agent", ""); err != nil {
		t.Fatalf("update-agent: %v", err)
	}
	if !rec.UpdateGrace.After(now) {
		a.mu.Unlock()
		t.Fatalf("UpdateGrace не поставлена: %v", rec.UpdateGrace)
	}
	a.checkAgentsOfflineLocked()
	n := 0
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "agent:"+rec.ID+":offline") && al.Active {
			n++
		}
	}
	a.mu.Unlock()
	if n != 0 {
		t.Fatal("во время паузы «агент не выходит на связь» подниматься не должна")
	}
	// агент отчитался (пришёл после перезапуска с новой версией) — пауза снята
	if _, err := a.handleReportVia(key, "192.0.2.10:8766", "", "", &report.Report{Hostname: "PC01", MachineID: "m-grace"}); err != nil {
		t.Fatalf("второй отчёт: %v", err)
	}
	a.mu.Lock()
	if rec.UpdateGrace.After(now) {
		a.mu.Unlock()
		t.Fatal("отчёт агента не снял паузу UpdateGrace")
	}
	// и если связь снова пропала (паузы уже нет) — тревога поднимется как раньше
	rec.LastSeen = now.Add(-3 * time.Minute)
	a.checkAgentsOfflineLocked()
	n = 0
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "agent:"+rec.ID+":offline") && al.Active {
			n++
		}
	}
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("после паузы тревога должна подняться: %d", n)
	}
}

// (1.0.67) обновление без снимка (Setup-установщиком вручную или с версии
// раньше 1.0.66): при первом запуске новой версии (Settings.LastVersion
// отличается) пауза сигналов ставится так же, как по снимку; та же версия и
// первый запуск — паузы нет; рабочее место (rc != nil) не глушится.
func TestStartupGrace(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", LastSeen: now},
		"a2": {ID: "a2", Hostname: "OLD", LastSeen: now.Add(-time.Hour)}, // давний — не в снимке
		"a3": {ID: "a3", Hostname: "VIA", LastSeen: now, Source: "hardware"},
	}
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "1.0.67"
	a.data.Settings.LastVersion = "1.0.66"
	a.mu.Lock()
	a.startupGrace()
	if !a.graceActiveLocked(now.Add(time.Second)) {
		a.mu.Unlock()
		t.Fatal("после смены версии пауза не включилась")
	}
	if n := len(a.grace.Agents); n != 1 {
		a.mu.Unlock()
		t.Fatalf("в снимке %d агентов, want 1 (свежий без source)", n)
	}
	a.mu.Unlock()
	// та же версия — пауза не ставится
	a.mu.Lock()
	a.grace, a.graceUntil = nil, time.Time{}
	a.data.Settings.LastVersion = version.Version
	a.startupGrace()
	if a.graceActiveLocked(now.Add(time.Second)) {
		a.mu.Unlock()
		t.Fatal("при той же версии пауза не нужна")
	}
	a.mu.Unlock()
	// рабочий место: данные сервера — пауза не нужна
	a.mu.Lock()
	a.data.Settings.LastVersion = "1.0.66"
	a.rc = &remoteConn{info: &connInfo{base: &url.URL{Scheme: "https", Host: "srv:8766"}, token: "t"}}
	a.startupGrace()
	if a.graceActiveLocked(now.Add(time.Second)) {
		a.mu.Unlock()
		t.Fatal("рабочему месту пауза не нужна")
	}
	a.mu.Unlock()
}
