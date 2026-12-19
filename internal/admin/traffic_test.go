package admin

import (
	"bytes"
	"strings"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// TestTrafficEndpoint — вкладка «Трафик»: последний отчёт агента клиента
// с адресами, классификацией (внешний / локальный / пир Zentrix CSL).
func TestTrafficEndpoint(t *testing.T) {
	a := newTestApp(t)
	now := time.Now().UTC()
	a.mu.Lock()
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "SRV-1", ClientID: "c1", LastSeen: now,
		Sec: &SecState{Last: &report.SecReport{Activity: &report.Activity{
			At: now, Interval: 300, NetOK: true, OutMbps: 42, RemoteIPs: 2,
			NetTop: []report.ProcActivity{
				{Name: "sqlbak.exe", Path: `C:\Program Files\sqlbak\sqlbak.exe`, Conns: 40, RemoteIPs: 2,
					RemoteAddrs: []string{"192.168.1.10:445 ×30", "203.0.113.9:443 ×10"}},
				{Name: "upd.exe", Conns: 3, UserDir: true, RemoteAddrs: []string{"198.51.100.7:80"}},
			}}}}}
	// пир Zentrix CSL (другой клиент) с адресом 192.168.1.10 — бэкап server↔server
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "SRV-PEER", ClientID: "c2", LastSeen: now,
		Report: &report.Report{IPs: []string{"192.168.1.10"}}}
	a.mu.Unlock()

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/traffic/c1", nil)
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("traffic: %d %s", w.Code, w.Body.String())
	}
	var out trOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.AgentID != "ag1" || out.Hostname != "SRV-1" || !out.Fresh || out.OutMbps != 42 {
		t.Fatalf("заголовок: %+v", out)
	}
	if len(out.Procs) != 2 {
		t.Fatalf("procs: %d", len(out.Procs))
	}
	var LAN, ext *trAddr
	for i := range out.Procs[0].Addrs {
		ad := &out.Procs[0].Addrs[i]
		if ad.IP == "192.168.1.10" {
			LAN = ad
		}
		if ad.IP == "203.0.113.9" {
			ext = ad
		}
	}
	if LAN == nil || LAN.Ext || LAN.Peer != "SRV-PEER" || LAN.Hits != 30 || LAN.Port != 445 {
		t.Fatalf("локальный адрес: %+v", LAN)
	}
	if ext == nil || !ext.Ext || ext.Hits != 10 || ext.Peer != "" {
		t.Fatalf("внешний адрес: %+v", ext)
	}
	// неизвестный клиент — пустой ответ, не ошибка
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "/api/traffic/nope", nil)
	r2.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w2, r2)
	var empty trOut
	if err := json.Unmarshal(w2.Body.Bytes(), &empty); err != nil || empty.AgentID != "" || w2.Code != 200 {
		t.Fatalf("неизвестный клиент: %d %s", w2.Code, w2.Body.String())
	}
}

// TestTrafficHosts — вкладка «Трафик» с чекбоксами (1.0.160): верхний
// уровень ответа — самый свежий отчёт (модальное окно и плитка работают как
// раньше), Hosts — все агенты клиента в стабильном порядке по имени хоста,
// включая агента без отчёта о поведении (пустая схема с идентичностью).
func TestTrafficHosts(t *testing.T) {
	a := newTestApp(t)
	now := time.Now().UTC()
	a.mu.Lock()
	// свежий отчёт — у ag1, он и остаётся на верхнем уровне ответа
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "SRV-1", ClientID: "c1", LastSeen: now,
		Sec: &SecState{Last: &report.SecReport{Activity: &report.Activity{
			At: now, Interval: 300, NetOK: true, OutMbps: 5}}}}
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "AAA-PC", ClientID: "c1", LastSeen: now,
		Sec: &SecState{Last: &report.SecReport{Activity: &report.Activity{
			At: now.Add(-time.Minute), Interval: 300, NetOK: true, OutMbps: 1}}}}
	// агент без данных о поведении — в Hosts пустой схемой
	a.agents["ag3"] = &AgentRec{ID: "ag3", Hostname: "ZSRV-2", ClientID: "c1", LastSeen: now}
	a.mu.Unlock()

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/traffic/c1", nil)
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("traffic: %d %s", w.Code, w.Body.String())
	}
	var out trOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.AgentID != "ag1" {
		t.Fatalf("верхний уровень — не свежайший отчёт: %s", out.AgentID)
	}
	if len(out.Hosts) != 3 {
		t.Fatalf("hosts: %d", len(out.Hosts))
	}
	if out.Hosts[0].Hostname != "AAA-PC" || out.Hosts[1].Hostname != "SRV-1" || out.Hosts[2].Hostname != "ZSRV-2" {
		t.Fatalf("порядок hosts: %s / %s / %s", out.Hosts[0].Hostname, out.Hosts[1].Hostname, out.Hosts[2].Hostname)
	}
	if out.Hosts[2].AgentID != "ag3" || !out.Hosts[2].At.IsZero() || len(out.Hosts[2].Procs) != 0 {
		t.Fatalf("агент без отчёта должен быть пустой схемой: %+v", out.Hosts[2])
	}
	// неизвестный клиент — пустой ответ без hosts
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "/api/traffic/nope", nil)
	r2.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w2, r2)
	var empty trOut
	if err := json.Unmarshal(w2.Body.Bytes(), &empty); err != nil || empty.AgentID != "" || len(empty.Hosts) != 0 {
		t.Fatalf("неизвестный клиент: %d %s", w2.Code, w2.Body.String())
	}
}

// TestTrafficJournal — события трафика в журнал клиента (1.0.161):
// новые внешние адреса (info, одним списком на отчёт, с таймингом отчёта,
// локальные адреса не пишутся, дедуп 7 дней) и адрес с опасной
// репутацией (warning, проверка репутации — подменённый провайдер).
func TestTrafficJournal(t *testing.T) {
	a := newTestApp(t)
	// dedup-состояние общее для процесса — сбрасываем
	trSeenMu.Lock()
	trSeen = map[string]time.Time{}
	trSeenMu.Unlock()
	oldFetch := reptFetchIP
	reptFetchIP = func(ip string) (int, []string, error) { return 0, nil, nil } // «чисто», без сети
	defer func() { reptFetchIP = oldFetch }()
	now := time.Now().UTC()
	// репутация адреса в кэше — «опасная»: горутина из trafficJournalLocked
	// запишет warning, не трогая сеть
	a.repMu.Lock()
	a.repCache = map[string]repEntry{"203.0.113.9": {Count: 9, Names: []string{"Botnet"}, Bad: true, Until: time.Now().Add(time.Hour)}}
	a.repMu.Unlock()
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Ромашка"})
	rec := &AgentRec{ID: "agj", Hostname: "SRV-J", ClientID: "c1", LastSeen: now}
	a.agents["agj"] = rec
	a.mu.Unlock()
	r := &report.SecReport{Activity: &report.Activity{At: now, NetTop: []report.ProcActivity{
		{Name: "upd.exe", RemoteAddrs: []string{"203.0.113.9:443 ×5", "192.168.1.5:445", "203.0.113.9:80"}},
	}}}
	find := func(title string) (int, *LogEvent) {
		a.mu.RLock()
		defer a.mu.RUnlock()
		n := 0
		var last *LogEvent
		for i := range a.events {
			if a.events[i].Title == title && a.events[i].ClientID == "c1" {
				n++
				e := a.events[i]
				last = &e
			}
		}
		return n, last
	}
	a.mu.Lock()
	a.trafficJournalLocked(rec, r)
	a.mu.Unlock()
	time.Sleep(50 * time.Millisecond) // горутина репутации (провайдер подменён)
	n, ev := find("Трафик: новые внешние адреса")
	if n != 1 || ev == nil {
		t.Fatalf("записей: %d, event: %+v", n, ev)
	}
	if !strings.Contains(ev.Message, "203.0.113.9 (upd.exe)") || strings.Contains(ev.Message, "192.168.1.5") {
		t.Fatalf("список адресов (локальный не должен попасть): %q", ev.Message)
	}
	if !strings.Contains(ev.Message, "отчёт ") {
		t.Fatalf("нет тайминга отчёта в сообщении: %q", ev.Message)
	}
	// дедуп: тот же адрес в течение недели второй раз не пишется
	a.mu.Lock()
	a.trafficJournalLocked(rec, r)
	a.mu.Unlock()
	if n2, _ := find("Трафик: новые внешние адреса"); n2 != 1 {
		t.Fatalf("дедуп не сработал: записей %d", n2)
	}
	// адрес с опасной репутацией — запись warning из горутины (кэш «опасный»)
	n3, ev2 := find("Трафик: внешний адрес известен как атакующий")
	if n3 != 1 || ev2 == nil || ev2.Severity != "warning" || !strings.Contains(ev2.Message, "9 угрозах") || !strings.Contains(ev2.Message, "SRV-J ← 203.0.113.9") {
		t.Fatalf("репутация: записей %d, event: %+v", n3, ev2)
	}
}

// TestSecFilterResolvesTrafficAlert — «✅ Это бэкапы»: фильтр по адресу
// сохраняется, активная тревога гасится тихо, в инцидент писается
// комментарий-аудит (расследование фиксируется).
func TestSecFilterResolvesTrafficAlert(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "agent:ag1:anomaly:net", ClientID: "c1", Severity: "warning",
		Title:   "Альфа / SRV1: необычная сетевая активность",
		Message: "Уже 15 минут исходящий трафик — 40 Мбит/с. Больше всего: bot.exe — адреса: 203.0.113.9:80 ×300"})
	a.mu.Unlock()
	al := activeAlertSub(a, "agent:ag1:anomaly:net")
	if al == nil {
		t.Fatal("тревога не поднялась")
	}
	incID := al.IncidentID
	if incID == "" {
		t.Fatal("у не-oneshot тревоги должен быть инцидент")
	}
	body := `{"kind":"anomaly","match":"203.0.113.9","note":"бэкап на NAS — подтверждено при расследовании","scope":"all"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/security/filters", bytes.NewBufferString(body))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("фильтр: %d %s", w.Code, w.Body.String())
	}
	if activeAlertSub(a, "agent:ag1:anomaly:net") != nil {
		t.Fatal("активная тревога с адресом фильтра не погашена")
	}
	a.mu.RLock()
	n := len(a.data.Settings.SecFilters)
	in := a.findIncident(incID)
	a.mu.RUnlock()
	if n != 1 {
		t.Fatalf("сохранённых фильтров: %d", n)
	}
	if in == nil || len(in.Comments) == 0 || !strings.Contains(in.Comments[0].Text, "бэкап") {
		t.Fatalf("комментарий-аудит в инциденте не записан: %+v", in)
	}
}

// TestTrafficInbound (1.0.162) — входящие соединения: серверы, к которым
// обращаются. InAddrs из отчёта агента разбираются в схему с пометкой In,
// внешние входящие попадают в журнал с суффиксом «входящий».
func TestTrafficInbound(t *testing.T) {
	a := newTestApp(t)
	trSeenMu.Lock()
	trSeen = map[string]time.Time{}
	trSeenMu.Unlock()
	oldFetch := reptFetchIP
	reptFetchIP = func(ip string) (int, []string, error) { return 0, nil, nil }
	defer func() { reptFetchIP = oldFetch }()
	now := time.Now().UTC()
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Ромашка"})
	rec := &AgentRec{ID: "agin", Hostname: "SRV-IN", ClientID: "c1", LastSeen: now,
		Sec: &SecState{Last: &report.SecReport{Activity: &report.Activity{
			At: now, Interval: 300, NetOK: true,
			NetTop: []report.ProcActivity{
				{Name: "nginx.exe", Conns: 6, RemoteAddrs: []string{"10.0.0.5:8443 ×2"},
					InAddrs: []string{"203.0.113.50:51234 ×4", "192.168.1.77:49152"}},
			}}}}}
	a.agents["agin"] = rec
	a.mu.Unlock()

	// схема: входящие адреса на месте и помечены
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/traffic/c1", nil)
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("traffic: %d %s", w.Code, w.Body.String())
	}
	var out trOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Procs) != 1 || len(out.Procs[0].InAddrs) != 2 {
		t.Fatalf("procs/inAddrs: %+v", out.Procs)
	}
	in := out.Procs[0].InAddrs[0]
	if in.IP != "203.0.113.50" || !in.In || !in.Ext || in.Hits != 4 || in.Port != 51234 {
		t.Fatalf("внешний входящий: %+v", in)
	}
	lan := out.Procs[0].InAddrs[1]
	if lan.IP != "192.168.1.77" || !lan.In || lan.Ext {
		t.Fatalf("локальный входящий: %+v", lan)
	}
	// исходящие не тронуты
	if len(out.Procs[0].Addrs) != 1 || out.Procs[0].Addrs[0].In {
		t.Fatalf("addrs: %+v", out.Procs[0].Addrs)
	}

	// журнал: внешний входящий адрес — запись с пометкой «входящий»
	a.mu.Lock()
	a.trafficJournalLocked(rec, rec.Sec.Last)
	a.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	a.mu.RLock()
	var ev *LogEvent
	for i := range a.events {
		if a.events[i].Title == "Трафик: новые внешние адреса" && a.events[i].ClientID == "c1" {
			e := a.events[i]
			ev = &e
		}
	}
	a.mu.RUnlock()
	if ev == nil || !strings.Contains(ev.Message, "203.0.113.50 (nginx.exe, входящий)") {
		t.Fatalf("входящий адрес не в журнале: %+v", ev)
	}
	if strings.Contains(ev.Message, "192.168.1.77") {
		t.Fatalf("локальный адрес не должен попасть: %q", ev.Message)
	}
}

// TestTrafficChart — «Журнал трафика» (вкладка «График трафика»): точки
// истории act:outmbps/act:rips по агентам КЛИЕНТА (чужие не учитываются,
// суммируются в общие корзины) + только записи журнала «Трафик: …» этого
// клиента за период, свежие сверху.
func TestTrafficChart(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.mu.Lock()
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "SRV-1", ClientID: "c1"}
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "SRV-2", ClientID: "c1"}
	a.agents["ag3"] = &AgentRec{ID: "ag3", Hostname: "SRV-OTHER", ClientID: "c2"}
	a.events = append(a.events,
		LogEvent{Time: now.Add(-time.Hour), Severity: "info", ClientID: "c1",
			Title: "Трафик: новые внешние адреса", Message: "SRV-1: 203.0.113.9 (sqlbak.exe)"},
		LogEvent{Time: now.Add(-time.Hour), Severity: "info", ClientID: "c2",
			Title: "Трафик: новые внешние адреса", Message: "чужой клиент"},
		LogEvent{Time: now.Add(-30 * 24 * time.Hour), Severity: "info", ClientID: "c1",
			Title: "Трафик: новые внешние адреса", Message: "старая запись"},
		LogEvent{Time: now.Add(-time.Hour), Severity: "critical", ClientID: "c1",
			Title: "Сбой: диск", Message: "не трафик"},
	)
	a.mu.Unlock()
	// история: по одной точке на каждого агента c1 в одной корзине + чужая
	at := now.Add(-time.Hour)
	for _, id := range []string{"ag1", "ag2"} {
		a.history.Add("agent:"+id+":act:outmbps", at, 10)
		a.history.Add("agent:"+id+":act:rips", at, 3)
	}
	a.history.Add("agent:ag3:act:outmbps", at, 99)

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/traffic/chart?client=c1&days=1", nil)
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("chart: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Days   int         `json:"days"`
		Points []trChartPt `json:"points"`
		Events []LogEvent  `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Days != 1 {
		t.Fatalf("days: %d", out.Days)
	}
	if len(out.Points) != 1 || out.Points[0].Mbps != 20 || out.Points[0].Rips != 6 {
		t.Fatalf("points: %+v", out.Points)
	}
	if len(out.Events) != 1 || !strings.Contains(out.Events[0].Message, "sqlbak") {
		t.Fatalf("events: %+v", out.Events)
	}
	// период «за неделю» принимается
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "/api/traffic/chart?client=c1&days=7", nil)
	r2.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w2, r2)
	if w2.Code != 200 {
		t.Fatalf("chart 7d: %d %s", w2.Code, w2.Body.String())
	}
	var out2 struct {
		Days int `json:"days"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &out2); err != nil {
		t.Fatal(err)
	}
	if out2.Days != 7 {
		t.Fatalf("days 7: %d", out2.Days)
	}
	// без клиента — 400
	w3 := httptest.NewRecorder()
	r3 := httptest.NewRequest("GET", "/api/traffic/chart", nil)
	r3.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w3, r3)
	if w3.Code != 400 {
		t.Fatalf("без клиента: %d", w3.Code)
	}
}
