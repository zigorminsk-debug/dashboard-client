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
// с адресами, классификацией (внешний / локальный / пир NetMonitor).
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
	// пир NetMonitor (другой клиент) с адресом 192.168.1.10 — бэкап server↔server
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "SRV-PEER", ClientID: "c2", LastSeen: now,
		Report: &report.Report{IPs: []string{"192.168.1.10"}}}
	a.mu.Unlock()

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/traffic/c1", nil)
	r.Header.Set("X-NetMonitor", "1")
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
	r2.Header.Set("X-NetMonitor", "1")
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
	r.Header.Set("X-NetMonitor", "1")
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
	r2.Header.Set("X-NetMonitor", "1")
	a.apiRouter(w2, r2)
	var empty trOut
	if err := json.Unmarshal(w2.Body.Bytes(), &empty); err != nil || empty.AgentID != "" || len(empty.Hosts) != 0 {
		t.Fatalf("неизвестный клиент: %d %s", w2.Code, w2.Body.String())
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
	r.Header.Set("X-NetMonitor", "1")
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
