package admin

// Тесты внешнего сканирования портов (portscan.go): классификация
// открыто/закрыто/фильтруется на настоящем слушателе 127.0.0.1, тревога и
// журнал после проверки, API и еженедельная автопроверка.

import (
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExtTargetClean(t *testing.T) {
	for in, want := range map[string]string{
		" 1.2.3.4 ": "1.2.3.4", "http://1.2.3.4:8080/": "1.2.3.4", "vpn.example.by.": "vpn.example.by",
		"1.2.3.4:443": "1.2.3.4", "srv-1.office": "srv-1.office",
	} {
		got, ok := extTargetClean(in)
		if got != want || !ok {
			t.Errorf("extTargetClean(%q) = %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "  ", "a b", strings.Repeat("x", 300), "1.2.3.4;rm"} {
		if _, ok := extTargetClean(bad); ok {
			t.Errorf("extTargetClean(%q) принят", bad)
		}
	}
	inside, vpn := extIPClass("192.168.1.1")
	if !inside || vpn {
		t.Error("192.168.1.1: not inside")
	}
	inside, vpn = extIPClass("26.10.20.30")
	if inside || !vpn {
		t.Error("26.10.20.30: not vpn")
	}
	inside, vpn = extIPClass("93.84.1.2")
	if inside || vpn {
		t.Error("93.84.1.2: public")
	}
	inside, _ = extIPClass("example.by")
	if inside {
		t.Error("hostname: not inside")
	}
}

func TestScanExtPorts(t *testing.T) {
	// два живых порта и один закрытый на 127.0.0.1
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no listener")
	}
	defer l1.Close()
	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no listener")
	}
	defer l2.Close()
	go func() {
		for {
			c, err := l1.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	p1 := l1.Addr().(*net.TCPAddr).Port
	p2 := l2.Addr().(*net.TCPAddr).Port
	ports := []extPortDef{
		{Port: p1, Name: "открытый", Danger: true},
		{Port: p2, Name: "тоже открыт", Danger: false},
		{Port: 64999, Name: "закрытый", Danger: true},
	}
	res := scanExtPorts("127.0.0.1", ports)
	if len(res.Ports) != 3 {
		t.Fatalf("ports: %d", len(res.Ports))
	}
	// отсортированы по номеру
	if res.Ports[0].Port > res.Ports[2].Port {
		t.Errorf("not sorted: %+v", res.Ports)
	}
	for _, p := range res.Ports {
		switch p.Port {
		case p1, p2:
			if !p.Open || p.Filtered {
				t.Errorf("port %d: open=%v filtered=%v", p.Port, p.Open, p.Filtered)
			}
		case 64999:
			if p.Open || p.Filtered {
				t.Errorf("closed port marked: %+v", p)
			}
		}
	}
	if !res.Inside || res.VPN {
		t.Errorf("127.0.0.1: inside=%v vpn=%v", res.Inside, res.VPN)
	}
	if res.DurationMS < 0 || res.At.IsZero() {
		t.Errorf("timing: %+v", res)
	}
	danger, other := res.openByDanger()
	if len(danger) != 1 || len(other) != 1 {
		t.Errorf("openByDanger: %d/%d", len(danger), len(other))
	}
	if s := extOpenSummary(danger); !strings.Contains(s, fmt.Sprint(p1)) || !strings.Contains(s, "открытый") {
		t.Errorf("summary: %q", s)
	}
}

func TestApplyExtScan(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	// открытый RDP: тревога + журнал
	res := &ExtScanResult{At: time.Now(), Target: "93.84.1.2", Source: "manual", DurationMS: 500,
		Ports: []ExtPortState{
			{Port: 3389, Name: "RDP", Open: true, Danger: true},
			{Port: 80, Name: "HTTP", Open: true},
			{Port: 445, Name: "SMB", Danger: true},
			{Port: 8291, Name: "Winbox (MikroTik)", Filtered: true, Danger: true},
		}}
	a.mu.Lock()
	a.applyExtScanLocked(a.findClient("c1"), res)
	alerts := 0
	var al *Alert
	for _, x := range a.alerts {
		if strings.HasPrefix(x.Key, "extports:") {
			alerts++
			al = x
		}
	}
	events := len(a.events)
	a.mu.Unlock()
	if alerts != 1 || al == nil || al.Severity != "warning" {
		t.Fatalf("alerts: %d", alerts)
	}
	if !strings.Contains(al.Title, "службы видны из интернета") || !strings.Contains(al.Message, "3389 (RDP)") {
		t.Errorf("alert: %q / %q", al.Title, al.Message)
	}
	if al.IncidentID == "" || a.findIncident(al.IncidentID) == nil {
		t.Error("no incident")
	}
	if events == 0 {
		t.Error("no journal entry")
	}
	// повторная ручная проверка: дубли нет, тревога та же
	a.mu.Lock()
	a.applyExtScanLocked(a.findClient("c1"), res)
	a.mu.Unlock()
	a.mu.Lock()
	alerts = 0
	for _, x := range a.alerts {
		if strings.HasPrefix(x.Key, "extports:") {
			alerts++
		}
	}
	a.mu.Unlock()
	if alerts != 1 {
		t.Errorf("dupes: %d", alerts)
	}
	// порты закрыли: тревога снята с уведомлением
	closed := &ExtScanResult{At: time.Now().Add(time.Minute), Target: "93.84.1.2", Source: "manual",
		Ports: []ExtPortState{{Port: 80, Name: "HTTP", Open: true}}}
	a.mu.Lock()
	a.applyExtScanLocked(a.findClient("c1"), closed)
	active := 0
	for _, x := range a.alerts {
		if x.Key == "extports:c1" && x.Active {
			active++
		}
	}
	a.mu.Unlock()
	if active != 0 {
		t.Error("alert not resolved")
	}
	// автопроверка без изменений не пишет в журнал
	auto := *closed
	auto.Source = "auto"
	auto.At = closed.At.Add(time.Minute)
	a.mu.Lock()
	before := len(a.events)
	a.applyExtScanLocked(a.findClient("c1"), &auto)
	a.mu.Unlock()
	a.mu.Lock()
	after := len(a.events)
	a.mu.Unlock()
	if before != after {
		t.Errorf("auto scan without changes logged: %d → %d", before, after)
	}
	// изменилось — журнал обновился
	changed := &ExtScanResult{At: time.Now().Add(2 * time.Minute), Target: "93.84.1.2", Source: "auto",
		Ports: []ExtPortState{{Port: 3389, Name: "RDP", Open: true, Danger: true}}}
	a.mu.Lock()
	a.applyExtScanLocked(a.findClient("c1"), changed)
	a.mu.Unlock()
	a.mu.RLock()
	found := false
	for _, e := range a.events {
		if strings.Contains(e.Title, "Автопроверка внешних портов") {
			found = true
		}
	}
	n := len(a.extScans)
	a.mu.RUnlock()
	if !found {
		t.Error("auto scan change not logged")
	}
	if n != 1 {
		t.Errorf("stored scans: %d", n)
	}
}

func TestPortScanAPI(t *testing.T) {
	a := newTestApp(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no listener")
	}
	defer l.Close()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	a.data.Clients = []*Client{
		{ID: "c1", Name: "Альфа", ExternalIP: "127.0.0.1"},
		{ID: "c2", Name: "Бета"},
		{ID: "c3", Name: "Гамма", ExternalIP: "не адрес!"},
	}
	// GET без проверки — null
	w := httptest.NewRecorder()
	a.apiPortScan(w, httptest.NewRequest("GET", "/api/portscan?client=c1", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"scan":null`) {
		t.Errorf("get empty: %d %s", w.Code, w.Body.String())
	}
	// POST: неизвестный клиент, нет IP, плохой IP
	w = httptest.NewRecorder()
	a.apiPortScan(w, httptest.NewRequest("POST", "/api/portscan", strings.NewReader(`{"id":"nope"}`)))
	if w.Code != 404 {
		t.Errorf("unknown client: %d", w.Code)
	}
	w = httptest.NewRecorder()
	a.apiPortScan(w, httptest.NewRequest("POST", "/api/portscan", strings.NewReader(`{"id":"c2"}`)))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Внешний IP") {
		t.Errorf("no external ip: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.apiPortScan(w, httptest.NewRequest("POST", "/api/portscan", strings.NewReader(`{"id":"c3"}`)))
	if w.Code != 400 {
		t.Errorf("bad ip: %d", w.Code)
	}
	// успешная проверка: результат сохранён и отдан GET-ом
	w = httptest.NewRecorder()
	a.apiPortScan(w, httptest.NewRequest("POST", "/api/portscan", strings.NewReader(`{"id":"c1"}`)))
	if w.Code != 200 {
		t.Fatalf("scan: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"inside":true`) || !strings.Contains(body, `"port":3389`) || strings.Count(body, `"port":`) != len(extPortList) {
		t.Errorf("scan body: ports=%d inside=%v", strings.Count(body, `"port":`), strings.Contains(body, `"inside":true`))
	}
	_ = port
	w = httptest.NewRecorder()
	a.apiPortScan(w, httptest.NewRequest("GET", "/api/portscan?client=c1", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"source":"manual"`) {
		t.Errorf("get after scan: %d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	stored := a.extScans["c1"] != nil
	a.mu.RUnlock()
	if !stored {
		t.Error("not stored")
	}
	// метод не поддержан
	w = httptest.NewRecorder()
	a.apiPortScan(w, httptest.NewRequest("DELETE", "/api/portscan", nil))
	if w.Code != 405 {
		t.Errorf("delete: %d", w.Code)
	}
}

func TestExtPortsAutoCheck(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no listener")
	}
	defer l.Close()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	a.data.Clients = []*Client{
		{ID: "c1", Name: "Альфа", ExternalIP: "127.0.0.1"},
		{ID: "c2", Name: "Бета", ExternalIP: "127.0.0.1", Paused: true},
		{ID: "c3", Name: "Гамма"},
	}
	// первая автопроверка: свежих результатов нет, c2 на паузе — сканируется c1
	a.mu.Lock()
	a.extTick = now.Add(-2 * time.Hour)
	a.mu.Unlock()
	a.extPortsCheck(now)
	a.mu.RLock()
	has1, has2 := a.extScans["c1"] != nil, a.extScans["c2"] != nil
	tick1 := a.extTick
	a.mu.RUnlock()
	if !has1 {
		t.Error("c1 not scanned")
	}
	if has2 {
		t.Error("paused client scanned")
	}
	// час не прошёл — ничего не делается
	a.extPortsCheck(now.Add(time.Minute))
	a.mu.RLock()
	same := a.extScans["c1"] != nil && a.extTick.Equal(tick1)
	a.mu.RUnlock()
	if !same {
		t.Error("scanned again within an hour")
	}
	// час прошёл: у c1 свежий результат, c2 на паузе, c3 без IP — клиентов нет
	a.mu.Lock()
	a.extTick = now.Add(-2 * time.Hour)
	a.mu.Unlock()
	a.extPortsCheck(now)
	a.mu.RLock()
	at1 := a.extScans["c1"].At
	a.mu.RUnlock()
	if time.Since(at1) > time.Minute {
		t.Error("c1 rescanned although fresh")
	}
	// результат устарел (7 дней) — перепроверка
	a.mu.Lock()
	old := a.extScans["c1"]
	old.At = now.Add(-8 * 24 * time.Hour)
	a.extTick = now.Add(-2 * time.Hour)
	a.mu.Unlock()
	a.extPortsCheck(now)
	a.mu.RLock()
	at2 := a.extScans["c1"].At
	a.mu.RUnlock()
	if time.Since(at2) > time.Minute {
		t.Error("stale scan not refreshed")
	}
}
