package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Tests never talk to the real Telegram: a local fake answers instead (set
// before any test starts, so no goroutine reads tgAPI while it changes).
func init() {
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]interface{}
		json.NewDecoder(r.Body).Decode(&m)
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			tgSentMu.Lock()
			tgSent = append(tgSent, tgSentMsg{Chat: fmt.Sprint(m["chat_id"]), Text: fmt.Sprint(m["text"]), Silent: m["disable_notification"] == true})
			tgSentMu.Unlock()
		}
		w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	tgAPI = tg.URL
}

// tgSent records the messages sent to the fake Telegram (oncall_test.go).
type tgSentMsg struct {
	Chat, Text string
	Silent     bool
}

var (
	tgSentMu sync.Mutex
	tgSent   []tgSentMsg
)

// tgTake waits briefly for the sending goroutines and returns the messages.
func tgTake(wait time.Duration) []tgSentMsg {
	time.Sleep(wait)
	tgSentMu.Lock()
	defer tgSentMu.Unlock()
	out := tgSent
	tgSent = nil
	return out
}

// fakeNet simulates the network: which addresses answer ping, which ports
// are open/refused, the traceroute path and DNS.
type fakeNet struct {
	internet bool
	alive    map[string]bool   // ping answers
	ports    map[int]string    // "ok" | "refused" | "" (timeout)
	path     []string          // traceroute hops ("" = silent); the target is appended when alive
	dns      map[string]string // name -> IP ("" = NXDOMAIN)
}

func (f *fakeNet) runner() diagRunner {
	return diagRunner{
		internet: func() bool { return f.internet },
		gateway:  func() (net.IP, error) { return net.ParseIP("192.168.0.1"), nil },
		ping: func(ip, src net.IP, timeout time.Duration) (time.Duration, error) {
			if f.alive[ip.String()] || ip.String() == "192.168.0.1" {
				return 5 * time.Millisecond, nil
			}
			return 0, errors.New("нет ответа")
		},
		pingTTL: func(dst, src net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
			path := append([]string(nil), f.path...)
			if f.alive[dst.String()] {
				path = append(path, dst.String())
			}
			if ttl > len(path) || path[ttl-1] == "" {
				return nil, 0, false, errors.New("нет ответа")
			}
			ip := net.ParseIP(path[ttl-1])
			return ip, time.Duration(ttl) * time.Millisecond, ip.Equal(dst), nil
		},
		lookup: func(ctx context.Context, server, host string) ([]string, error) {
			ip, ok := f.dns[host]
			if !ok || ip == "" {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return []string{ip}, nil
		},
		tcp: func(ctx context.Context, ip string, port int, src net.IP, timeout time.Duration) CheckResult {
			switch f.ports[port] {
			case "ok":
				return CheckResult{Name: "tcp", OK: true, Ms: 3}
			case "refused":
				return CheckResult{Name: "tcp", Error: "соединение отклонено"}
			}
			return CheckResult{Name: "tcp", Error: "превышено время ожидания"}
		},
		http: func(ctx context.Context, u, ip string, src net.IP, timeout time.Duration) CheckResult {
			return CheckResult{Name: "http", Error: "нет ответа"}
		},
		rdns:   func(ctx context.Context, ip string) string { return "" },
		routes: hostRoutes,
	}
}

func baseSnap() diagSnapshot {
	return diagSnapshot{
		client: Client{ID: "c1", Name: "АПМ", ISP: "A1", ISPPhone: "+375 17 000", Contacts: []Contact{{Name: "Сергей", Phone: "+375 29 1"}}},
		host:   Host{ID: "h1", Name: "Mikrotik", Kind: "router", Conn: "direct", Address: "93.84.120.201", Ping: true, Enabled: true},
		since:  time.Now().Add(-time.Minute),
		s:      defaultSettings(),
	}
}

func stepStatus(d Diag, prefix string) string {
	for _, s := range d.Steps {
		if strings.HasPrefix(s.Name, prefix) {
			return s.Status
		}
	}
	return "-"
}

func TestDiagVerdicts(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		net  fakeNet
		mod  func(*diagSnapshot)
		want string
	}{
		{"own internet down", fakeNet{internet: false}, nil, "на вашей стороне"},
		{"office alive, router silent", fakeNet{internet: true, path: []string{"192.168.0.1", "10.0.0.1", ""}},
			func(s *diagSnapshot) { s.agents = []diagAgent{{Name: "SRV1", LastSeen: now, Online: true}} }, "агент на связи"},
		{"whole office lost", fakeNet{internet: true, path: []string{"192.168.0.1", "10.0.0.1"}},
			func(s *diagSnapshot) { s.agents = []diagAgent{{Name: "SRV1", LastSeen: now.Add(-2 * time.Minute)}} }, "Пропала связь со всем офисом"},
		{"provider outage", fakeNet{internet: true, path: []string{"192.168.0.1"}},
			func(s *diagSnapshot) { s.others = []diagOther{{Client: "СМ", ISP: "a1"}} }, "сбой у провайдера «A1»"},
		{"many clients", fakeNet{internet: true, path: []string{"192.168.0.1"}},
			func(s *diagSnapshot) { s.others = []diagOther{{Client: "СМ"}, {Client: "csl"}} }, "Одновременно недоступны 3 клиентов"},
		{"service refused", fakeNet{internet: true, alive: map[string]bool{"93.84.120.201": true}, ports: map[int]string{3389: "refused"}},
			func(s *diagSnapshot) { s.host.TCPPorts = "3389" }, "служба не принимает подключения: tcp/3389 (RDP)"},
		{"icmp blocked", fakeNet{internet: true, ports: map[int]string{8291: "ok"}},
			func(s *diagSnapshot) { s.host.TCPPorts = "8291" }, "не отвечает только ping"},
		{"provider edge reached", fakeNet{internet: true, path: []string{"192.168.0.1", "10.0.0.1", "93.84.120.1", "", ""}}, nil, "оборудования провайдера рядом с узлом (93.84.120.1)"},
		{"dns", fakeNet{internet: true, dns: map[string]string{}},
			func(s *diagSnapshot) { s.host.Address = "office.example.by" }, "не находится в DNS"},
		{"recovered", fakeNet{internet: true, alive: map[string]bool{"93.84.120.201": true}}, nil, "Сейчас узел отвечает"},
		{"agent device", fakeNet{internet: true},
			func(s *diagSnapshot) {
				s.host.Conn, s.host.Address = "agent", "192.168.1.50"
				s.agents = []diagAgent{{Name: "SRV1", LastSeen: now, Online: true}}
			}, "не отвечает в локальной сети"},
	}
	for _, c := range cases {
		snap := baseSnap()
		if c.mod != nil {
			c.mod(&snap)
		}
		n := c.net
		d := diagnose(n.runner(), snap)
		if !strings.Contains(d.Verdict, c.want) {
			t.Errorf("%s: verdict %q, want %q\nsteps: %+v", c.name, d.Verdict, c.want, d.Steps)
		}
	}
}

func TestDiagSteps(t *testing.T) {
	n := fakeNet{internet: true, path: []string{"192.168.0.1", "", "10.0.0.1", "", "", "", "", "", "", "", "", ""}, dns: map[string]string{"office.example.by": "93.84.120.201"}}
	snap := baseSnap()
	snap.host.Address = "office.example.by"
	snap.agents = []diagAgent{{Name: "SRV1", LastSeen: time.Now(), Online: true}}
	d := diagnose(n.runner(), snap)
	if d.Target != "93.84.120.201" {
		t.Fatalf("target %q", d.Target)
	}
	for prefix, want := range map[string]string{"Интернет": "ok", "Шлюз": "ok", "DNS": "ok", "Ping": "fail", "Маршрут": "fail", "Агент": "ok"} {
		if got := stepStatus(d, prefix); got != want {
			t.Errorf("step %s = %s, want %s (%+v)", prefix, got, want, d.Steps)
		}
	}
	// silent tail is cut to two hops, the last answering hop is 3
	if len(d.Hops) != 5 || d.Hops[2].Addr != "10.0.0.1" || d.Hops[4].Addr != "" {
		t.Fatalf("hops: %+v", d.Hops)
	}
	txt := diagTelegramText("АПМ: Mikrotik не отвечает", &d)
	if !strings.Contains(txt, "Вывод:") || !strings.Contains(txt, "192.168.0.1 → * → 10.0.0.1") {
		t.Fatalf("telegram text: %s", txt)
	}
}

func TestTracerouteReachesTarget(t *testing.T) {
	n := fakeNet{internet: true, alive: map[string]bool{"8.8.8.8": true}, path: []string{"192.168.0.1", "10.0.0.1", "", "100.64.0.1", "72.14.1.1", "72.14.1.2", "72.14.1.3"}}
	hops := traceroute(context.Background(), n.runner(), net.ParseIP("8.8.8.8"), nil)
	if len(hops) != 8 || !hops[7].Dest || hops[7].Addr != "8.8.8.8" {
		t.Fatalf("hops: %+v", hops)
	}
}

// The alert gets the diagnostics automatically, once per outage.
func TestAutoDiagAttachedToAlert(t *testing.T) {
	a := newTestApp(t)
	n := &fakeNet{internet: true, path: []string{"192.168.0.1"}}
	r := n.runner()
	a.diagNetFn = &r
	c := &Client{ID: "c1", Name: "АПМ", Hosts: []*Host{{ID: "h1", Name: "Mikrotik", Kind: "router", Address: "93.84.120.201", Ping: true, Enabled: true, FailThreshold: 1}}}
	a.data.Clients = []*Client{c}
	a.status["h1"] = &HostStatus{State: "up", Since: time.Now()}
	s := a.data.Settings
	a.mu.Lock()
	a.applyCheckLocked(c, *c.Hosts[0], checkResult{err: "ping: нет ответа"}, s, time.Now(), true, true)
	a.mu.Unlock()
	var al *Alert
	for i := 0; i < 100; i++ {
		time.Sleep(50 * time.Millisecond)
		a.mu.RLock()
		for _, x := range a.alerts {
			if x.Key == "host:h1" && x.Diag != nil {
				al = x
			}
		}
		a.mu.RUnlock()
		if al != nil {
			break
		}
	}
	if al == nil {
		t.Fatal("diagnostics not attached to the alert")
	}
	if !strings.Contains(al.Diag.Verdict, "не отвечает") {
		t.Fatalf("verdict: %q", al.Diag.Verdict)
	}
	a.mu.Lock()
	in := a.findIncident(al.IncidentID)
	started := a.diags["h1"].Started
	// the next failed check of the same outage does not start it again
	a.applyCheckLocked(c, *c.Hosts[0], checkResult{err: "ping: нет ответа"}, s, time.Now(), true, true)
	again := a.diags["h1"].Started
	a.mu.Unlock()
	if in == nil || in.Diagnosis == "" {
		t.Fatal("incident has no diagnosis")
	}
	if !again.Equal(started) {
		t.Fatal("diagnostics restarted during the same outage")
	}
	// manual run works any time
	if d, err := a.DiagNow("h1"); err != nil || d == nil || !d.Running {
		t.Fatalf("DiagNow: %+v %v", d, err)
	}
}

func TestTakeAlert(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "АПМ"}
	a.data.Clients = []*Client{c}
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "host:x", ClientID: "c1", Severity: "critical", Title: "АПМ: x не отвечает"})
	id := a.alerts[0].ID
	a.mu.Unlock()
	if !a.TakeAlert(id, "Иван", "ui") {
		t.Fatal("take failed")
	}
	al := a.alerts[0]
	if al.TakenBy != "Иван" || !al.Acked || len(al.Comments) != 1 {
		t.Fatalf("alert: %+v", al)
	}
	if in := a.findIncident(al.IncidentID); in == nil || in.TakenBy != "Иван" || in.AckedAt == nil {
		t.Fatalf("incident: %+v", in)
	}
	if a.TakeAlert("nope", "Иван", "ui") {
		t.Fatal("unknown alert taken")
	}
}

// ---------------------------------------------------------------- watchdog

func TestWatchersAssigned(t *testing.T) {
	a := newTestApp(t)
	s := &a.data.Settings
	s.TelegramEnabled, s.TelegramToken, s.TelegramChat, s.WatchAgents = true, "123:abc", "42", true
	a.data.Clients = []*Client{{ID: "c1", Name: "АПМ", AgentKey: "k1"}, {ID: "c2", Name: "СМ", AgentKey: "k2"}}
	rep := func(host string, capable bool) *report.Report {
		r := sampleReport()
		r.Hostname, r.WatchCapable = host, capable
		return r
	}
	r1, _ := a.handleReport("k1", "1.1.1.1", rep("SRV1", true))
	time.Sleep(5 * time.Millisecond)
	a.handleReport("k1", "1.1.1.2", rep("SRV2", true))
	a.handleReport("k2", "1.1.1.3", rep("OLD", false)) // old agent: never a watcher
	time.Sleep(5 * time.Millisecond)
	a.handleReport("k2", "1.1.1.4", rep("SM1", true))
	r1, _ = a.handleReport("k1", "1.1.1.1", rep("SRV1", true))
	r2, _ := a.handleReport("k1", "1.1.1.2", rep("SRV2", true))
	r4, _ := a.handleReport("k2", "1.1.1.4", rep("SM1", true))
	if !r1.WatchSet || r1.Watch == nil || r1.Watch.Role != 0 || r1.Watch.Token != "123:abc" || r1.Watch.AfterMin != 10 {
		t.Fatalf("SRV1: %+v", r1.Watch)
	}
	// the second watcher is from another client
	if r4.Watch == nil || r4.Watch.Role != 1 {
		t.Fatalf("SM1: %+v", r4.Watch)
	}
	if !r2.WatchSet || r2.Watch != nil {
		t.Fatalf("SRV2 must not watch: %+v", r2.Watch)
	}
	// without TLS the token is never sent
	a.mu.Lock()
	s.AgentTLS = false
	a.mu.Unlock()
	r1, _ = a.handleReport("k1", "1.1.1.1", rep("SRV1", true))
	if r1.Watch != nil {
		t.Fatal("token sent without TLS")
	}
	a.mu.Lock()
	s.AgentTLS = true
	a.mu.Unlock()
	rec := httptest.NewRecorder()
	a.apiWatch(rec)
	if !strings.Contains(rec.Body.String(), `"ready":true`) || !strings.Contains(rec.Body.String(), "SM1") {
		t.Fatalf("api: %s", rec.Body.String())
	}
}

func TestDowntimeReported(t *testing.T) {
	a := newTestApp(t)
	old := time.Now().Add(-3 * time.Hour)
	b := []byte(`{"time":"` + old.Format(time.RFC3339) + `","clean":false}`)
	if err := os.WriteFile(a.alivePath(), b, 0600); err != nil {
		t.Fatal(err)
	}
	a.checkDowntime(time.Now())
	found := false
	for _, e := range a.events {
		if e.Title == "Zentrix CSL снова работает" && strings.Contains(e.Message, "3 ч") && strings.Contains(e.Message, "аварийно") {
			found = true
		}
	}
	if !found {
		t.Fatalf("downtime not logged: %+v", a.events)
	}
	// sleep detection by the wall clock
	n := len(a.events)
	a.aliveTick(time.Now().Add(-20*time.Minute), time.Now())
	if len(a.events) != n+1 || !strings.Contains(a.events[n].Message, "спящем") {
		t.Fatalf("sleep not detected: %+v", a.events[n:])
	}
	a.aliveTick(time.Now().Add(-time.Minute), time.Now())
	if len(a.events) != n+1 {
		t.Fatal("normal tick logged as downtime")
	}
}
