package admin

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/agent"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// serveMain serves the agent port of a (test) main server on addr.
func serveMain(t *testing.T, a *App, addr string) *http.Server {
	t.Helper()
	cert, _, err := loadOrCreateCert(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	var ln net.Listener
	for i := 0; i < 50; i++ { // the port of the stopped server may still be busy
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: a.agentHandler(), ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}}))
	return srv
}

func TestFailoverScoreAndPlan(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Settings.RemoteAllow = true
	a.data.Settings.RemoteUsers = []RemoteUser{{ID: "u1", Name: "Иван", Role: "full"}, {ID: "u2", Name: "Пётр", Role: "full"}, {ID: "u3", Name: "Гость", Role: "view"}}
	hello := func(id string, hostsOK int) {
		a.foSrv.Peers[id] = &foPeer{UserID: id, Host: "PC-" + id, Addrs: []string{"10.0.0." + id[1:]}, Port: 8766, CanStandby: true, Listening: true,
			Hello: now, ReplicaAt: now, HostsOK: hostsOK, HostsTotal: 10}
	}
	hello("u1", 5)
	hello("u2", 10)
	hello("u3", 10)
	// agents: two reach u1, only one reaches u2
	for i, oks := range [][2]bool{{true, true}, {true, false}} {
		id := fmt.Sprintf("ag%d", i)
		a.agents[id] = &AgentRec{ID: id, LastSeen: now, Report: &report.Report{CandResults: []report.CandResult{
			{ID: "u1", OK: oks[0], URL: "https://10.0.0.1:8766", Ms: 20, At: now},
			{ID: "u2", OK: oks[1], URL: "https://10.0.0.2:8766", Ms: 5, At: now}}}}
	}
	a.mu.Lock()
	a.computePlanLocked(now)
	plan := append([]PlanEntry(nil), a.foSrv.plan...)
	var reply report.Reply
	a.failoverForAgentLocked(a.agents["ag1"], &reply)
	a.mu.Unlock()
	if len(plan) != 2 || plan[0].UserID != "u1" || plan[1].UserID != "u2" {
		t.Fatalf("plan: %+v", plan)
	}
	// u1: 70*1 + 30*0.5 = 85; u2: 70*0.5 + 30*1 = 65
	if plan[0].Score != 85 || plan[1].Score != 65 {
		t.Fatalf("scores: %v %v", plan[0].Score, plan[1].Score)
	}
	if p := a.foSrv.Peers["u3"]; p.Rank != 0 || !strings.Contains(p.Why, "просмотр") {
		t.Fatalf("view workstation must not be a candidate: %+v", p)
	}
	if !reply.FailoverSet || len(reply.Failover) != 2 || reply.Failover[0] != "https://10.0.0.1:8766" || len(reply.Candidates) != 3 {
		t.Fatalf("reply: %+v", reply)
	}
	// switched off on the server: agents forget the standby servers
	a.mu.Lock()
	a.data.Settings.FailoverOff = true
	reply = report.Reply{}
	a.failoverForAgentLocked(a.agents["ag1"], &reply)
	a.mu.Unlock()
	if !reply.FailoverSet || len(reply.Failover) != 0 {
		t.Fatalf("off: %+v", reply)
	}
}

func TestStandbyForbidden(t *testing.T) {
	a := &App{standby: &standbyInfo{}}
	for _, c := range []struct {
		p, m string
		deny bool
	}{{"settings", "POST", true}, {"clients", "POST", true}, {"clients/x", "DELETE", true}, {"clients/x/pause", "POST", false},
		{"ack", "POST", false}, {"incidents/1/comment", "POST", false}, {"state", "GET", false}, {"remote/users", "POST", true}} {
		if got := a.standbyForbidden(c.p, c.m) != ""; got != c.deny {
			t.Errorf("%s %s: deny=%v", c.m, c.p, got)
		}
	}
}

// TestFailoverEndToEnd: a workstation copies the data of the main server,
// takes over when it stops, receives an agent report with the certificate of
// the main server and hands the data back when the main server returns.
func TestFailoverEndToEnd(t *testing.T) {
	foAllowLoopback = true
	defer func() { foAllowLoopback = false }()
	main := newTestApp(t)
	standbyPort := freePort(t)
	token := "nm_" + newKey() + newKey()
	main.mu.Lock()
	s := &main.data.Settings
	s.RemoteAllow, s.AgentTLS, s.AgentPort = true, true, standbyPort
	s.RemoteUsers = []RemoteUser{{ID: "u1", Name: "Дежурный", Role: "full", TokenHash: hashToken(token)}}
	main.data.Clients = []*Client{{ID: "c1", Name: "Ромашка", AgentKey: "key-romashka-0123456789"}}
	main.incidents = append(main.incidents, &Incident{ID: "old", Key: "host:x:down", ClientID: "c1", Severity: "critical", Title: "Старый сбой", Start: time.Now().Add(-time.Hour)})
	main.mu.Unlock()
	_, fp, err := loadOrCreateCert(main.dir)
	if err != nil {
		t.Fatal(err)
	}
	mainAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	srv := serveMain(t, main, mainAddr)

	ws := newTestApp(t)
	ws.rc = newRemoteConn(&connInfo{base: &url.URL{Scheme: "https", Host: mainAddr}, token: token, fp: fp})
	ws.rcState.Role, ws.rcState.User = "full", "Дежурный"
	f := &foWorkstation{a: ws, dir: filepath.Join(ws.dir, "standby"), started: time.Now(), addrsFn: func() []string { return []string{"127.0.0.1"} }}
	os.MkdirAll(f.dir, 0700)
	ws.fo = f
	defer ws.stopFailoverWorkstation()

	f.probeMain()
	f.doHello()
	if f.helloErr != "" || f.hello == nil || f.hello.Key == "" {
		t.Fatalf("hello: %q %+v", f.helloErr, f.hello)
	}
	if err := f.fetchReplica(); err != nil {
		t.Fatal(err)
	}
	if f.srv == nil {
		t.Fatalf("listener: %s", f.listenErr)
	}
	f.doHello()
	if f.hello.Rank != 1 {
		t.Fatalf("rank %d (%s)", f.hello.Rank, f.hello.NotWhy)
	}
	// the agent checks the candidate with the pinned certificate of the server
	cfg := &agent.Config{Server: "https://" + mainAddr, Key: "key-romashka-0123456789", Fingerprint: fp}
	standbyURL := fmt.Sprintf("https://127.0.0.1:%d", standbyPort)
	rep := &report.Report{Hostname: "SRV-1C", AgentVersion: "1.0.8", CollectedAt: time.Now()}
	if _, err := cfg.SendTo(standbyURL, rep); err == nil {
		t.Fatal("a workstation that is not a standby must not accept reports")
	}

	// the main server stops
	srv.Close()
	f.probeMain()
	if f.mainOK {
		t.Fatal("main server must be down")
	}
	f.mu.Lock()
	f.mainDown = time.Now().Add(-2 * time.Minute)
	f.mu.Unlock()
	var next time.Time
	f.electStep(time.Now(), &next)
	if f.sb == nil {
		t.Fatalf("no takeover: %s", f.state)
	}
	// the workstation's own interface works through the standby
	var st struct {
		Clients []map[string]interface{} `json:"clients"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = ws.conn().do(ctx, "GET", "state", nil, &st)
	cancel()
	if err != nil || len(st.Clients) != 1 {
		t.Fatalf("state via standby: %v %d", err, len(st.Clients))
	}
	// settings are read-only on the standby
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	err = ws.conn().do(ctx, "POST", "settings", map[string]int{"agentPort": 1}, nil)
	cancel()
	if err == nil || !strings.Contains(err.Error(), "резервный сервер") {
		t.Fatalf("settings on standby: %v", err)
	}
	// the agent: the main server does not answer, the standby accepts
	reply, err := cfg.SendTo(standbyURL, rep)
	if err != nil || !reply.OK {
		t.Fatalf("report to standby: %v", err)
	}
	f.sb.mu.RLock()
	nAgents := len(f.sb.agents)
	resumed := f.sb.resumable["host:x:down"] != nil
	f.sb.mu.RUnlock()
	if nAgents != 1 || !resumed {
		t.Fatalf("standby agents %d, resumable incident %v", nAgents, resumed)
	}

	// the main server is back
	srv = serveMain(t, main, mainAddr)
	defer srv.Close()
	f.probeMain()
	f.probeMain()
	f.standbyStep(time.Now(), &next)
	if !f.sb.standby.Returning {
		t.Fatal("standby must start returning")
	}
	if reply, err = cfg.SendTo(standbyURL, rep); err != nil || !reply.GoPrimary {
		t.Fatalf("agents must be sent back: %v %+v", err, reply)
	}
	f.sb.mu.Lock()
	f.sb.standby.ReturnAt = time.Now().Add(-time.Second)
	f.sb.mu.Unlock()
	f.standbyStep(time.Now(), &next)
	if f.sb != nil {
		t.Fatalf("standby must stop: %s", f.state)
	}
	if ws.curRC.Load() != nil {
		t.Fatal("workstation must go back to the main server")
	}
	main.mu.RLock()
	defer main.mu.RUnlock()
	if main.agents == nil || len(main.agents) != 1 {
		t.Fatalf("main agents: %d", len(main.agents))
	}
	found := false
	for _, e := range main.events {
		if strings.Contains(e.Message, "резервный сервер «Дежурный»") {
			found = true
		}
	}
	if !found || main.foSrv.Last == nil || main.foSrv.Last.Agents != 1 {
		t.Fatalf("handback not merged: events=%v last=%+v", found, main.foSrv.Last)
	}
}
