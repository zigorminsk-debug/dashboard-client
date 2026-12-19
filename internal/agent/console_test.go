package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestInjectCommands(t *testing.T) {
	in := []byte(`{"ok":true,"client":"Техноград","future":{"x":[1,2]},"commands":[{"id":"nm1","action":"refresh"}]}`)
	out, ok := injectCommands(in, []report.Command{{ID: "local-1", Action: "flush-dns"}})
	if !ok {
		t.Fatal("not injected")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["future"]) != `{"x":[1,2]}` || string(m["client"]) != `"Техноград"` {
		t.Fatalf("other fields changed: %s", out)
	}
	var rep report.Reply
	json.Unmarshal(out, &rep)
	if len(rep.Commands) != 2 || rep.Commands[0].ID != "nm1" || rep.Commands[1].ID != "local-1" || rep.Commands[1].Action != "flush-dns" {
		t.Fatalf("commands: %+v", rep.Commands)
	}
	// no commands yet, or "commands": null
	for _, s := range []string{`{"ok":true}`, `{"commands":null}`} {
		out, ok := injectCommands([]byte(s), []report.Command{{ID: "local-2", Action: "refresh"}})
		if !ok || !strings.Contains(string(out), `"local-2"`) {
			t.Fatalf("%s → %s %v", s, out, ok)
		}
	}
	// not a reply of Zentrix CSL: untouched
	for _, s := range []string{`[]`, `oops`, `{"commands":"x"}`} {
		if out, ok := injectCommands([]byte(s), []report.Command{{ID: "local-3"}}); ok || string(out) != s {
			t.Fatalf("%s: %s %v", s, out, ok)
		}
	}
}

func queueConsoleCmd(t *testing.T, c consoleCmd) {
	t.Helper()
	b, _ := json.Marshal(c)
	if err := os.WriteFile(filepath.Join(Dir(), consoleCmdPrefix+c.ID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func gzipJSON(t *testing.T, v interface{}) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	json.NewEncoder(zw).Encode(v)
	zw.Close()
	return buf.Bytes()
}

// The console queues a command for an agent of the network; the main agent
// adds it to Zentrix CSL's reply to that agent only and takes the result from
// the agent's next report.
func TestRelayConsoleCommands(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	nm := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Write([]byte(`{"ok":true,"client":"Техноград","newField":7,"commands":[{"id":"nm1","action":"refresh"}]}`))
	}))
	defer nm.Close()
	sum := sha256.Sum256(nm.Certificate().Raw)
	rl := newRelay("main-mid")
	rl.setConfig(&Config{Server: nm.URL, Key: "client-key", Fingerprint: hex.EncodeToString(sum[:]), dryRun: true})
	port := freePort(t)
	rl.apply(port)
	defer rl.apply(0)
	st := rl.state()
	cl := pinnedClient(st.Fingerprint)
	base := "https://127.0.0.1:" + strconv.Itoa(port)

	now := time.Now().UTC()
	queueConsoleCmd(t, consoleCmd{ID: "00000000000000a1", IP: "127.0.0.1", Action: "flush-dns", At: now, User: "CORP\\admin"})
	queueConsoleCmd(t, consoleCmd{ID: "00000000000000b2", IP: "192.168.1.50", Action: "refresh", At: now})
	queueConsoleCmd(t, consoleCmd{ID: "00000000000000c3", IP: "127.0.0.1", Action: "reboot", At: now.Add(-time.Hour)}) // expired

	post := func(body []byte) (int, report.Reply, string) {
		req, _ := http.NewRequest("POST", base+"/api/v1/report", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer client-key")
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var rep report.Reply
		json.Unmarshal(b, &rep)
		return resp.StatusCode, rep, string(b)
	}
	rep1 := report.Report{Hostname: "BUH-PC", AgentVersion: "1.0.43", OS: "Windows 10 Pro", CPU: 12, MemPct: 55, CommandsEnabled: true,
		Disks: []report.Disk{{Mount: "C:", FreePct: 40}, {Mount: "D:", FreePct: 7}}, StoppedSvcs: []report.Service{{Name: "Spooler"}}}
	code, rep, raw := post(gzipJSON(t, rep1))
	if code != 200 || len(rep.Commands) != 2 || rep.Commands[1].ID != "local-00000000000000a1" || rep.Commands[1].Action != "flush-dns" || !strings.Contains(raw, `"newField":7`) {
		t.Fatalf("reply: %d %s", code, raw)
	}
	if _, err := os.Stat(filepath.Join(Dir(), consoleCmdPrefix+"00000000000000a1.json")); !os.IsNotExist(err) {
		t.Fatal("the delivered command is still queued")
	}
	if _, err := os.Stat(filepath.Join(Dir(), consoleCmdPrefix+"00000000000000b2.json")); err != nil {
		t.Fatal("the command of another agent was taken")
	}
	if _, err := os.Stat(filepath.Join(Dir(), consoleCmdPrefix+"00000000000000c3.json")); !os.IsNotExist(err) {
		t.Fatal("an expired command was kept")
	}
	// the next report: the command is not sent again, its result is taken
	rep1.CommandResults = []report.CommandResult{{ID: "local-00000000000000a1", Action: "flush-dns", OK: true, Output: "Кэш DNS очищен"}}
	code, rep, _ = post(gzipJSON(t, rep1))
	if code != 200 || len(rep.Commands) != 1 {
		t.Fatalf("second reply: %d %+v", code, rep.Commands)
	}
	cs := rl.consoleState(newInstaller())
	byID := map[string]ConsoleCmdState{}
	for _, c := range cs.Commands {
		byID[c.ID] = c
	}
	if c := byID["00000000000000a1"]; c.Stage != "done" || !c.OK || c.Output != "Кэш DNS очищен" || c.Host != "BUH-PC" || c.User != "CORP\\admin" {
		t.Fatalf("done: %+v", c)
	}
	if c := byID["00000000000000c3"]; c.Stage != "expired" {
		t.Fatalf("expired: %+v", c)
	}
	if c := byID["00000000000000b2"]; c.Stage != "queued" {
		t.Fatalf("queued: %+v", c)
	}
	if len(cs.Peers) != 1 {
		t.Fatalf("peers: %+v", cs.Peers)
	}
	p := cs.Peers[0]
	if p.Host != "BUH-PC" || p.Version != "1.0.43" || p.MinFreeDisk != "D:" || p.MinFreePct != 7 || p.Stopped != 1 || !p.CommandsEnabled || p.Reports != 2 || p.Errors == nil {
		t.Fatalf("peer: %+v", p)
	}
	// Zentrix CSL sees the name and version too (RelayState)
	if s := rl.state(); s.Peers[0].Host != "BUH-PC" || s.Peers[0].Version != "1.0.43" {
		t.Fatalf("relay state: %+v", s.Peers)
	}
	// a partial report keeps the last full data
	code, _, _ = post(gzipJSON(t, report.Report{Hostname: "BUH-PC", AgentVersion: "1.0.44", Partial: true}))
	if p := rl.consoleState(nil).Peers[0]; code != 200 || p.Version != "1.0.44" || p.OS != "Windows 10 Pro" || p.MinFreeDisk != "D:" {
		t.Fatalf("partial: %+v", p)
	}
}

func TestPendingConsoleEvents(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	c := newConsole("")
	c.user = "CORP\\admin"
	c.event("служба агента перезапущена")
	time.Sleep(2 * time.Millisecond)
	c.event("команда агенту 192.168.1.5: обновить данные")
	os.WriteFile(filepath.Join(Dir(), consoleEvPrefix+"bad.json"), []byte("{"), 0o600)
	old, _ := json.Marshal(report.ConsoleEvent{ID: "00000000000000ff", At: time.Now().Add(-40 * 24 * time.Hour), Text: "old"})
	os.WriteFile(filepath.Join(Dir(), consoleEvPrefix+"0-old.json"), old, 0o600)
	evs, files := pendingConsoleEvents(time.Now())
	if len(evs) != 2 || len(files) != 2 || evs[0].Text != "служба агента перезапущена" || evs[1].User != "CORP\\admin" {
		t.Fatalf("events: %+v", evs)
	}
	if left, _ := filepath.Glob(filepath.Join(Dir(), consoleEvPrefix+"*")); len(left) != 2 {
		t.Fatalf("damaged and old events not removed: %v", left)
	}
}

type svcStub struct {
	state   string
	actions []string
}

func stubConsole(t *testing.T) (*console, *svcStub, func(method, path, body string, hdr map[string]string) (int, string, *http.Response)) {
	t.Helper()
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	s := &svcStub{state: "running"}
	saved := consoleSvc
	consoleSvc.state = func(string) string { return s.state }
	consoleSvc.start = func(string) error { s.actions = append(s.actions, "start"); s.state = "running"; return nil }
	consoleSvc.stop = func(string) error { s.actions = append(s.actions, "stop"); s.state = "stopped"; return nil }
	t.Cleanup(func() { consoleSvc = saved })
	c := newConsole("127.0.0.1:5555")
	do := func(method, path, body string, hdr map[string]string) (int, string, *http.Response) {
		req := httptest.NewRequest(method, "http://127.0.0.1:5555"+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, req)
		return w.Code, w.Body.String(), w.Result()
	}
	return c, s, do
}

func TestConsoleAccess(t *testing.T) {
	c, _, do := stubConsole(t)
	auth := map[string]string{"Cookie": consoleCookie + "=" + c.token}
	post := map[string]string{"Cookie": consoleCookie + "=" + c.token, consoleHeader: "1", "Content-Type": "application/json"}
	if code, _, _ := do("GET", "/api/state", "", nil); code != 403 {
		t.Fatalf("no cookie: %d", code)
	}
	if code, _, _ := do("GET", "/?t=wrong", "", nil); code != 403 {
		t.Fatalf("wrong token: %d", code)
	}
	code, _, resp := do("GET", "/?t="+c.token, "", nil)
	ck := resp.Cookies()
	if code != 303 || len(ck) != 1 || ck[0].Value != c.token || !ck[0].HttpOnly || ck[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("token exchange: %d %+v", code, ck)
	}
	if code, body, _ := do("GET", "/", "", auth); code != 200 || !strings.Contains(body, "локальная консоль") {
		t.Fatalf("page: %d", code)
	}
	// DNS rebinding: another Host
	req := httptest.NewRequest("GET", "http://evil.example:5555/api/state", nil)
	req.Header.Set("Cookie", consoleCookie+"="+c.token)
	w := httptest.NewRecorder()
	c.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("foreign host: %d", w.Code)
	}
	// a change without the console header (a form of another site) or from another origin
	if code, _, _ := do("POST", "/api/service", `{"action":"stop"}`, auth); code != 403 {
		t.Fatalf("no header: %d", code)
	}
	h := map[string]string{"Origin": "http://evil.example"}
	for k, v := range post {
		h[k] = v
	}
	if code, _, _ := do("POST", "/api/service", `{"action":"stop"}`, h); code != 403 {
		t.Fatalf("foreign origin: %d", code)
	}
	if code, body, _ := do("GET", "/api/state", "", auth); code != 200 || !strings.Contains(body, `"problems"`) {
		t.Fatalf("state: %d %s", code, body)
	}
}

func TestConsoleActions(t *testing.T) {
	c, svc, do := stubConsole(t)
	c.user = "CORP\\admin"
	post := map[string]string{"Cookie": consoleCookie + "=" + c.token, consoleHeader: "1", "Content-Type": "application/json"}
	(&Config{Server: "https://10.0.0.1:8766", Key: "old-key-123", Fingerprint: strings.Repeat("ab", 32), Interval: 60, AllowCommands: true}).Save()

	if code, body, _ := do("POST", "/api/config", `{"server":"https://bad host"}`, post); code != 400 {
		t.Fatalf("bad server: %d %s", code, body)
	}
	if code, _, _ := do("POST", "/api/config", `{"server":"10.0.0.2","fingerprint":"xyz"}`, post); code != 400 {
		t.Fatalf("bad fp: %d", code)
	}
	// a new address with the old fingerprint left in the form: trusted on the first connection
	code, body, _ := do("POST", "/api/config", `{"server":"26.1.2.3","fingerprint":"`+strings.Repeat("ab", 32)+`","name":"SRV-1C","restart":true}`, post)
	if code != 200 || !strings.Contains(body, "перезапущена") {
		t.Fatalf("save: %d %s", code, body)
	}
	cfg, _ := LoadConfig()
	if cfg.Server != "https://26.1.2.3:8766" || cfg.Fingerprint != "" || cfg.Key != "old-key-123" || cfg.Name != "SRV-1C" || !cfg.AllowCommands {
		t.Fatalf("config: %+v", cfg)
	}
	if strings.Join(svc.actions, ",") != "stop,start" {
		t.Fatalf("service: %v", svc.actions)
	}
	evs, _ := pendingConsoleEvents(time.Now())
	if len(evs) != 1 || !strings.Contains(evs[0].Text, "https://26.1.2.3:8766") || evs[0].User != "CORP\\admin" || strings.Contains(evs[0].Text, "old-key") {
		t.Fatalf("event: %+v", evs)
	}
	// the check uses the form without saving it
	saved := consoleCheck
	var checked *Config
	consoleCheck = func(c *Config) (int, string) { checked = c; return LinkKey, "ключ не принят" }
	defer func() { consoleCheck = saved }()
	code, body, _ = do("POST", "/api/check", `{"server":"26.9.9.9","key":"new-key"}`, post)
	if code != 200 || !strings.Contains(body, "ключ не принят") || checked == nil || checked.Server != "https://26.9.9.9:8766" || checked.Key != "new-key" || !checked.dryRun {
		t.Fatalf("check: %d %s %+v", code, body, checked)
	}
	if cfg, _ := LoadConfig(); cfg.Server != "https://26.1.2.3:8766" || cfg.Key != "old-key-123" {
		t.Fatal("the check saved the form")
	}
	// commands for the agents of the network
	if code, _, _ := do("POST", "/api/peer", `{"ip":"8.8.8.8","action":"refresh"}`, post); code != 400 {
		t.Fatalf("public address: %d", code)
	}
	if code, _, _ := do("POST", "/api/peer", `{"ip":"192.168.1.5","action":"install-agent"}`, post); code != 400 {
		t.Fatalf("not in the whitelist: %d", code)
	}
	if code, _, _ := do("POST", "/api/peer", `{"ip":"192.168.1.5","action":"service-restart","arg":"x'; calc"}`, post); code != 400 {
		t.Fatalf("bad service name: %d", code)
	}
	code, body, _ = do("POST", "/api/peer", `{"ip":"192.168.1.5","action":"service-restart","arg":"Spooler"}`, post)
	if code != 200 {
		t.Fatalf("peer: %d %s", code, body)
	}
	var r struct{ ID string }
	json.Unmarshal([]byte(body), &r)
	b, err := os.ReadFile(filepath.Join(Dir(), consoleCmdPrefix+r.ID+".json"))
	var cmd consoleCmd
	json.Unmarshal(b, &cmd)
	if err != nil || cmd.IP != "192.168.1.5" || cmd.Action != "service-restart" || cmd.Arg != "Spooler" || cmd.User != "CORP\\admin" {
		t.Fatalf("queued: %v %+v", err, cmd)
	}
	if _, body, _ := do("GET", "/api/state", "", map[string]string{"Cookie": consoleCookie + "=" + c.token}); !strings.Contains(body, `"queued":[{"id":"`+r.ID) {
		t.Fatalf("state without the queued command: %s", body)
	}
	if code, _, _ := do("POST", "/api/peer-cancel", `{"id":"`+r.ID+`"}`, post); code != 200 {
		t.Fatalf("cancel: %d", code)
	}
	if code, _, _ := do("POST", "/api/peer-cancel", `{"id":"`+r.ID+`"}`, post); code != 409 {
		t.Fatalf("cancel twice: %d", code)
	}
	if code, _, _ := do("POST", "/api/peer-cancel", `{"id":"../config"}`, post); code != 400 {
		t.Fatalf("cancel path: %d", code)
	}
	// installation needs a main agent
	if code, body, _ := do("POST", "/api/install", `{"targets":["192.168.1.7"],"user":"a","password":"p"}`, post); code != 400 || !strings.Contains(body, "не главный") {
		t.Fatalf("install on a plain agent: %d %s", code, body)
	}
	// network profile
	savedNP := consoleNetPrivate
	var alias string
	consoleNetPrivate = func(a string) error { alias = a; return nil }
	defer func() { consoleNetPrivate = savedNP }()
	if code, _, _ := do("POST", "/api/netprivate", `{"alias":"Ethernet 2"}`, post); code != 200 || alias != "Ethernet 2" {
		t.Fatalf("netprivate: %d %q", code, alias)
	}
	consoleNetPrivate = func(string) error { return errors.New("x") }
	if code, _, _ := do("POST", "/api/netprivate", `{"alias":"Ethernet 2"}`, post); code != 500 {
		t.Fatalf("netprivate error: %d", code)
	}
}

func TestConsoleProblems(t *testing.T) {
	now := time.Now()
	has := func(list []consoleProblem, sev, part, fix string) bool {
		for _, p := range list {
			if p.Sev == sev && strings.Contains(p.Title+" "+p.Text, part) && p.Fix == fix {
				return true
			}
		}
		return false
	}
	cfg := &Config{Server: "https://26.1.2.3:8766", Key: "k", RelayPort: 8767}
	// not configured, service stopped
	l := consoleProblems(&Config{}, nil, "stopped", nil, nil, false, true, now)
	if !has(l, "err", "Не указан адрес", "settings") || !has(l, "err", "не работает", "svc-start") {
		t.Fatalf("%+v", l)
	}
	// no connection
	link := &LinkState{Failures: 4, LastErr: "dial tcp: timeout", Hint: "нет ответа от 26.1.2.3:8766"}
	l = consoleProblems(cfg, nil, "running", link, nil, false, true, now)
	if !has(l, "err", "нет ответа", "check") || !has(l, "warn", "не передаёт консоли", "svc-restart") {
		t.Fatalf("%+v", l)
	}
	// main agent: public network, foreign key, a silent agent and an old one
	bs := &ConsoleState{Relay: &report.RelayState{Port: 8767, Listening: true, Rejected: 2, LastReject: "29.11 10:00 192.168.1.9: неверный ключ агента",
		Nets: []report.NetProfile{{Alias: "Ethernet0", Category: "Public"}}},
		Peers: []ConsolePeer{
			{RelayPeer: report.RelayPeer{IP: "192.168.1.5", Host: "BUH", Version: "1.0.43", LastSeen: now.Add(-time.Hour)}, CommandsEnabled: true},
			{RelayPeer: report.RelayPeer{IP: "192.168.1.6", Host: "SKLAD", Version: "1.0.43", LastSeen: now, LastErr: "Zentrix CSL ответил 403"}},
		}}
	link = &LinkState{LastOK: now, EverOK: now}
	l = consoleProblems(cfg, nil, "running", link, bs, true, true, now)
	if !has(l, "warn", "общественная", "netprivate") || !has(l, "warn", "чужим ключом", "network") || !has(l, "warn", "BUH (192.168.1.5) молчит", "network") ||
		!has(l, "warn", "SKLAD (192.168.1.6): отчёт не передан", "peers") || !has(l, "info", "SKLAD (192.168.1.6) запрещены", "") {
		t.Fatalf("%+v", l)
	}
	// the listener failed
	bs.Relay.Listening, bs.Relay.Err = false, "порт 8767 занят или недоступен"
	l = consoleProblems(cfg, nil, "running", link, bs, true, true, now)
	if !has(l, "err", "Порт занят", "svc-restart") {
		t.Fatalf("%+v", l)
	}
	// all well
	if l := consoleProblems(&Config{Server: "x", Key: "k", RelayPort: 8767}, nil, "running", link, &ConsoleState{Relay: &report.RelayState{Port: 8767, Listening: true}}, true, true, now); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
}

func TestTailLog(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	os.WriteFile(filepath.Join(Dir(), "agent.log.1"), []byte("old 1\nold 2\n"), 0o600)
	os.WriteFile(filepath.Join(Dir(), "agent.log"), []byte("a Ошибка отправки\r\nb ok\nc ошибка снова\n"), 0o600)
	if l := tailLog(4, ""); strings.Join(l, "|") != "old 2|a Ошибка отправки|b ok|c ошибка снова" {
		t.Fatalf("%q", l)
	}
	if l := tailLog(10, "ОШИБКА"); len(l) != 2 {
		t.Fatalf("filter: %q", l)
	}
}

// Сети, набранные руками (поле «Сеть вручную»): только IPv4 с маской и в
// пределах maxScanHosts — скан широкой сети висел бы минутами.
func TestParseScanNets(t *testing.T) {
	nets, err := parseScanNets([]string{" 26.1.2.0/24 "})
	if err != nil || len(nets) != 1 || nets[0].String() != "26.1.2.0/24" {
		t.Fatalf("vpn net: %v %v", nets, err)
	}
	nets, err = parseScanNets([]string{"26.1.2.5/24"})
	if err != nil || len(nets) != 1 || nets[0].String() != "26.1.2.0/24" {
		t.Fatalf("host bits: %v %v", nets, err)
	}
	if nets, err = parseScanNets(nil); err != nil || nets != nil {
		t.Fatalf("empty: %v %v", nets, err)
	}
	for _, bad := range []struct{ in, want string }{
		{"компьютер", "не похоже"},
		{"fd00::/64", "не похоже"},
		{"10.0.0.0/8", "адресов"},
		{"10.0.0.0/31", "маска"},
		{"10.0.0.0", "не похоже"},
	} {
		if _, err := parseScanNets([]string{bad.in}); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Fatalf("%q → %v (ждём %q)", bad.in, err, bad.want)
		}
	}
	many := []string{"10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24", "10.0.4.0/24", "10.0.5.0/24", "10.0.6.0/24", "10.0.7.0/24"}
	if _, err := parseScanNets(many); err == nil || !strings.Contains(err.Error(), "6 сетей") {
		t.Fatalf("7 сетей: %v", err)
	}
	// дубли не плодятся
	nets, err = parseScanNets([]string{"10.9.0.0/24", "10.9.0.0/24"})
	if err != nil || len(nets) != 1 {
		t.Fatalf("дубли: %v %v", nets, err)
	}
}

// POST /api/scan принимает сети руками: кривая сеть — 400 с объяснением,
// рабочая — уходит в скан вместе с локальными.
func TestScanAPIManualNets(t *testing.T) {
	c, _, do := stubConsole(t)
	post := map[string]string{"Cookie": consoleCookie + "=" + c.token, consoleHeader: "1", "Content-Type": "application/json"}
	if code, body, _ := do("POST", "/api/scan", `{"nets":["10.0.0.0/8"]}`, post); code != 400 || !strings.Contains(body, "адресов") {
		t.Fatalf("широкая сеть: %d %s", code, body)
	}
	old := consoleScan
	var got []string
	consoleScan = func(ctx context.Context, nets []*net.IPNet) []report.LanDevice {
		for _, n := range nets {
			got = append(got, n.String())
		}
		return nil
	}
	t.Cleanup(func() { consoleScan = old })
	if code, body, _ := do("POST", "/api/scan", `{"nets":["26.1.2.0/24"]}`, post); code != 200 {
		t.Fatalf("scan: %d %s", code, body)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		code, body, _ := do("GET", "/api/scan", "", map[string]string{"Cookie": consoleCookie + "=" + c.token})
		if code != 200 {
			t.Fatalf("poll: %d", code)
		}
		var v map[string]interface{}
		json.Unmarshal([]byte(body), &v)
		if run, _ := v["running"].(bool); !run {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("скан не завершился")
		}
		time.Sleep(10 * time.Millisecond)
	}
	found := false
	for _, n := range got {
		if n == "26.1.2.0/24" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ручная сеть не попала в скан: %v", got)
	}
	if v, _ := c.scanView()["nets"].([]string); len(v) == 0 {
		t.Fatal("nets не показаны в просмотре скана")
	}
}

// Паника в обработчике раньше рвала соединение («Failed to fetch» без
// объяснения): теперь это ответ 500 с текстом и строкой в журнале.
func TestConsolePanicAnswer(t *testing.T) {
	c, _, do := stubConsole(t)
	auth := map[string]string{"Cookie": consoleCookie + "=" + c.token}
	savedSvc := consoleSvc.state
	consoleSvc.state = func(string) string { panic("тестовый сбой") }
	savedLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { consoleSvc.state = savedSvc; log.SetOutput(savedLog) })
	code, body, _ := do("GET", "/api/state", "", auth)
	if code != 500 || !strings.Contains(body, "сбой консоли") || !strings.Contains(body, "тестовый сбой") {
		t.Fatalf("panic answer: %d %s", code, body)
	}
}
