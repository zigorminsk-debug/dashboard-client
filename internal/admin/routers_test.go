package admin

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/sshc"
)

func TestRouterParsers(t *testing.T) {
	for in, want := range map[string]int64{"3w2d04:05:06": 3*7*86400 + 2*86400 + 4*3600 + 5*60 + 6, "04:05:06": 14706, "1d2h3m4s": 93784, "5m": 300, "2d00:00:01": 172801} {
		if got := parseROSDuration(in); got != want {
			t.Errorf("parseROSDuration(%q) = %d, want %d", in, got, want)
		}
	}
	for _, c := range []struct {
		a, b string
		less bool
	}{{"7.12.1", "7.16", true}, {"7.16", "7.16", false}, {"7.16.2", "7.16.10", true}, {"6.49.10", "7.1", true}, {"4.1.7", "4.01.C.7.0-0", false}} {
		if versionLess(c.a, c.b) != c.less {
			t.Errorf("versionLess(%s, %s) != %v", c.a, c.b, c.less)
		}
	}
	ri := &RouterInfo{CPU: -1, Mem: -1}
	parseMikrotik(ri, "garbage\r\nnm|version|7.12.1 (stable)\nnm|board|hAP ax^2\nnm|uptime|1w2d03:04:05\nnm|cpu|7%\n"+
		"nm|mem|268435456/1073741824\nnm|identity|Office-GW\nnm|health|cpu-temperature=58\nnm|health|board-temperature1=41\n"+
		"nm|health|voltage=24.1\nnm|health|fan1-speed=4000\nnm|fw|7.10/7.12.1\nnm|latest|7.16.2\n")
	if ri.Version != "7.12.1" || ri.Model != "hAP ax^2" || ri.CPU != 7 || ri.Mem != 75 || ri.Temp != 58 || ri.Voltage != 24.1 ||
		ri.UptimeSec != 9*86400+3*3600+4*60+5 || ri.Firmware != "7.10" || ri.FwUpgrade != "7.12.1" || ri.Latest != "7.16.2" ||
		ri.Identity != "Office-GW" || len(ri.Temps) != 2 || !ri.UpdateAvail() {
		t.Errorf("mikrotik: %+v", ri)
	}
	k := &RouterInfo{CPU: -1, Mem: -1}
	parseKeenetic(k, "   release: 4.01.C.7.0-0\n     title: 4.1.7\n     model: Keenetic Giga\n     hw_id: KN-1011\n",
		"   hostname: Office\n    cpuload: 12\n     memory: 61352/262144\n   memtotal: 262144\n    memfree: 157444\n membuffers: 3548\n   memcache: 17616\n     uptime: 1209847\n")
	if k.Model != "Keenetic Giga (KN-1011)" || k.Version != "4.1.7" || k.CPU != 12 || k.Mem != 32 || k.UptimeSec != 1209847 || k.Identity != "Office" {
		t.Errorf("keenetic: %+v", k)
	}
	n := normalizeConfig("# 2026-11-29 14:00:00 by RouterOS 7.16\r\n# software id = ABCD-1234\r\n/ip address add address=10.0.0.1/24   \r\n\r\n")
	if strings.Join(n, "|") != "# software id = ABCD-1234|/ip address add address=10.0.0.1/24" {
		t.Errorf("normalize: %q", n)
	}
	parts := splitShell("Welcome\n(config)> show version\n  release: 4.1\n(config)> show running-config\nsystem\n  hostname X\n(config)> exit\n", []string{"show version", "show running-config"})
	if strings.TrimSpace(parts[0]) != "release: 4.1" || parts[1] != "system\n  hostname X" {
		t.Errorf("splitShell: %q", parts)
	}
}

func TestDiffLines(t *testing.T) {
	a := strings.Split("a b c d e f g h i j", " ")
	b := strings.Split("a b X d e f g h i j k", " ")
	d := diffLines(a, b)
	add, rem := diffStats(d)
	if add != 2 || rem != 1 {
		t.Fatalf("stats +%d -%d: %+v", add, rem, d)
	}
	// rebuilding both sides from the diff gives the inputs back
	var ra, rb []string
	for _, l := range d {
		if l.K != "+" {
			ra = append(ra, l.T)
		}
		if l.K != "-" {
			rb = append(rb, l.T)
		}
	}
	if strings.Join(ra, " ") != strings.Join(a, " ") || strings.Join(rb, " ") != strings.Join(b, " ") {
		t.Fatalf("diff does not rebuild the inputs: %v / %v", ra, rb)
	}
	h := diffHunks(d, 1)
	if len(h) != 2 || h[0].Lines[0].T != "b" || h[1].Lines[len(h[1].Lines)-1].T != "k" {
		t.Errorf("hunks: %+v", h)
	}
	if len(diffHunks(diffLines(a, a), 3)) != 0 {
		t.Error("equal texts must have no hunks")
	}
}

// Full cycle against an in-process SSH server pretending to be a MikroTik.
func TestRouterBackupCycle(t *testing.T) {
	a := newTestApp(t)
	cfg1 := "# 2026-11-28 03:00:00 by RouterOS 7.12.1\n# software id = ABCD\n/interface bridge add name=bridge\n/ip address add address=192.168.88.1/24 interface=bridge\n/ip firewall filter add chain=input action=drop in-interface=ether1\n"
	srv := &sshc.TestServer{User: "backup", Password: "s3cret", Commands: map[string]string{
		mikrotikInfoScript:   "nm|version|7.12.1 (stable)\nnm|board|RB4011\nnm|uptime|2d00:00:00\nnm|cpu|3\nnm|mem|500/1000\nnm|health|cpu-temperature=81\n",
		mikrotikUpdateScript: "nm|latest|7.16.2\n",
		"/export terse":      cfg1,
	}}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	_, port, _ := strings.Cut(addr, ":")
	p, _ := strconv.Atoi(port)
	h := &Host{ID: "gw", Name: "Шлюз", Kind: "router", Conn: "direct", Address: "127.0.0.1", Enabled: true,
		Login: "backup", Password: "s3cret", Cfg: true, CfgType: "mikrotik", CfgPort: p}
	c := &Client{ID: "c1", Name: "Ромашка", Hosts: []*Host{h}}
	a.mu.Lock()
	a.data.Clients = []*Client{c}
	a.status[h.ID] = &HostStatus{State: "up"}
	a.routers[h.ID] = &RouterState{busy: true}
	a.mu.Unlock()

	a.runRouterJob(c, *h, "", true)
	a.mu.RLock()
	rs := a.routers[h.ID]
	if rs.Info == nil || rs.Info.Error != "" || rs.Info.Version != "7.12.1" || rs.Info.Latest != "7.16.2" || rs.HostKey != srv.Fingerprint() {
		t.Fatalf("first run: %+v %+v", rs.Info, rs)
	}
	if len(rs.Versions) != 1 || rs.Versions[0].Lines != 4 || rs.BackupError != "" || rs.busy {
		t.Fatalf("first version: %+v err %q", rs.Versions, rs.BackupError)
	}
	if st := a.status[h.ID]; st.Router == nil || st.Router.Versions != 1 || st.Router.Temp != 81 {
		t.Errorf("status summary: %+v", st.Router)
	}
	first := rs.Versions[0]
	a.mu.RUnlock()
	if activeAlert(a, "rtemp:gw") == nil {
		t.Error("81 °C must raise the overheating alert")
	}
	b, _ := os.ReadFile(filepath.Join(a.routerDir("gw"), first.File))
	if strings.Contains(string(b), "by RouterOS") || !strings.Contains(string(b), "/ip firewall filter") {
		t.Errorf("saved file: %q", b)
	}

	// same configuration with a new timestamp: no new version
	srv.Commands["/export terse"] = strings.Replace(cfg1, "2026-11-28 03:00:00", "2026-11-29 03:00:00", 1)
	a.runRouterJob(c, *h, srv.Fingerprint(), true)
	a.mu.RLock()
	if n := len(a.routers[h.ID].Versions); n != 1 {
		t.Fatalf("unchanged config created a version (%d)", n)
	}
	a.mu.RUnlock()

	// somebody removed the firewall rule and added a user
	time.Sleep(1100 * time.Millisecond) // file names have a 1 s resolution
	srv.Commands["/export terse"] = strings.Replace(cfg1, "/ip firewall filter add chain=input action=drop in-interface=ether1\n", "/user add name=hacker group=full\n", 1)
	srv.Commands[mikrotikInfoScript] = strings.Replace(srv.Commands[mikrotikInfoScript], "=81", "=60", 1)
	a.runRouterJob(c, *h, srv.Fingerprint(), true)
	a.mu.RLock()
	vers := a.routers[h.ID].Versions
	a.mu.RUnlock()
	if len(vers) != 2 || vers[1].Added != 1 || vers[1].Removed != 1 {
		t.Fatalf("changed config: %+v", vers)
	}
	al := activeAlert(a, "rcfg:gw:"+vers[1].File)
	if al == nil || !strings.Contains(al.Title, "изменена конфигурация") {
		t.Fatalf("config change alert: %+v", al)
	}
	if activeAlert(a, "rtemp:gw") != nil {
		t.Error("temperature back to 60 °C must resolve the alert")
	}

	// diff API
	rec := httptest.NewRecorder()
	a.apiRouterCfg(rec, httptest.NewRequest("GET", "/api/router/gw/diff", nil), []string{"router", "gw", "diff"})
	var d struct {
		Added, Removed int
		Hunks          []DiffHunk
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || d.Added != 1 || d.Removed != 1 || len(d.Hunks) != 1 {
		t.Fatalf("diff api: %s", rec.Body.String())
	}
	var plus, minus string
	for _, l := range d.Hunks[0].Lines {
		switch l.K {
		case "+":
			plus = l.T
		case "-":
			minus = l.T
		}
	}
	if !strings.Contains(plus, "hacker") || !strings.Contains(minus, "firewall") {
		t.Errorf("diff lines: +%q -%q", plus, minus)
	}
	// file download
	rec = httptest.NewRecorder()
	a.apiRouterCfg(rec, httptest.NewRequest("GET", "/api/router/gw/file/"+first.File, nil), []string{"router", "gw", "file", first.File})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "in-interface=ether1") || !strings.Contains(rec.Header().Get("Content-Disposition"), ".rsc") {
		t.Errorf("download: %d %q", rec.Code, rec.Header().Get("Content-Disposition"))
	}
	rec = httptest.NewRecorder()
	a.apiRouterCfg(rec, httptest.NewRequest("GET", "/api/router/gw/file/..%2Fdata.json", nil), []string{"router", "gw", "file", "../data.json"})
	if rec.Code != 404 {
		t.Errorf("path traversal must be refused: %d", rec.Code)
	}

	// the router was replaced: another key is refused until reset
	srv.Key = nil
	srv2 := &sshc.TestServer{User: "backup", Password: "s3cret", Commands: srv.Commands}
	addr2, _ := srv2.Start()
	defer srv2.Close()
	_, port2, _ := strings.Cut(addr2, ":")
	h.CfgPort, _ = strconv.Atoi(port2)
	a.mu.RLock()
	key := a.routers[h.ID].HostKey
	a.mu.RUnlock()
	a.runRouterJob(c, *h, key, false)
	a.mu.RLock()
	errText := a.routers[h.ID].Info.Error
	a.mu.RUnlock()
	if !strings.Contains(errText, "ключ SSH-сервера изменился") {
		t.Fatalf("changed key: %q", errText)
	}
	rec = httptest.NewRecorder()
	a.apiRouterCfg(rec, httptest.NewRequest("POST", "/api/router/gw/resetkey", nil), []string{"router", "gw", "resetkey"})
	a.runRouterJob(c, *h, "", false)
	a.mu.RLock()
	defer a.mu.RUnlock()
	if rs := a.routers[h.ID]; rs.Info.Error != "" || rs.HostKey != srv2.Fingerprint() {
		t.Errorf("after reset: %q %s", rs.Info.Error, rs.HostKey)
	}
}

func TestRouterWrongPassword(t *testing.T) {
	srv := &sshc.TestServer{User: "admin", Password: "right"}
	addr, _ := srv.Start()
	defer srv.Close()
	host, port, _ := strings.Cut(addr, ":")
	p, _ := strconv.Atoi(port)
	h := &Host{Address: host, Login: "admin", Password: "wrong", Cfg: true, CfgPort: p}
	res := fetchRouter(context.Background(), h, "", true)
	if res.err == nil || res.err.Error() != "SSH: неверный логин или пароль" {
		t.Errorf("wrong password: %v", res.err)
	}
	h.Address = ""
	if res := fetchRouter(context.Background(), h, "", true); res.err == nil {
		t.Error("no address must fail")
	}
}

func TestKeeneticExecAndShell(t *testing.T) {
	cmds := map[string]string{
		"show version":        "   release: 4.01.C.7.0-0\n     title: 4.1.7\n     model: Keenetic Viva\n",
		"show system":         "   hostname: Shop\n    cpuload: 4\n   memtotal: 1000\n    memfree: 600\n     uptime: 3600\n",
		"show running-config": "! $$$ Model: Keenetic Viva\n! $$$ Last change: Sat, 28 Nov 2026\nsystem\n    hostname Shop\n!\ninterface Bridge0\n    ip address 192.168.1.1 255.255.255.0\n!\n",
	}
	for _, noExec := range []bool{false, true} {
		srv := &sshc.TestServer{User: "admin", Password: "pw", Commands: cmds, NoExec: noExec}
		addr, _ := srv.Start()
		host, port, _ := strings.Cut(addr, ":")
		p, _ := strconv.Atoi(port)
		h := &Host{Address: host, Login: "admin", Password: "pw", Cfg: true, CfgType: "keenetic", CfgPort: p}
		res := fetchRouter(context.Background(), h, "", true)
		srv.Close()
		if res.err != nil || res.cfgErr != nil {
			t.Fatalf("noExec=%v: %v %v", noExec, res.err, res.cfgErr)
		}
		if res.info.Model != "Keenetic Viva" || res.info.Version != "4.1.7" || res.info.CPU != 4 || res.info.Mem != 40 || res.info.Identity != "Shop" {
			t.Errorf("noExec=%v info: %+v", noExec, res.info)
		}
		n := normalizeConfig(res.config)
		if len(n) != 6 || n[0] != "system" || n[len(n)-1] != "!" {
			t.Errorf("noExec=%v config: %q", noExec, n)
		}
	}
}
