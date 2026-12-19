package admin

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestBlacklistMikrotik(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{
		{ID: "c1", Name: "Альфа", AgentKey: "k1", Hosts: []*Host{{ID: "h1", Name: "Роутер", Address: "91.1.1.1"}}},
		{ID: "c2", Name: "Бета", AgentKey: "k2"},
	}
	a.data.Settings.SecIgnoreIPs = "203.0.113.*"
	now := time.Now().UTC()
	send := func(key, remote, host string, attacks ...report.SecFail) {
		t.Helper()
		rep := sampleReport()
		rep.Hostname = host
		rep.CollectedAt = time.Now()
		rep.Security = &report.SecReport{At: time.Now().UTC(), Shadows: -1, Attacks: attacks}
		if _, err := a.handleReport(key, remote, rep); err != nil {
			t.Fatal(err)
		}
	}
	at := func(ip string, n int) report.SecFail {
		return report.SecFail{IP: ip, Count: n, Types: []int{10}, Users: []string{"administrator"}, First: now.Add(-40 * time.Minute), Last: now}
	}
	send("k1", "5.5.5.5", "SRV-DC01",
		at("185.10.10.10", 300),
		at("192.168.1.50", 60),                           // local: not in the list
		at("185.20.20.20", 5),                            // below the threshold
		at("203.0.113.9", 500),                           // «Не считать атакой»
		at("91.1.1.1", 100),                              // a monitored host of the client
		at("1.2.3.4\"; /system reset-configuration", 99)) // junk from an agent
	send("k2", "6.6.6.6", "СЕРВЕР-1", at("185.10.10.10", 40), at("5.5.5.5", 70), at("2001:db8:1::5", 80))

	a.mu.RLock()
	in, out := a.blacklistLocked("all", time.Now())
	a.mu.RUnlock()
	got := map[string]*BlackEntry{}
	for _, e := range in {
		got[e.IP] = e
	}
	if len(in) != 2 || got["185.10.10.10"] == nil || got["2001:db8:1::5"] == nil {
		t.Fatalf("in: %+v", in)
	}
	if e := got["185.10.10.10"]; e.Peak != 300 || len(e.Servers) != 2 || len(e.Clients) != 2 {
		t.Fatalf("merged entry: %+v", e)
	}
	ex := map[string]string{}
	for _, e := range out {
		ex[e.IP] = e.Excluded
	}
	// 5.5.5.5: the agents of «Альфа» connect from it; 91.1.1.1: a host
	// 203.0.113.9 («Не считать атакой») is not an attack at all: not remembered
	if !strings.Contains(ex["5.5.5.5"], "агент") || !strings.Contains(ex["91.1.1.1"], "узла") || len(out) != 2 {
		t.Fatalf("excluded: %+v", ex)
	}

	// one client
	a.mu.RLock()
	in1, _ := a.blacklistLocked("c2", time.Now())
	a.mu.RUnlock()
	if len(in1) != 2 {
		t.Fatalf("client c2: %+v", in1)
	}

	// the script
	scr := mikrotikScript(in, "Альфа", 30, time.Now())
	for _, want := range []string{
		`/ip firewall address-list remove [find list=BL comment~"^Zentrix CSL"]`,
		`/ip firewall address-list remove [find list=netmonitor-bruteforce comment~"^Zentrix CSL"]`,
		`/ip firewall address-list remove [find list=BL comment~"^NetMonitor"]`,
		`/ip firewall raw set [find comment="Zentrix CSL: drop bruteforce"] src-address-list=BL`,
		`/ip firewall raw set [find comment="NetMonitor: drop bruteforce"] comment="Zentrix CSL: drop bruteforce" src-address-list=BL`,
		`:do { /ip firewall address-list add list=BL address=185.10.10.10 timeout=30d comment="Zentrix CSL `,
		`/ipv6 firewall address-list add list=BL address=2001:db8:1::5 `,
		`chain=prerouting src-address-list=BL action=drop comment="Zentrix CSL: drop bruteforce" place-before=[:pick [/ip firewall raw find] 0]`,
		// the comment: only Zentrix CSL and the date the address was entered (its first attack)
		`address=185.10.10.10 timeout=30d comment="Zentrix CSL ` + now.Add(-40*time.Minute).Format("2006-01-02") + `" } on-error={}`,
		"scope: Alfa", `:do { /ipv6 firewall address-list remove`,
	} {
		if !strings.Contains(scr, want) {
			t.Errorf("script must contain %q:\n%s", want, scr)
		}
	}
	for i, r := range scr {
		if r > 127 {
			t.Fatalf("non-ASCII at %d: %q", i, scr[i:])
		}
	}
	for _, bad := range []string{"SERVER-1", "SRV-DC01", "peak"} {
		if strings.Contains(scr, bad) {
			t.Errorf("the address comment must not list servers or counters: %q", bad)
		}
	}
	if strings.Contains(scr, "reset-configuration") || strings.Contains(scr, "192.168.1.50") {
		t.Fatal("junk or local address in the script")
	}

	// API: JSON, files
	get := func(path string) *httptest.ResponseRecorder {
		rw := httptest.NewRecorder()
		a.apiRouter(rw, httptest.NewRequest("GET", path, nil))
		return rw
	}
	rw := get("/api/security/blacklist?client=all")
	var js struct {
		Items    []BlackEntry `json:"items"`
		Excluded []BlackEntry `json:"excluded"`
		Script   string       `json:"script"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &js); err != nil || len(js.Items) != 2 || len(js.Excluded) != 2 || js.Script == "" {
		t.Fatalf("json: %v %s", err, rw.Body.String())
	}
	if rw := get("/api/security/blacklist.txt?client=c1"); rw.Body.String() != "185.10.10.10\r\n" {
		t.Fatalf("txt: %q", rw.Body.String())
	}
	rw = get("/api/security/blacklist.zip?client=c1")
	if !strings.Contains(rw.Header().Get("Content-Disposition"), "netmonitor-blacklist-alfa.zip") {
		t.Fatalf("zip name: %q", rw.Header().Get("Content-Disposition"))
	}
	zr, err := zip.NewReader(bytes.NewReader(rw.Body.Bytes()), int64(rw.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		names[f.Name] = string(b)
	}
	if !strings.Contains(names["netmonitor-blacklist.rsc"], "185.10.10.10") || !strings.Contains(names["ИНСТРУКЦИЯ.txt"], "/import file-name=netmonitor-blacklist.rsc") || names["blacklist.txt"] == "" {
		t.Fatalf("zip: %v", names)
	}

	// exclude an address: into «Не считать атакой», gone from the list
	rw = httptest.NewRecorder()
	a.apiRouter(rw, httptest.NewRequest("POST", "/api/security/blacklist/exclude", strings.NewReader(`{"ip":"185.10.10.10"}`)))
	if rw.Code != 200 {
		t.Fatalf("exclude: %d %s", rw.Code, rw.Body.String())
	}
	a.mu.RLock()
	in, _ = a.blacklistLocked("all", time.Now())
	ign := a.data.Settings.SecIgnoreIPs
	a.mu.RUnlock()
	if len(in) != 1 || ign != "203.0.113.*, 185.10.10.10" {
		t.Fatalf("after exclude: %+v %q", in, ign)
	}
	// a view-only workstation may download, not exclude
	if remoteForbidden("security/blacklist.zip", "GET", "view") != "" || remoteForbidden("security/blacklist/exclude", "POST", "view") == "" {
		t.Fatal("roles")
	}
}

func TestBlacklistRetention(t *testing.T) {
	now := time.Now()
	st := &SecState{}
	st.trackAttackers([]report.SecFail{{IP: "185.1.1.1", Count: 30, First: now.Add(-40 * 24 * time.Hour), Last: now.Add(-31 * 24 * time.Hour)},
		{IP: "185.2.2.2", Count: 30, Last: now.Add(-time.Hour)}, {IP: "10.0.0.1", Count: 99}, {IP: "not-an-ip", Count: 99}}, now, 30)
	if len(st.Attackers) != 1 || st.Attackers[0].IP != "185.2.2.2" {
		t.Fatalf("%+v", st.Attackers)
	}
	// later report: peak and users are merged
	st.trackAttackers([]report.SecFail{{IP: "185.2.2.2", Count: 80, Users: []string{"admin"}, Last: now}}, now, 30)
	if x := st.Attackers[0]; x.Peak != 80 || len(x.Users) != 1 || !x.Last.Equal(now) {
		t.Fatalf("%+v", x)
	}
	st.pruneAttackers(now.Add(31*24*time.Hour), 30)
	if st.Attackers != nil {
		t.Fatal("must be forgotten after 30 days")
	}
	for in, want := range map[string]string{"185.1.1.1": "185.1.1.1", "::ffff:185.1.1.1": "185.1.1.1", "192.168.0.1": "", "0.0.0.0": "", "224.0.0.1": "",
		"2001:DB8::1": "2001:db8::1", "fe80::1": "", "1.2.3.4 ; /x": ""} {
		if got := canonIP(in); got != want {
			t.Errorf("canonIP(%q) = %q, want %q", in, got, want)
		}
	}
	if got := rosSafe(`Клиент "Ёж"; [/system reset] $x \n`, 80); got != "Klient _Ezh__ _/system reset_ _x _n" {
		t.Errorf("rosSafe: %q", got)
	}
}
