package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// ngTestApp: клиент с ключом, главный агент (хранит журнал) и файловый
// сервер, оба уже прислали отчёты.
func ngTestApp(t *testing.T) (*App, *Client, string, string) {
	t.Helper()
	a := newTestApp(t)
	c := &Client{ID: "cl1", Name: "Альфа", AgentKey: "alpha-key"}
	a.data.Clients = append(a.data.Clients, c)
	send := func(host, ip string) report.Reply {
		rep, err := a.handleReport("alpha-key", ip, &report.Report{Hostname: host, MachineID: "mid-" + host, AgentVersion: "1.0.309", OS: "Windows Server 2019",
			NetGuardOK: true, NetGuardCollect: true, IPs: []string{ip}})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	send("GW", "10.0.0.1")
	send("FS01", "10.0.0.5")
	var gw, fs string
	a.mu.Lock()
	for _, r := range a.agents {
		switch r.Hostname {
		case "GW":
			gw = r.ID
			r.RelayPort = 8767
		case "FS01":
			fs = r.ID
		}
	}
	a.mu.Unlock()
	if gw == "" || fs == "" {
		t.Fatal("agents not registered")
	}
	return a, c, gw, fs
}

func ngPost(t *testing.T, a *App, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/"+path, bytes.NewReader(b))
	w := httptest.NewRecorder()
	a.apiRouter(w, req)
	return w
}

func TestNetGuardFlow(t *testing.T) {
	a, c, gw, fs := ngTestApp(t)
	if w := ngPost(t, a, "security/netguard/cfg", map[string]interface{}{"client": c.ID, "on": true, "keep": 30, "audit": true,
		"shares": map[string][]string{fs: {"Docs", "Docs", `..\x`, "Бухгалтерия"}, "foreign": {"X"}}}); w.Code != 200 {
		t.Fatalf("cfg: %d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	set := c.NetGuard
	a.mu.RUnlock()
	if !set.On || set.keep() != report.NetGuardKeepMin || len(set.Shares) != 1 || len(set.Shares[fs]) != 2 {
		t.Fatalf("cfg not cleaned: %+v", set)
	}
	// файловый сервер получает свои папки и присылает события
	now := time.Now().UTC()
	rep := &report.Report{Hostname: "FS01", MachineID: "mid-FS01", AgentVersion: "1.0.309", OS: "Windows Server 2019", NetGuardOK: true, NetGuardCollect: true, IPs: []string{"10.0.0.5"},
		NetGuard: &report.NetGuardReport{SharesAt: now, Shares: []report.NetGuardShare{{Name: "Docs"}, {Name: "Бухгалтерия"}},
			Events: []report.NetGuardEvent{
				{ID: "e1", T: now.Add(-time.Minute), Kind: report.NGShareDeny, User: "CORP\\ivanov", IP: "10.0.0.50", Share: "Бухгалтерия", Count: 5},
				{ID: "e2", T: now.Add(-time.Minute), Kind: report.NGLogonFail, User: "admin", IP: "10.0.0.66", Count: 40},
				{ID: "e3", T: now, Kind: report.NGLogCleared, User: "CORP\\x"},
				{ID: "e4", T: now, Kind: "bogus"},
			}}}
	ngr := rep.NetGuard
	reply, err := a.handleReport("alpha-key", "10.0.0.5", rep)
	if err != nil {
		t.Fatal(err)
	}
	if !reply.NetGuardSet || reply.NetGuard == nil || !reply.NetGuard.Audit || len(reply.NetGuard.Shares) != 2 {
		t.Fatalf("fs cfg: %+v", reply.NetGuard)
	}
	if reply.NetGuardStore != nil {
		t.Fatal("only the main agent stores the log")
	}
	// повторная отправка тех же событий (ответ потерялся) — без дублей
	rep.NetGuard = ngr
	rep.NetGuard.SharesAt = now.Add(time.Second)
	rep.NetGuard.Shares = rep.NetGuard.Shares[:1] // «Бухгалтерия» удалена
	if _, err := a.handleReport("alpha-key", "10.0.0.5", rep); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	st := a.ng[c.ID]
	pend := len(st.Pending)
	var kinds []string
	for _, e := range st.Pending {
		kinds = append(kinds, e.Kind+"/"+e.Sev)
		if e.Agent != fs || e.Host != "FS01" {
			t.Errorf("host/agent not set: %+v", e)
		}
	}
	var keys []string
	for _, al := range a.alerts {
		if al.Active && strings.HasPrefix(al.Key, "ng:"+c.ID+":") {
			keys = append(keys, al.Key)
		}
	}
	a.mu.RUnlock()
	if pend != 4 {
		t.Fatalf("pending %d: %v", pend, kinds)
	}
	joined := strings.Join(keys, " ")
	for _, k := range []string{":deny:", ":brute:", ":logclear:", ":sharegone:"} {
		if !strings.Contains(joined, k) {
			t.Errorf("alert %s missing: %v", k, keys)
		}
	}
	// главный агент получает пачку, подтверждает — очередь пуста
	gwRep := func(st *report.NetGuardStoreState) report.Reply {
		r, err := a.handleReport("alpha-key", "10.0.0.1", &report.Report{Hostname: "GW", MachineID: "mid-GW", AgentVersion: "1.0.309", OS: "Windows Server 2019",
			NetGuardOK: true, NetGuardCollect: true, NetGuardStore: st})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r1 := gwRep(nil)
	if r1.NetGuardStore == nil || len(r1.NetGuardStore.Items) != 4 || r1.NetGuardStore.Keep != report.NetGuardKeepMin {
		t.Fatalf("batch: %+v", r1.NetGuardStore)
	}
	if r2 := gwRep(nil); r2.NetGuardStore != nil {
		t.Fatal("the batch is resent only after ngResend")
	}
	gwRep(&report.NetGuardStoreState{Ack: r1.NetGuardStore.ID, Days: 1, Keep: 90})
	a.mu.RLock()
	if st.Batch != nil || st.Stored != 4 || st.StoreAgent != gw {
		t.Fatalf("ack not applied: batch=%v stored=%d", st.Batch, st.Stored)
	}
	a.mu.RUnlock()
	// запрос отчёта уходит главному агенту, ответ сохраняется
	if w := ngPost(t, a, "security/netguard/query", map[string]string{"client": c.ID, "from": "2026-01-01", "to": time.Now().Format("2006-01-02"), "q": "ivanov"}); w.Code != 200 {
		t.Fatalf("query: %d %s", w.Code, w.Body.String())
	}
	r3 := gwRep(&report.NetGuardStoreState{Ack: r1.NetGuardStore.ID, Days: 1, Keep: 90})
	if r3.NetGuardQuery == nil || r3.NetGuardQuery.Q != "ivanov" {
		t.Fatalf("query not sent: %+v", r3.NetGuardQuery)
	}
	data := &report.NetGuardData{ID: r3.NetGuardQuery.ID, Total: 5, Matched: 1, Items: []report.NetGuardEvent{{ID: "e1", T: now, Kind: report.NGShareDeny}}}
	if _, err := a.handleReport("alpha-key", "10.0.0.1", &report.Report{Hostname: "GW", MachineID: "mid-GW", AgentVersion: "1.0.309", NetGuardOK: true, NetGuardData: data}); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	if st.Data == nil || st.Data.Total != 5 || st.q != nil {
		t.Fatalf("data not stored")
	}
	stored := a.agents[gw].Report
	a.mu.RUnlock()
	if stored.NetGuardData != nil || stored.NetGuard != nil {
		t.Fatal("netguard data must not stay in the stored report")
	}
	// страница отчёта
	w := httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/security/netguard?client="+c.ID, nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `id="nm-ng-data"`) || !strings.Contains(w.Body.String(), "/netguard.js") {
		t.Fatalf("report page: %d", w.Code)
	}
	// обзор раздела
	w = httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/security/netguard.json?client="+c.ID, nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"storeOk":true`) {
		t.Fatalf("json: %d %s", w.Code, w.Body.String())
	}
	// карточка клиента не затирает настройку контроля сети
	body, _ := json.Marshal(&Client{ID: c.ID, Name: "Альфа"})
	req := httptest.NewRequest("POST", "/api/clients", bytes.NewReader(body))
	w = httptest.NewRecorder()
	a.apiRouter(w, req)
	a.mu.RLock()
	on := c.NetGuard.on()
	a.mu.RUnlock()
	if w.Code != 200 || !on {
		t.Fatalf("client save dropped NetGuard: %d %v", w.Code, on)
	}
}

func TestNetGuardRisk(t *testing.T) {
	a, c, _, fs := ngTestApp(t)
	a.mu.Lock()
	c.NetGuard = &NetGuardSet{On: true, Keep: 365, Audit: true, Shares: map[string][]string{fs: {"Docs"}}}
	a.mu.Unlock()
	risk := func(v interface{}) []string {
		b, _ := json.Marshal(v)
		a.mu.RLock()
		defer a.mu.RUnlock()
		return a.netGuardRiskLocked(b)
	}
	same := map[string]interface{}{"client": c.ID, "on": true, "keep": 365, "audit": true, "shares": map[string][]string{fs: {"Docs", "New"}}}
	if r := risk(same); len(r) != 0 {
		t.Fatalf("adding is not a risk: %v", r)
	}
	for _, v := range []map[string]interface{}{
		{"client": c.ID, "on": false},
		{"client": c.ID, "on": true, "keep": 90, "audit": true, "shares": map[string][]string{fs: {"Docs"}}},
		{"client": c.ID, "on": true, "keep": 365, "audit": false, "shares": map[string][]string{fs: {"Docs"}}},
		{"client": c.ID, "on": true, "keep": 365, "audit": true},
	} {
		if r := risk(v); len(r) == 0 {
			t.Errorf("must be a risk: %v", v)
		}
	}
	// с включённым Google Authenticator выключение требует кода
	a.mu.Lock()
	a.data.Settings.TotpSecret = "JBSWY3DPEHPK3PXP"
	a.mu.Unlock()
	if w := ngPost(t, a, "security/netguard/cfg", map[string]interface{}{"client": c.ID, "on": false}); w.Code != http.StatusUnauthorized {
		t.Fatalf("disable without code: %d", w.Code)
	}
	if w := ngPost(t, a, "security/netguard/cfg", same); w.Code != 200 {
		t.Fatalf("strengthening needs no code: %d %s", w.Code, w.Body.String())
	}
}

func TestNetGuardLanEvents(t *testing.T) {
	a, c, gw, _ := ngTestApp(t)
	a.mu.Lock()
	c.NetGuard = &NetGuardSet{On: true}
	c.Hosts = append(c.Hosts, &Host{ID: "h1", Name: "SRV", Address: "10.0.0.20"})
	rec := a.agents[gw]
	now := time.Now()
	r := &report.Report{LanScanAt: now, LanDevices: []report.LanDevice{{IP: "10.0.0.20", MAC: "00:11:22:33:44:55"}}}
	a.mergeLanLocked(c, rec, r, now) // базовая линия
	r = &report.Report{LanScanAt: now, LanDevices: []report.LanDevice{{IP: "10.0.0.20", MAC: "00:11:22:33:44:66"}, {IP: "10.0.0.77", MAC: "00:AA:BB:CC:DD:EE", Vendor: "TP-Link"}}}
	a.mergeLanLocked(c, rec, r, now.Add(time.Minute))
	st := a.ng[c.ID]
	var kinds []string
	for _, e := range st.Pending {
		kinds = append(kinds, e.Kind+"/"+e.Sev+"/"+e.IP)
	}
	var mac, dev bool
	for _, al := range a.alerts {
		mac = mac || strings.HasPrefix(al.Key, "ng:"+c.ID+":mac:10.0.0.20")
		dev = dev || strings.HasPrefix(al.Key, "lan:"+c.ID+":")
	}
	a.mu.Unlock()
	got := strings.Join(kinds, " ")
	if !strings.Contains(got, "device-mac/warning/10.0.0.20") || !strings.Contains(got, "device-new/warning/10.0.0.77") {
		t.Fatalf("events: %s", got)
	}
	if !mac || !dev {
		t.Fatalf("alerts: mac=%v dev=%v", mac, dev)
	}
}

func TestNetGuardTemplate(t *testing.T) {
	var b strings.Builder
	err := netGuardTmpl.Execute(&b, struct {
		Scope, Range, Generated, Version string
		JSON                             interface{}
		Parties                          docParties
	}{"A", "B", "C", "1", `{}`, docParties{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"/secreport.css", "/netguard.css", "/netguard.js", "/print.js", "sr-kpis", "sr-root"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("template lacks %s", s)
		}
	}
}

// Слайд презентации: только числа за период, без имён и адресов.
func TestNetGuardPresentation(t *testing.T) {
	a, c, _, fs := ngTestApp(t)
	now := time.Now()
	a.mu.Lock()
	c.NetGuard = &NetGuardSet{On: true, Keep: 180, Shares: map[string][]string{fs: {"Docs", "Buh"}}}
	st := a.ngLocked(c.ID)
	st.Days = map[string]map[string]int{
		now.Format("2006-01-02"):                    {report.NGShareDeny: 4, report.NGDeviceNew: 1},
		now.AddDate(0, 0, -40).Format("2006-01-02"): {report.NGShareDeny: 100},
	}
	v := a.presentationNetLocked(30, now)
	a.mu.Unlock()
	if v.Orgs != 1 || v.Shares != 2 || v.Servers != 1 || v.Keep != 180 {
		t.Fatalf("counts: %+v", v)
	}
	if v.Kinds[report.NGShareDeny] != 4 || v.Total != 5 || len(v.Top) != 2 || v.Top[0].ID != report.NGShareDeny {
		t.Fatalf("period: %+v", v)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), c.Name) || strings.Contains(string(b), "Docs") {
		t.Fatalf("names leaked: %s", b)
	}
}
