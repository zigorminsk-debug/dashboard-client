package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// hwSeq makes every test result newer than the previous one: on Windows two
// time.Now() calls in a row can return the same value, and applyHWLocked
// ignores a result that is not newer (the agent repeats it).
var hwSeq int64

func hwSeqTime() time.Time {
	hwSeq++
	return time.Now().UTC().Add(time.Duration(hwSeq) * time.Millisecond)
}

func hwState(volState string) *report.Hardware {
	vs := map[string]string{"Optimal": "ok", "Degraded": "critical", "Rebuilding": "warning"}[volState]
	ds := map[string]string{"Optimal": "ok", "Degraded": "critical", "Rebuilding": "warning"}[volState]
	return &report.Hardware{Source: "esxi", Product: "VMware ESXi 7.0.3", Host: "esx01.local", Model: "PowerEdge R730", CollectedAt: hwSeqTime(), Pin: "aa11",
		Controllers: []report.HWController{{ID: "c0", Name: "PERC H730P", Status: "ok", Battery: "BBU", BatteryStatus: "ok"}},
		Volumes:     []report.HWVolume{{ID: "v0", Name: "VD0", RAID: "RAID5", Status: vs, State: volState}},
		Disks: []report.HWDisk{{ID: "d0", Name: "Disk 0", Status: "ok", State: "Online", LifeLeft: -1},
			{ID: "d1", Name: "Disk 1", Status: ds, State: map[string]string{"ok": "Online", "critical": "Failed", "warning": "Rebuilding"}[ds], LifeLeft: -1}},
		Datastores: []report.HWDatastore{{Name: "datastore1", Type: "VMFS", Capacity: 1000 << 30, Free: 20 << 30, OK: true}},
		VMs: []report.HWVM{{Name: "SRV-DC01", UUID: "4231a2b3-1c2d-3e4f-5a6b-7c8d9e0f1a2b", Power: "poweredOn"},
			{Name: "SRV-OLD", UUID: "11111111-2222-3333-4444-555555555555", Snapshot: time.Now().Add(-30 * 24 * time.Hour)}}}
}

func activeKeys(a *App) map[string]bool {
	keys := map[string]bool{}
	for _, al := range a.alerts {
		if al.Active {
			keys[al.Key] = true
		}
	}
	return keys
}

func TestHardwareIngest(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Ромашка", Hosts: []*Host{{ID: "h1", Name: "ESXi", Kind: "esxi", Conn: "direct", Address: "10.0.0.2", Enabled: true,
		HW: true, HWKind: "esxi", Login: "monitor", Password: "pw"}}}
	a.data.Clients = []*Client{c}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status["h1"] = &HostStatus{State: "up", Since: now}
	h := c.Hosts[0]
	a.applyHWLocked(c, h, hwState("Degraded"), "", "", now)
	id := hwRecID("c1", "h1")
	rec := a.agents[id]
	if rec == nil || !rec.isHW() || !rec.isVirtual() || rec.Hostname != "ESXi (esx01.local)" || rec.HWPin != "aa11" || rec.HWPinKey != hwPinKey(h) {
		t.Fatalf("virtual record: %+v", rec)
	}
	if a.hwPinLocked(c, h) != "aa11" {
		t.Fatal("the remembered pin is sent with the next poll")
	}
	keys := activeKeys(a)
	p := "agent:" + id + ":"
	for _, k := range []string{"raid:vol:v0", "raid:disk:d1", "disk:[datastore1]", "snapshot:SRV-OLD"} {
		if !keys[p+k] {
			t.Fatalf("missing %s in %v", k, keys)
		}
	}
	for _, al := range a.alerts {
		if al.Key == p+"raid:vol:v0" && al.Severity != "critical" {
			t.Fatalf("degraded array is critical: %+v", al)
		}
	}
	if st := a.status["h1"].HW; st == nil || !st.OK || st.AgentID != id || st.State != "critical" {
		t.Fatalf("host info: %+v", st)
	}
	if _, err := queueGuard(a, rec); err == nil {
		t.Fatal("no remote commands for a hardware record")
	}

	// rebuilding: the critical alerts are resolved, warnings raised
	a.applyHWLocked(c, h, hwState("Rebuilding"), "", "", now.Add(time.Minute))
	if keys := activeKeys(a); keys[p+"raid:vol:v0"] || !keys[p+"raid:volw:v0"] || keys[p+"raid:disk:d1"] || !keys[p+"raid:diskw:d1"] {
		t.Fatalf("rebuilding: %v", keys)
	}
	// «Что мониторить»: «Здоровье дисков» off — the RAID alerts go away
	rec.ChecksSet, rec.ChecksOff = true, []string{"smart"}
	a.applyHWLocked(c, h, hwState("Rebuilding"), "", "", now.Add(2*time.Minute))
	if keys := activeKeys(a); keys[p+"raid:volw:v0"] || keys[p+"raid:diskw:d1"] || !keys[p+"disk:[datastore1]"] {
		t.Fatalf("smart switched off: %v", keys)
	}
	rec.ChecksSet, rec.ChecksOff = false, nil
	// fixed
	a.applyHWLocked(c, h, hwState("Optimal"), "", "", now.Add(3*time.Minute))
	if keys := activeKeys(a); keys[p+"raid:volw:v0"] || keys[p+"raid:diskw:d1"] {
		t.Fatalf("resolved when ok: %v", keys)
	}
	// the monthly report has the RAID section; the security page skips the record
	a.applyHWLocked(c, h, hwState("Degraded"), "", "", now.Add(3*time.Minute+time.Second))
	rc := a.buildClientReportLocked(c, now.Add(-24*time.Hour), now.Add(time.Hour))
	if len(rc.Hardware) != 1 || rc.Hardware[0].Class != "bad" || len(rc.Hardware[0].Problems) < 2 || !strings.Contains(rc.Hardware[0].Problems[0], "VD0") {
		t.Fatalf("monthly: %+v", rc.Hardware)
	}
	a.mu.Unlock()
	w := httptest.NewRecorder()
	a.apiSecurity(w)
	a.mu.Lock()
	if sec := w.Body.String(); strings.Contains(sec, "esx01") {
		t.Fatalf("security lists the hardware record: %s", sec)
	}
	// a changed certificate: an alert at once; resolved by a good poll
	pe := "сертификат устройства изменился (был aa11, сейчас bb22). Если сертификат обновляли или устройство меняли — нажмите «Сбросить сертификат» на странице сервера; иначе возможен перехват соединения"
	a.applyHWLocked(c, h, nil, pe, "", now.Add(3*time.Minute+2*time.Second))
	if !activeKeys(a)[p+"hwpin"] {
		t.Fatal("no certificate alert")
	}
	a.applyHWLocked(c, h, hwState("Optimal"), "", "", now.Add(3*time.Minute+3*time.Second))
	if activeKeys(a)[p+"hwpin"] {
		t.Fatal("certificate alert stays")
	}
	// an error keeps the data, the host shows it
	a.applyHWLocked(c, h, nil, "неверный логин или пароль", "", now.Add(4*time.Minute))
	if st := a.status["h1"].HW; st == nil || st.OK || !strings.Contains(st.Error, "логин") || rec.Report.Hardware == nil || rec.PollErr == "" {
		t.Fatalf("error: %+v", st)
	}
	// offline after a long silence
	rec.LastSeen = now.Add(-2 * time.Hour)
	a.checkAgentsOfflineLocked()
	if !activeKeys(a)[p+"offline"] {
		t.Fatal("no data alert")
	}
	// switched off: the record goes
	h.HW = false
	a.dropHWRecsLocked()
	if a.agents[id] != nil || a.status["h1"].HW != nil || activeKeys(a)[p+"raid:vol:v0"] {
		t.Fatal("dropped")
	}
}

// queueGuard tries to queue a command for the record.
func queueGuard(a *App, rec *AgentRec) (interface{}, error) {
	return a.queueCommandLocked(rec.ID, "refresh", "")
}

func TestHardwareVMLink(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Ромашка", Hosts: []*Host{{ID: "h1", Name: "esx01", Kind: "esxi", Address: "10.0.0.2", Enabled: true, HW: true, Login: "m"}}}
	a.data.Clients = []*Client{c}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status["h1"] = &HostStatus{State: "up"}
	a.applyHWLocked(c, c.Hosts[0], hwState("Degraded"), "", "", time.Now())
	// Windows shows the SMBIOS UUID with the first three fields swapped
	dc := &AgentRec{ID: "dc", ClientID: "c1", Hostname: "SRV-DC01", LastSeen: time.Now(), Report: &report.Report{HardwareUUID: "B3A23142-2D1C-4F3E-5A6B-7C8D9E0F1A2B"}}
	a.agents["dc"] = dc
	v := a.vmHostLocked(dc)
	if v == nil || v.VM != "SRV-DC01" || v.State != "critical" || v.Text != "RAID: деградирован" || !strings.HasPrefix(v.Name, "esx01") {
		t.Fatalf("runs on: %+v", v)
	}
	dc.Report.HardwareUUID = "4231A2B3-1C2D-3E4F-5A6B-7C8D9E0F1A2B"
	if a.vmHostLocked(dc) == nil {
		t.Fatal("same byte order")
	}
	if m := a.vmAgentsLocked(a.agents[hwRecID("c1", "h1")]); m["SRV-DC01"] != "dc" {
		t.Fatalf("vm agents: %v", m)
	}
	// IP гостя (1.0.303): без VMware Tools — у агента внутри ВМ, первый IPv4
	dc.Report.IPs = []string{"fe80::1", "169.254.3.4", "10.146.100.11"}
	if m := a.vmIPsLocked(a.agents[hwRecID("c1", "h1")]); m["SRV-DC01"] != "10.146.100.11" {
		t.Fatalf("vm ips: %v", m)
	}
	if s := a.summarizeAgent(dc, a.data.Settings); s.RunsOn == nil {
		t.Fatal("summary")
	}
	dc.ClientID = "other"
	if a.vmHostLocked(dc) != nil {
		t.Fatal("another client's host")
	}
}

func TestHardwareProbesOnlyOverTLS(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Ромашка", Hosts: []*Host{{ID: "h1", Name: "iDRAC", Kind: "bmc", Conn: "agent", Address: "192.168.1.20", Enabled: true,
		HW: true, Login: "root", Password: "calvin"}}}
	a.data.Clients = []*Client{c}
	ag := &AgentRec{ID: "ag", ClientID: "c1", Hostname: "SRV-1C", LastSeen: time.Now(), Report: &report.Report{AgentVersion: "1.0.20"}}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.agents["ag"] = ag
	a.status["h1"] = &HostStatus{State: "unknown"}
	s := a.data.Settings
	s.AgentTLS = false
	if pr := a.probesForLocked(c, ag, s, time.Now()); len(pr) != 1 || pr[0].HW != nil {
		t.Fatalf("no passwords without TLS: %+v", pr)
	}
	a.hwAgentHintLocked(c.Hosts[0], a.status["h1"], ag, time.Now(), s)
	if st := a.status["h1"].HW; st == nil || !strings.Contains(st.Error, "TLS") {
		t.Fatalf("hint: %+v", st)
	}
	s.AgentTLS = true
	pr := a.probesForLocked(c, ag, s, time.Now())
	if len(pr) != 1 || pr[0].HW == nil || pr[0].HW.Kind != "redfish" || pr[0].HW.Password != "calvin" || pr[0].HW.Every != 300 {
		t.Fatalf("probe: %+v", pr)
	}
	a.hwAgentHintLocked(c.Hosts[0], a.status["h1"], ag, time.Now(), s)
	if a.status["h1"].HW != nil {
		t.Fatal("hint cleared")
	}
	x := hwState("Optimal")
	x.Source = "redfish"
	a.applyProbeResultsLocked(c, ag, []report.ProbeResult{{ID: "h1", OK: true, At: time.Now(), HW: x}}, s, time.Now())
	rec := a.agents[hwRecID("c1", "h1")]
	if rec == nil || rec.Via != "SRV-1C" || a.status["h1"].HW == nil || a.status["h1"].HW.Via != "SRV-1C" {
		t.Fatalf("via agent: %+v", rec)
	}
	if pr := a.probesForLocked(c, ag, s, time.Now()); pr[0].HW.Pin != "aa11" {
		t.Fatal("pin goes to the agent")
	}
	// an old agent
	ag.Report.AgentVersion = "1.0.19"
	a.hwAgentHintLocked(c.Hosts[0], a.status["h1"], ag, time.Now(), s)
	if st := a.status["h1"].HW; st == nil || !strings.Contains(st.Error, "1.0.20") {
		t.Fatalf("old agent: %+v", st)
	}
}

func TestHardwareDirectPoll(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "root" || p != "calvin" {
			w.WriteHeader(401)
			return
		}
		ok := map[string]string{"Health": "OK", "State": "Enabled"}
		routes := map[string]interface{}{
			"/redfish/v1":                           map[string]interface{}{"RedfishVersion": "1.6.0", "Systems": map[string]string{"@odata.id": "/redfish/v1/Systems"}},
			"/redfish/v1/Systems":                   map[string]interface{}{"Members": []map[string]string{{"@odata.id": "/redfish/v1/Systems/1"}}},
			"/redfish/v1/Systems/1":                 map[string]interface{}{"Model": "ThinkSystem SR650", "Status": ok, "SimpleStorage": map[string]string{"@odata.id": "/redfish/v1/Systems/1/SimpleStorage"}},
			"/redfish/v1/Systems/1/SimpleStorage":   map[string]interface{}{"Members": []map[string]string{{"@odata.id": "/redfish/v1/Systems/1/SimpleStorage/0"}}},
			"/redfish/v1/Systems/1/SimpleStorage/0": map[string]interface{}{"Id": "0", "Name": "RAID 930-8i", "Status": ok, "Devices": []map[string]interface{}{{"Name": "Drive 0", "Status": map[string]string{"Health": "Critical", "State": "Enabled"}}}},
		}
		v, found := routes[strings.TrimSuffix(r.URL.Path, "/")]
		if !found {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(v)
	}))
	defer srv.Close()
	a := newTestApp(t)
	h := &Host{ID: "h1", Name: "XCC", Kind: "bmc", Conn: "direct", Address: strings.TrimPrefix(srv.URL, "https://"), Enabled: true, HW: true, Login: "root", Password: "calvin"}
	cleanHost(h)
	if h.HWKind != "redfish" {
		t.Fatalf("bmc → redfish: %q", h.HWKind)
	}
	c := &Client{ID: "c1", Name: "Ромашка", Hosts: []*Host{h}}
	a.mu.Lock()
	a.data.Clients = []*Client{c}
	a.status["h1"] = &HostStatus{State: "up", hwBusy: true}
	a.mu.Unlock()
	a.runHW(c, *h)
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.agents[hwRecID("c1", "h1")]
	if rec == nil || rec.Report.Hardware == nil || len(rec.Report.Hardware.Disks) != 1 || rec.HWPin == "" || a.status["h1"].hwBusy {
		t.Fatalf("direct poll: %+v %+v", rec, a.status["h1"].HW)
	}
	if !activeKeys(a)["agent:"+rec.ID+":raid:disk:"+rec.Report.Hardware.Disks[0].ID] {
		t.Fatalf("failed drive alert: %v", activeKeys(a))
	}
}

func TestCleanHostHW(t *testing.T) {
	h := &Host{HW: false, HWKind: "ssh", HWPort: 2222, HWAddr: "x"}
	cleanHost(h)
	if h.HWKind != "" || h.HWPort != 0 || h.HWAddr != "" {
		t.Fatalf("off: %+v", h)
	}
	h = &Host{HW: true, HWKind: "ssh", HWPort: 22, HWEvery: 1}
	cleanHost(h)
	if h.HWPort != 0 || h.HWEvery != 2 {
		t.Fatalf("defaults: %+v", h)
	}
	h = &Host{HW: true, Kind: "esxi", HWKind: "bogus", HWPort: 443}
	cleanHost(h)
	if h.HWKind != "esxi" || h.HWPort != 0 || hwEvery(h) != 300 {
		t.Fatalf("esxi: %+v", h)
	}
	if f := uuidForms("4231A2B3-1C2D-3E4F-5A6B-7C8D9E0F1A2B"); len(f) != 2 || f[1] != "b3a23142-2d1c-4f3e-5a6b-7c8d9e0f1a2b" {
		t.Fatalf("uuid forms: %v", f)
	}
}

// TestHWPollNowViaAgent — «⭯ Опросить сейчас» для узлов «через агента» (1.0.251):
// панель отправляет агенту-опылителю команду poll-hw (агент достучится из сети
// клиента, где панель часто не может — esxi.avt.local), вместо прямого опроса
// из сети панели. Запасной путь (агент не на связи / правило не доставлено /
// старый агент) — прежний опрос панелью.
func TestHWPollNowViaAgent(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	h := &Host{ID: "h1", Name: "ESXi", Conn: "agent", Address: "10.255.255.1", HW: true, HWKind: "esxi", Login: "root", Password: "pw", Enabled: true, Agent: "poller"}
	c := &Client{ID: "c1", Name: "Клиент", Hosts: []*Host{h}}
	a.data.Clients = append(a.data.Clients, c)
	a.agents = map[string]*AgentRec{
		"hw1": {ID: "hw1", ClientID: "c1", Source: "hardware", HostID: "h1", Hostname: "esxi", LastSeen: now},
		"a1": {ID: "a1", ClientID: "c1", Hostname: "poller", LastSeen: now,
			Report: &report.Report{AgentVersion: "1.0.251", CommandsEnabled: true}},
	}
	a.status[h.ID] = &HostStatus{State: "up"}

	w := httptest.NewRecorder()
	a.apiHWPollNow(w, "hw1")
	if w.Code != 200 {
		t.Fatalf("код %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"via":"agent"`) {
		t.Fatalf("via: %s", w.Body.String())
	}
	a.mu.RLock()
	cmds := a.agents["a1"].Commands
	a.mu.RUnlock()
	if len(cmds) != 1 || cmds[0].Action != "poll-hw" || cmds[0].Arg != "h1" {
		t.Fatalf("команда не поставлена: %+v", cmds)
	}

	// старый агент (не понимает poll-hw) → панельный опрос
	a.agents["a1"].Report.AgentVersion = "1.0.200"
	w = httptest.NewRecorder()
	a.apiHWPollNow(w, "hw1")
	if !strings.Contains(w.Body.String(), `"via":"panel"`) {
		t.Fatalf("старый агент: %s", w.Body.String())
	}

	// агент не на связи → панельный опрос, команда агенту не ставится
	a.agents["a1"].Report.AgentVersion = "1.0.251"
	a.agents["a1"].LastSeen = now.Add(-time.Hour)
	w = httptest.NewRecorder()
	a.apiHWPollNow(w, "hw1")
	if !strings.Contains(w.Body.String(), `"via":"panel"`) {
		t.Fatalf("агент офлайн: %s", w.Body.String())
	}
	a.mu.RLock()
	cmds = a.agents["a1"].Commands
	a.mu.RUnlock()
	if len(cmds) != 1 {
		t.Fatalf("офлайн-агенту не нужна команда: %+v", cmds)
	}
}

// hwPollViaAgent: dev-сборки и агенты 1.0.251+ понимают poll-hw.
func TestHWPollViaAgentVersion(t *testing.T) {
	for v, want := range map[string]bool{"": true, "dev": true, "0.0.0": true, "1.0.250": false, "1.0.251": true, "1.1.0": true} {
		if got := hwPollViaAgent(v); got != want {
			t.Fatalf("hwPollViaAgent(%q) = %v, надо %v", v, got, want)
		}
	}
}

// TestTLSCertAlert — срок TLS-сертификата HTTPS-зонда (1.0.252): пороги
// «Сроков» (умолчание 30/7), свежий сертификат снимает тревогу.
func TestTLSCertAlert(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	c := &Client{ID: "c1", Name: "Клиент"}
	a.data.Clients = append(a.data.Clients, c)
	h := Host{ID: "h1", Name: "site", Address: "example.test"}
	d10, d5, dExp, d45 := 10, 5, -3, 45
	mk := func(d *int) []report.Check { return []report.Check{{Name: "http", OK: true, CertDays: d}} }

	a.mu.Lock()
	a.tlsCertAlertLocked(c, h, mk(&d10), now)
	a.mu.Unlock()
	if al := activeAlert(a, "tls:h1"); al == nil || al.Severity != "warning" {
		t.Fatalf("10 дн: %+v", al)
	}
	a.mu.Lock()
	a.tlsCertAlertLocked(c, h, mk(&d5), now)
	a.mu.Unlock()
	if al := activeAlert(a, "tls:h1"); al == nil || al.Severity != "critical" {
		t.Fatalf("5 дн: %+v", al)
	}
	a.mu.Lock()
	a.tlsCertAlertLocked(c, h, mk(&dExp), now)
	a.mu.Unlock()
	al := activeAlert(a, "tls:h1")
	if al == nil || al.Severity != "critical" || !strings.Contains(al.Message, "истёк") {
		t.Fatalf("истёкший: %+v", al)
	}
	// сертификат обновлён (дней больше порога «Сроков», 30) → тревога снята
	a.mu.Lock()
	a.tlsCertAlertLocked(c, h, mk(&d45), now)
	a.mu.Unlock()
	if al := activeAlert(a, "tls:h1"); al != nil {
		t.Fatalf("тревога не снята: %+v", al)
	}
	// проверка без данных сертификата (HTTPS убрали) → тоже снята
	a.mu.Lock()
	a.tlsCertAlertLocked(c, h, mk(nil), now)
	a.mu.Unlock()
	if al := activeAlert(a, "tls:h1"); al != nil {
		t.Fatalf("тревога без данных: %+v", al)
	}
}

func TestGuestIPv4(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"127.0.0.1,10.0.0.5":         "10.0.0.5",
		"fe80::1,2001:db8::5":        "2001:db8::5",
		"169.254.1.1,192.168.1.7/24": "192.168.1.7",
	} {
		var ips []string
		if in != "" {
			ips = strings.Split(in, ",")
		}
		if got := guestIPv4(ips); got != want {
			t.Errorf("%q: %q, надо %q", in, got, want)
		}
	}
}
