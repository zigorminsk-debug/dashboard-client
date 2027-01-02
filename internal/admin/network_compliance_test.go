package admin

import (
	"bufio"
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClientNetworkDeviceRegistrationAndSyslog(t *testing.T) {
	c := &Client{ID: "client-1"}
	a := &App{data: &dataFile{Clients: []*Client{c}}, saveCh: make(chan struct{}, 1)}
	req := httptest.NewRequest("POST", "/api/clients/client-1/network-devices", bytes.NewBufferString("{\"name\":\"edge\",\"kind\":\"mikrotik\",\"address\":\"192.0.2.1\",\"model\":\"RB5009\",\"version\":\"7.15\"}"))
	rec := httptest.NewRecorder()
	a.apiClientNetworkDevice(rec, req, c.ID, "")
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(c.NetworkDevices) != 1 {
		t.Fatalf("devices=%d", len(c.NetworkDevices))
	}
	a.storeMikroTikSyslog("192.0.2.1", "firewall,info input: in:ether1 src-address=198.51.100.10")
	if len(a.netLogs[c.ID]) != 1 {
		t.Fatalf("logs=%d", len(a.netLogs[c.ID]))
	}
	if a.netLogs[c.ID][0].Hash == "" || a.netLogs[c.ID][0].DeviceID != c.NetworkDevices[0].ID {
		t.Fatal("missing hash or device link")
	}
}

func TestSyslogIgnoresUnregisteredSource(t *testing.T) {
	c := &Client{ID: "client-1"}
	a := &App{data: &dataFile{Clients: []*Client{c}}}
	a.storeMikroTikSyslog("192.0.2.99", "untrusted message")
	if len(a.netLogs[c.ID]) != 0 {
		t.Fatal("unregistered source was stored")
	}
}

func TestComplianceAssetIsNotAutoVerified(t *testing.T) {
	c := &Client{ID: "client-1"}
	a := &App{data: &dataFile{Clients: []*Client{c}}, saveCh: make(chan struct{}, 1)}
	req := httptest.NewRequest("POST", "/api/clients/client-1/compliance-assets", bytes.NewBufferString("{\"category\":\"СЗИ\",\"name\":\"Пример продукта\",\"certificateNumber\":\"CERT-123\",\"certificateExpiry\":\"2030-01-01\",\"documentUrl\":\"https://example.test/cert.pdf\"}"))
	rec := httptest.NewRecorder()
	a.apiClientComplianceAsset(rec, req, c.ID, "")
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(c.ComplianceAssets) != 1 || c.ComplianceAssets[0].Status != "не проверено" {
		t.Fatal("asset was not kept unverified")
	}
}

func TestComplianceAssetRejectsInvalidDocumentURL(t *testing.T) {
	c := &Client{ID: "client-1"}
	a := &App{data: &dataFile{Clients: []*Client{c}}}
	req := httptest.NewRequest("POST", "/api/clients/client-1/compliance-assets", bytes.NewBufferString("{\"category\":\"СЗИ\",\"name\":\"Продукт\",\"documentUrl\":\"javascript:alert(1)\"}"))
	rec := httptest.NewRecorder()
	a.apiClientComplianceAsset(rec, req, c.ID, "")
	if rec.Code != 400 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNetworkDeviceIPCannotBeAmbiguousAcrossClients(t *testing.T) {
	c1 := &Client{ID: "client-1"}
	c2 := &Client{ID: "client-2", NetworkDevices: []NetworkDevice{{ID: "existing", Kind: "mikrotik", Address: "192.0.2.10"}}}
	a := &App{data: &dataFile{Clients: []*Client{c1, c2}}}
	req := httptest.NewRequest("POST", "/api/clients/client-1/network-devices", bytes.NewBufferString("{\"name\":\"edge\",\"kind\":\"mikrotik\",\"address\":\"192.0.2.10\"}"))
	rec := httptest.NewRecorder()
	a.apiClientNetworkDevice(rec, req, c1.ID, "")
	if rec.Code != 409 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(c1.NetworkDevices) != 0 {
		t.Fatal("ambiguous device was registered")
	}
}

func TestInspectRouterConfigLinesCountsEvidenceOnly(t *testing.T) {
	lines := []string{
		"/ip firewall filter add action=drop chain=input comment=default",
		"/ip firewall filter add action=accept chain=forward connection-state=established",
		"/ip firewall nat add action=masquerade chain=srcnat",
		"/system logging action add name=remote target=remote remote=192.0.2.20",
		"/system logging add action=remote topics=firewall",
		"/system ntp client set enabled=yes",
		"/interface wireguard add name=wg0",
		"/ip service set www disabled=yes",
	}
	got := inspectRouterConfigLines(lines)
	if got.FirewallFilter != 2 || got.InputRules != 1 || got.ForwardRules != 1 || got.NATRules != 1 || got.RemoteSyslog != 1 || got.FirewallLogging != 1 || got.NTP != 1 || got.VPN != 1 || got.ManagementServices != 1 {
		t.Fatalf("unexpected indicators: %+v", got)
	}
}

func TestSyslogRateLimitForRegisteredDevice(t *testing.T) {
	c := &Client{ID: "client-1", NetworkDevices: []NetworkDevice{{ID: "router-1", Kind: "mikrotik", Address: "192.0.2.1"}}}
	a := &App{data: &dataFile{Clients: []*Client{c}}}
	for i := 0; i < maxSyslogPerSecond+20; i++ {
		a.storeMikroTikSyslog("192.0.2.1", "firewall test")
	}
	if len(a.netLogs[c.ID]) != maxSyslogPerSecond {
		t.Fatalf("stored %d events, want %d", len(a.netLogs[c.ID]), maxSyslogPerSecond)
	}
}

func TestViewRoleCannotMutateComplianceInventory(t *testing.T) {
	c1 := &Client{ID: "client-1"}
	a := &App{data: &dataFile{Clients: []*Client{c1}}}
	req := httptest.NewRequest("POST", "/api/clients/client-1/compliance-assets", bytes.NewBufferString("{\"category\":\"СЗИ\",\"name\":\"Продукт\"}"))
	req.Header.Set("X-NM-Role", "view")
	rec := httptest.NewRecorder()
	a.apiClientComplianceAsset(rec, req, c1.ID, "")
	if rec.Code != 403 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(c1.ComplianceAssets) != 0 {
		t.Fatal("view role changed inventory")
	}
}

func TestCertificateExpiryDateIsInclusive(t *testing.T) {
	x := ComplianceAsset{CertificateNumber: "CERT-1", CertificateExpiry: "2027-01-02"}
	if got := x.certificateState(time.Date(2027, 1, 2, 23, 59, 0, 0, time.UTC)); got != "срок по записи не истёк; подлинность и область действия не проверены" {
		t.Fatalf("same-day expiry should remain valid for the date, got %q", got)
	}
	if got := x.certificateState(time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC)); got != "указанный срок истёк; документ не проверен" {
		t.Fatalf("past expiry date should be flagged, got %q", got)
	}
}

func TestSyslogPRIParsing(t *testing.T) {
	facility, severity := syslogPRI("<134>1 2027-01-02T10:00:00Z host app 123 ID47 - test")
	if facility != 16 || severity != 6 {
		t.Fatalf("got facility=%d severity=%d", facility, severity)
	}
	facility, severity = syslogPRI("plain message")
	if facility != -1 || severity != -1 {
		t.Fatalf("plain message should have unknown PRI, got %d/%d", facility, severity)
	}
}

func TestSyslogAcceptsAllRegisteredEquipmentKinds(t *testing.T) {
	kinds := []string{"router", "switch", "nas", "camera", "nvr", "ip_pbx", "ip_phone"}
	for i, kind := range kinds {
		ip := "192.0.2." + strconv.Itoa(i+1)
		c := &Client{ID: "client-" + kind, Hosts: []*Host{{ID: "host-" + kind, Kind: kind, Address: ip}}}
		a := &App{data: &dataFile{Clients: []*Client{c}}}
		a.storeSyslog(ip, "<134>device event", "udp")
		if len(a.netLogs[c.ID]) != 1 {
			t.Fatalf("kind %s: logs=%d", kind, len(a.netLogs[c.ID]))
		}
		if a.netLogs[c.ID][0].DeviceID != "host:host-"+kind || a.netLogs[c.ID][0].Facility != 16 || a.netLogs[c.ID][0].Severity != 6 {
			t.Fatalf("kind %s: unexpected log metadata: %+v", kind, a.netLogs[c.ID][0])
		}
	}
}

func TestReadSyslogFrameRFC6587AndLine(t *testing.T) {
	payload := "<134>1 2027-01-02T10:00:00Z host app 1 ID47 - test"
	stream := strconv.Itoa(len(payload)) + " " + payload + "<13>legacy message\n"
	r := bufio.NewReader(strings.NewReader(stream))
	first, err := readSyslogFrame(r)
	if err != nil || string(first) != payload {
		t.Fatalf("octet-counted frame=%q err=%v", first, err)
	}
	second, err := readSyslogFrame(r)
	if err != nil || string(second) != "<13>legacy message" {
		t.Fatalf("line frame=%q err=%v", second, err)
	}
}

func TestReadSyslogFrameRejectsOversize(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(strconv.Itoa(maxSyslogMessage+1) + " <134>"))
	if _, err := readSyslogFrame(r); err == nil {
		t.Fatal("oversized octet-counted frame must be rejected")
	}
}

// Syslog of 1.0.310–1.0.319 lived inside data.json: it moves to
// networklogs.json and data.json no longer carries it.
func TestNetworkLogsMoveOutOfDataFile(t *testing.T) {
	// not t.TempDir: New opens netmonitor.log, and Windows cannot delete an
	// open file (same as newTestApp)
	dir, err := os.MkdirTemp("", "nmnetlogs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	c := &Client{ID: "client-1", Name: "Клиент", NetworkLogs: []NetworkLog{{SourceIP: "192.0.2.1", Message: "old", Hash: "h"}}}
	if err := saveData(dir, &dataFile{Version: dataVersion, Clients: []*Client{c}}); err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{DataDir: dir, Dev: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := a.netLogs["client-1"]; len(got) != 1 || got[0].Message != "old" {
		t.Fatalf("legacy logs not moved: %+v", got)
	}
	if len(a.data.Clients[0].NetworkLogs) != 0 {
		t.Fatal("the client must not keep the logs")
	}
	b, err := os.ReadFile(filepath.Join(dir, networkLogsFile))
	if err != nil || !strings.Contains(string(b), `"old"`) {
		t.Fatalf("networklogs.json: %v %s", err, b)
	}
	a.mu.RLock()
	_ = saveData(dir, a.data)
	a.mu.RUnlock()
	d, _ := os.ReadFile(filepath.Join(dir, "data.json"))
	if strings.Contains(string(d), "networkLogs") {
		t.Fatal("data.json still has Syslog")
	}
	// a new message marks the store dirty and does not ask for data.json
	a.data.Clients[0].NetworkDevices = []NetworkDevice{{ID: "d", Kind: "router", Address: "192.0.2.1"}}
	for len(a.saveCh) > 0 {
		<-a.saveCh
	}
	a.storeSyslog("192.0.2.1", "<134>new", "udp")
	if len(a.saveCh) != 0 || !a.netLogsDirty {
		t.Fatal("Syslog must not rewrite data.json on every message")
	}
	a.saveNetLogs()
	b, _ = os.ReadFile(filepath.Join(dir, networkLogsFile))
	if !strings.Contains(string(b), `new"`) { // JSON escapes < and >
		t.Fatal("saveNetLogs did not write the new message")
	}
}

// The client form carries an old copy of the compliance registers: saving
// it must not bring back deleted records; a new client cannot bring its own.
func TestClientSaveKeepsComplianceRegisters(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Клиент", ComplianceAssets: []ComplianceAsset{{ID: "x", Name: "KES"}}, NetworkDevices: []NetworkDevice{{ID: "d", Address: "192.0.2.1"}}}
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, c)
	a.mu.Unlock()
	post := func(body string) {
		rec := httptest.NewRecorder()
		a.apiRouter(rec, httptest.NewRequest("POST", "/api/clients", bytes.NewBufferString(body)))
		if rec.Code != 200 {
			t.Fatalf("status=%d %s", rec.Code, rec.Body.String())
		}
	}
	post(`{"id":"c1","name":"Клиент","complianceAssets":[],"networkDevices":[{"id":"evil","address":"198.51.100.1"}]}`)
	a.mu.RLock()
	got := a.findClient("c1")
	if len(got.ComplianceAssets) != 1 || len(got.NetworkDevices) != 1 || got.NetworkDevices[0].ID != "d" {
		a.mu.RUnlock()
		t.Fatalf("registers changed by the client form: %+v %+v", got.ComplianceAssets, got.NetworkDevices)
	}
	a.mu.RUnlock()
	post(`{"name":"Новый","networkDevices":[{"id":"evil","address":"198.51.100.1"}]}`)
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, x := range a.data.Clients {
		if x.Name == "Новый" && len(x.NetworkDevices) != 0 {
			t.Fatal("a new client must not bring unvalidated Syslog devices")
		}
	}
}
