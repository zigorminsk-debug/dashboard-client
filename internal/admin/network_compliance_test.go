package admin

import (
 "bytes"
 "bufio"
 "net/http/httptest"
 "strings"
 "testing"
 "strconv"
 "time"
)

func TestClientNetworkDeviceRegistrationAndSyslog(t *testing.T) {
 c := &Client{ID:"client-1"}
 a := &App{data:&dataFile{Clients:[]*Client{c}}, saveCh:make(chan struct{},1)}
 req := httptest.NewRequest("POST","/api/clients/client-1/network-devices",bytes.NewBufferString("{\"name\":\"edge\",\"kind\":\"mikrotik\",\"address\":\"192.0.2.1\",\"model\":\"RB5009\",\"version\":\"7.15\"}"))
 rec := httptest.NewRecorder()
 a.apiClientNetworkDevice(rec,req,c.ID,"")
 if rec.Code != 200 { t.Fatalf("status=%d body=%s",rec.Code,rec.Body.String()) }
 if len(c.NetworkDevices)!=1 { t.Fatalf("devices=%d",len(c.NetworkDevices)) }
 a.storeMikroTikSyslog("192.0.2.1","firewall,info input: in:ether1 src-address=198.51.100.10")
 if len(c.NetworkLogs)!=1 { t.Fatalf("logs=%d",len(c.NetworkLogs)) }
 if c.NetworkLogs[0].Hash=="" || c.NetworkLogs[0].DeviceID!=c.NetworkDevices[0].ID { t.Fatal("missing hash or device link") }
}

func TestSyslogIgnoresUnregisteredSource(t *testing.T) {
 c:=&Client{ID:"client-1"}; a:=&App{data:&dataFile{Clients:[]*Client{c}}}
 a.storeMikroTikSyslog("192.0.2.99","untrusted message")
 if len(c.NetworkLogs)!=0 { t.Fatal("unregistered source was stored") }
}

func TestComplianceAssetIsNotAutoVerified(t *testing.T) {
 c:=&Client{ID:"client-1"}; a:=&App{data:&dataFile{Clients:[]*Client{c}},saveCh:make(chan struct{},1)}
 req:=httptest.NewRequest("POST","/api/clients/client-1/compliance-assets",bytes.NewBufferString("{\"category\":\"СЗИ\",\"name\":\"Пример продукта\",\"certificateNumber\":\"CERT-123\",\"certificateExpiry\":\"2030-01-01\",\"documentUrl\":\"https://example.test/cert.pdf\"}"))
 rec:=httptest.NewRecorder(); a.apiClientComplianceAsset(rec,req,c.ID,"")
 if rec.Code!=200 { t.Fatalf("status=%d body=%s",rec.Code,rec.Body.String()) }
 if len(c.ComplianceAssets)!=1 || c.ComplianceAssets[0].Status!="не проверено" { t.Fatal("asset was not kept unverified") }
}

func TestComplianceAssetRejectsInvalidDocumentURL(t *testing.T) {
 c:=&Client{ID:"client-1"}; a:=&App{data:&dataFile{Clients:[]*Client{c}}}
 req:=httptest.NewRequest("POST","/api/clients/client-1/compliance-assets",bytes.NewBufferString("{\"category\":\"СЗИ\",\"name\":\"Продукт\",\"documentUrl\":\"javascript:alert(1)\"}"))
 rec:=httptest.NewRecorder(); a.apiClientComplianceAsset(rec,req,c.ID,"")
 if rec.Code!=400 { t.Fatalf("status=%d body=%s",rec.Code,rec.Body.String()) }
}

func TestNetworkDeviceIPCannotBeAmbiguousAcrossClients(t *testing.T) {
 c1 := &Client{ID:"client-1"}
 c2 := &Client{ID:"client-2", NetworkDevices:[]NetworkDevice{{ID:"existing",Kind:"mikrotik",Address:"192.0.2.10"}}}
 a := &App{data:&dataFile{Clients:[]*Client{c1,c2}}}
 req := httptest.NewRequest("POST","/api/clients/client-1/network-devices",bytes.NewBufferString("{\"name\":\"edge\",\"kind\":\"mikrotik\",\"address\":\"192.0.2.10\"}"))
 rec := httptest.NewRecorder()
 a.apiClientNetworkDevice(rec,req,c1.ID,"")
 if rec.Code != 409 { t.Fatalf("status=%d body=%s",rec.Code,rec.Body.String()) }
 if len(c1.NetworkDevices)!=0 { t.Fatal("ambiguous device was registered") }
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
 if got.FirewallFilter!=2 || got.InputRules!=1 || got.ForwardRules!=1 || got.NATRules!=1 || got.RemoteSyslog!=1 || got.FirewallLogging!=1 || got.NTP!=1 || got.VPN!=1 || got.ManagementServices!=1 {
  t.Fatalf("unexpected indicators: %+v",got)
 }
}

func TestSyslogRateLimitForRegisteredDevice(t *testing.T) {
 c := &Client{ID:"client-1",NetworkDevices:[]NetworkDevice{{ID:"router-1",Kind:"mikrotik",Address:"192.0.2.1"}}}
 a := &App{data:&dataFile{Clients:[]*Client{c}}}
 for i:=0;i<maxSyslogPerSecond+20;i++ { a.storeMikroTikSyslog("192.0.2.1","firewall test") }
 if len(c.NetworkLogs)!=maxSyslogPerSecond { t.Fatalf("stored %d events, want %d",len(c.NetworkLogs),maxSyslogPerSecond) }
}

func TestViewRoleCannotMutateComplianceInventory(t *testing.T) {
 c1 := &Client{ID:"client-1"}
 a := &App{data:&dataFile{Clients:[]*Client{c1}}}
 req := httptest.NewRequest("POST","/api/clients/client-1/compliance-assets",bytes.NewBufferString("{\"category\":\"СЗИ\",\"name\":\"Продукт\"}"))
 req.Header.Set("X-NM-Role","view")
 rec := httptest.NewRecorder()
 a.apiClientComplianceAsset(rec,req,c1.ID,"")
 if rec.Code != 403 { t.Fatalf("status=%d body=%s",rec.Code,rec.Body.String()) }
 if len(c1.ComplianceAssets)!=0 { t.Fatal("view role changed inventory") }
}

func TestCertificateExpiryDateIsInclusive(t *testing.T) {
 x := ComplianceAsset{CertificateNumber:"CERT-1",CertificateExpiry:"2027-01-02"}
 if got := x.certificateState(time.Date(2027,1,2,23,59,0,0,time.UTC)); got != "срок по записи не истёк; подлинность и область действия не проверены" {
  t.Fatalf("same-day expiry should remain valid for the date, got %q",got)
 }
 if got := x.certificateState(time.Date(2027,1,3,0,0,0,0,time.UTC)); got != "указанный срок истёк; документ не проверен" {
  t.Fatalf("past expiry date should be flagged, got %q",got)
 }
}

func TestSyslogPRIParsing(t *testing.T) {
	facility, severity := syslogPRI("<134>1 2027-01-02T10:00:00Z host app 123 ID47 - test")
	if facility != 16 || severity != 6 { t.Fatalf("got facility=%d severity=%d", facility, severity) }
	facility, severity = syslogPRI("plain message")
	if facility != -1 || severity != -1 { t.Fatalf("plain message should have unknown PRI, got %d/%d", facility, severity) }
}

func TestSyslogAcceptsAllRegisteredEquipmentKinds(t *testing.T) {
	kinds := []string{"router", "switch", "nas", "camera", "nvr", "ip_pbx", "ip_phone"}
	for i, kind := range kinds {
		ip := "192.0.2." + strconv.Itoa(i+1)
		c := &Client{ID:"client-" + kind, Hosts:[]*Host{{ID:"host-" + kind, Kind:kind, Address:ip}}}
		a := &App{data:&dataFile{Clients:[]*Client{c}}}
		a.storeSyslog(ip, "<134>device event", "udp")
		if len(c.NetworkLogs) != 1 { t.Fatalf("kind %s: logs=%d", kind, len(c.NetworkLogs)) }
		if c.NetworkLogs[0].DeviceID != "host:host-" + kind || c.NetworkLogs[0].Facility != 16 || c.NetworkLogs[0].Severity != 6 {
			t.Fatalf("kind %s: unexpected log metadata: %+v", kind, c.NetworkLogs[0])
		}
	}
}

func TestReadSyslogFrameRFC6587AndLine(t *testing.T) {
	payload:="<134>1 2027-01-02T10:00:00Z host app 1 ID47 - test"
	stream:=strconv.Itoa(len(payload))+" "+payload+"\n<13>legacy message\n"
	r:=bufio.NewReader(strings.NewReader(stream))
	first,err:=readSyslogFrame(r)
	if err!=nil || string(first)!=payload { t.Fatalf("octet-counted frame=%q err=%v",first,err) }
	second,err:=readSyslogFrame(r)
	if err!=nil || string(second)!="<13>legacy message" { t.Fatalf("line frame=%q err=%v",second,err) }
}

func TestReadSyslogFrameRejectsOversize(t *testing.T) {
	r:=bufio.NewReader(strings.NewReader(strconv.Itoa(maxSyslogMessage+1)+" <134>"))
	if _,err:=readSyslogFrame(r); err==nil { t.Fatal("oversized octet-counted frame must be rejected") }
}
