package admin

import (
 "bytes"
 "net/http/httptest"
 "testing"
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
