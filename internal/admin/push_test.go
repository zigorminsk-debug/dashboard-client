package admin

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Группы пушей (push_cats.go): «Ошибки серверов» по коду панели —
// диски, процессор, память, ESXi, Hyper-V, Vinchin.
func TestPushCatOf(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "СМ", Hosts: []*Host{
		{ID: "h1", Name: "esxi", Kind: "esxi", Address: "192.168.36.5"},
		{ID: "h2", Name: "hv", Kind: "server", Address: "192.168.36.10"},
		{ID: "h3", Name: "1c", Kind: "server", Address: "srv1c.sm-group.local"},
		{ID: "h4", Name: "hvname", Kind: "server", Address: "srv-hv01.sm-group.local"},
		{ID: "h5", Name: "esxi-hw", Kind: "server", Address: "192.168.36.6", HW: true, HWKind: "esxi"},
	}}}
	a.agents["ag1"] = &AgentRec{ID: "ag1", ClientID: "c1", Hostname: "SRV-HV01", Report: &report.Report{Hostname: "SRV-HV01", IPs: []string{"192.168.36.10"},
		HyperV:   &report.HyperV{},
		Backups:  []report.Backup{{Name: "Job1", Kind: "vinchin"}, {Name: "Folder", Kind: "folder"}},
		Hardware: &report.Hardware{Sensors: []report.HWSensor{{ID: "s1", Name: "CPU1 Temp", Kind: "temperature"}, {ID: "s2", Name: "DIMM A1", Kind: "memory"}, {ID: "s3", Name: "Fan1", Kind: "fan"}, {ID: "s4", Name: "Inlet Temp", Kind: "temperature"}}}}}
	a.agents["ag2"] = &AgentRec{ID: "ag2", ClientID: "c1", Hostname: "SRV-1C", Report: &report.Report{Hostname: "SRV-1C"}}
	a.agents["hw1"] = &AgentRec{ID: "hw1", ClientID: "c1", Source: "hardware", HostID: "h1"}
	a.mu.Unlock()
	cases := []struct{ key, title, want string }{
		{"host:h1", "", "esxidown"},
		{"host:h5", "", "esxidown"},
		{"host:h2", "", "hvdown"},
		{"host:h4", "", "hvdown"},
		{"host:h3", "", "hosts"},
		{"agent:hw1:offline", "", "esxidown"},
		{"agent:ag1:offline", "", "hvdown"},
		{"agent:ag2:offline", "", "offline"},
		{"agent:ag1:hv", "", "hvdown"},
		{"agent:ag1:backup:Job1", "", "vinchin"},
		{"agent:ag1:backup:Folder", "", "backups"},
		{"agent:ag1:smart:PhysicalDrive0X1", "", "srvdisk"},
		{"agent:hw1:raid:vol:1", "", "srvdisk"},
		{"agent:hw1:raid:ds:datastore1", "", "srvdisk"},
		{"agent:ag1:temp:disk0", "", "srvdisk"},
		{"agent:ag1:evt:disk:2026-12-26T06:00:00Z", "", "srvdisk"},
		{"agent:ag1:hwsensor:s1", "", "srvcpu"},
		{"agent:ag1:hwsensor:s2", "", "srvram"},
		{"agent:ag1:hwsensor:s3", "", "smart"},
		{"agent:ag1:hwsensor:s4", "", "smart"},
		{"agent:ag1:hwsensor:gone", "SRV-HV01: оборудование сервера: память — DIMM B2", "srvram"},
		{"agent:ag1:hwsensor:gone2", "SRV-HV01: оборудование сервера: процессор — CPU2", "srvcpu"},
		{"agent:ag1:cpu", "", "load"},
		{"agent:ag1:disk:C:", "", "disks"},
		{"call:x", "", "calls"},
		{"local:internet", "", "other"},
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, c := range cases {
		if got := a.pushCatOfLocked(&Alert{Key: c.key, Title: c.title}); got != c.want {
			t.Errorf("%s: got %q, want %q", c.key, got, c.want)
		}
	}
	ids := map[string]bool{}
	for _, c := range pushCats() {
		if ids[c.ID] {
			t.Errorf("duplicate push category %q", c.ID)
		}
		ids[c.ID] = true
	}
	if len(ids) != len(checkCats)+len(pushServerCats)+3 {
		t.Errorf("categories: %v", ids)
	}
}

func TestPushWanted(t *testing.T) {
	p := PushSettings{Enabled: true}
	// по умолчанию — только «Ошибки серверов», любой важности
	if !pushWanted(p, "srvram", "warning", false) || !pushWanted(p, "vinchin", "critical", false) {
		t.Error("server errors must be pushed by default")
	}
	if pushWanted(p, "hosts", "critical", false) || pushWanted(p, "calls", "warning", false) || pushWanted(p, "other", "critical", false) {
		t.Error("other groups are off by default")
	}
	if pushWanted(p, "srvdisk", "critical", true) {
		t.Error("recovery is off by default")
	}
	p.Cats, p.CatsSet = []string{"hosts", "calls"}, true
	if !pushWanted(p, "hosts", "critical", false) || pushWanted(p, "hosts", "warning", false) || !pushWanted(p, "calls", "warning", false) {
		t.Error("non-server groups: critical always, warning by switch, calls always")
	}
	if pushWanted(p, "srvdisk", "critical", false) {
		t.Error("unchecked server group must be skipped")
	}
	p.Warning, p.Recovered = true, true
	if !pushWanted(p, "hosts", "warning", false) || !pushWanted(p, "hosts", "critical", true) {
		t.Error("warning/recovered switches")
	}
	p.Cats = []string{}
	if pushWanted(p, "srvdisk", "critical", false) {
		t.Error("all groups unchecked")
	}
}

func TestPushParseNames(t *testing.T) {
	ips, err := pushParseNames("10.8.0.1, 192.168.1.5;100.64.0.2")
	if err != nil || len(ips) != 3 {
		t.Fatalf("got %v %v", ips, err)
	}
	for _, bad := range []string{"8.8.8.8", "example.com", "127.0.0.1"} {
		if _, err := pushParseNames(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

// CA телефона удостоверяет только IP локальных сетей и VPN: сертификат для
// сайта интернета или публичного IP, подписанный им, недействителен.
func TestPushCAConstraints(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	ca, caKey, err := a.pushCALocked()
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf, err := pushLeaf(ca, caKey, []string{"192.168.1.10", "10.8.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	lc, _ := x509.ParseCertificate(leaf.Certificate[0])
	if _, err := lc.Verify(x509.VerifyOptions{Roots: pool, DNSName: "10.8.0.1"}); err != nil {
		t.Fatalf("leaf for VPN IP must verify: %v", err)
	}
	forge := func(dns string, ip net.IP) error {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "x"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		name := dns
		if dns != "" {
			tpl.DNSNames = []string{dns}
		} else {
			tpl.IPAddresses = []net.IP{ip}
			name = ip.String()
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
		if err != nil {
			return nil // refused at creation — also fine
		}
		c, _ := x509.ParseCertificate(der)
		_, err = c.Verify(x509.VerifyOptions{Roots: pool, DNSName: name})
		if err == nil {
			t.Errorf("CA must not vouch for %s", name)
		}
		return err
	}
	forge("www.google.com", nil)
	forge("bank.by", nil)
	forge("", net.ParseIP("8.8.8.8"))
	// сертификат повторно не создаётся
	a.mu.Lock()
	ca2, _, _ := a.pushCALocked()
	a.mu.Unlock()
	if !bytes.Equal(ca.Raw, ca2.Raw) {
		t.Error("CA regenerated")
	}
	if fp := pushCAFingerprint(a.data.Settings.Push.CACert); len(fp) != 95 {
		t.Errorf("fingerprint %q", fp)
	}
}

func TestPushPayload(t *testing.T) {
	al := &Alert{ID: "abc", Key: "host:1", Severity: "critical", Title: "Сервер недоступен", Message: strings.Repeat("длинный текст ", 1000)}
	b := pushPayload(al, "Клиент", false, false)
	if len(b) > 3000 {
		t.Fatalf("payload %d bytes", len(b))
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m["title"].(string), "КРИТИЧНО") || !strings.Contains(m["title"].(string), "Клиент") || m["url"] != "/m/#a=abc" {
		t.Errorf("payload %v", m)
	}
	if !strings.Contains(m["body"].(string), "Сервер недоступен") {
		t.Error("full text expected")
	}
	if pushTopic("a.b-c_d/e") != "ab-c_de" || len(pushTopic(strings.Repeat("x", 50))) != 32 {
		t.Error("topic")
	}
}

func TestPushFirewallArgs(t *testing.T) {
	s := pushFirewallArgs(8767)
	if !strings.Contains(s, "localport=8767") || !strings.Contains(s, "remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10") {
		t.Error(s)
	}
}

func testSub(t *testing.T) map[string]string {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	rand.Read(auth)
	return map[string]string{
		"endpoint": "https://fcm.googleapis.com/fcm/send/test-device",
		"p256dh":   base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()),
		"auth":     base64.RawURLEncoding.EncodeToString(auth),
	}
}

// Подключение телефона: только по одноразовому коду; без токена тревоги не
// отдаются; подписка на чужой адрес (SSRF) отклоняется; ключи и подписки не
// попадают в общие настройки.
func TestPushPairing(t *testing.T) {
	a := newTestApp(t)
	h := a.pushHandler()
	do := func(method, path, tok string, body interface{}) *httptest.ResponseRecorder {
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		r := httptest.NewRequest(method, path, rd)
		r.RemoteAddr = "10.8.0.5:5555"
		if tok != "" {
			r.Header.Set("X-Push-Token", tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", "/m/api/key", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"key"`) {
		t.Fatalf("key: %d %s", w.Code, w.Body)
	}
	sub := testSub(t)
	sub["code"], sub["name"] = "guess", "Pixel"
	if w := do("POST", "/m/api/pair", "", sub); w.Code != 403 {
		t.Fatalf("pair without code: %d", w.Code)
	}
	a.mu.Lock()
	a.push.pairCode, a.push.pairUntil = "CODE-1234567890", time.Now().Add(time.Minute)
	a.mu.Unlock()
	bad := testSub(t)
	bad["code"], bad["endpoint"] = "CODE-1234567890", "https://192.168.1.1/x"
	if w := do("POST", "/m/api/pair", "", bad); w.Code != 400 {
		t.Fatalf("foreign endpoint must be refused: %d", w.Code)
	}
	sub["code"] = "CODE-1234567890"
	w := do("POST", "/m/api/pair", "", sub)
	if w.Code != 200 {
		t.Fatalf("pair: %d %s", w.Code, w.Body)
	}
	var res struct{ Token, ID string }
	json.Unmarshal(w.Body.Bytes(), &res)
	if len(res.Token) < 40 {
		t.Fatalf("token %q", res.Token)
	}
	if w := do("POST", "/m/api/pair", "", sub); w.Code != 403 {
		t.Fatalf("code must be one-time: %d", w.Code)
	}
	if w := do("GET", "/m/api/alerts", "", nil); w.Code != 401 {
		t.Fatalf("alerts without token: %d", w.Code)
	}
	if w := do("GET", "/m/api/alerts", "wrong-token-wrong-token-wrong", nil); w.Code != 401 {
		t.Fatalf("alerts with wrong token: %d", w.Code)
	}
	a.mu.Lock()
	a.alerts = append(a.alerts, &Alert{ID: "al1", Key: "host:h:ping", Severity: "critical", Title: "Роутер недоступен", Active: true, Since: time.Now()},
		&Alert{ID: "al2", Key: "agent:x:smart:disk0", Severity: "critical", Title: "SRV: проблема с диском", Active: true, Since: time.Now()})
	a.mu.Unlock()
	// по умолчанию на телефоне — только «Ошибки серверов»
	w = do("GET", "/m/api/alerts", res.Token, nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "Роутер недоступен") || !strings.Contains(w.Body.String(), "проблема с диском") {
		t.Fatalf("alerts: %d %s", w.Code, w.Body)
	}
	w = do("GET", "/m/api/alerts?all=1", res.Token, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Роутер недоступен") {
		t.Fatalf("all alerts: %d %s", w.Code, w.Body)
	}
	// кнопки на телефоне: «Закрыть» одобряет сработку, «Подтвердить» —
	// подтверждает; неизвестное действие и чужая тревога отклоняются
	if w := do("POST", "/m/api/act", res.Token, map[string]string{"id": "al1", "action": "close"}); w.Code != 200 {
		t.Fatalf("close: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/m/api/act", res.Token, map[string]string{"id": "al2", "action": "ack"}); w.Code != 200 {
		t.Fatalf("ack: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/m/api/act", res.Token, map[string]string{"id": "al1", "action": "rm"}); w.Code != 400 {
		t.Fatalf("unknown action: %d", w.Code)
	}
	if w := do("POST", "/m/api/act", "", map[string]string{"id": "al2", "action": "ack"}); w.Code != 401 {
		t.Fatalf("act without token: %d", w.Code)
	}
	approved, acked := false, false
	a.mu.RLock()
	for _, al := range a.alerts {
		switch al.ID {
		case "al1":
			approved = al.Approved
		case "al2":
			acked = al.Acked
		}
	}
	a.mu.RUnlock()
	if !approved || !acked {
		t.Errorf("actions not applied: approved=%v acked=%v", approved, acked)
	}
	a.mu.RLock()
	dev := a.data.Settings.Push.Devices[0]
	a.mu.RUnlock()
	if dev.TokenHash == res.Token || strings.Contains(dev.TokenHash, res.Token) || dev.AuthEnc == "" || dev.Name != "Pixel" {
		t.Errorf("device stored wrongly: %+v", dev)
	}
	js, _ := json.Marshal(a.settingsJSON())
	if strings.Contains(string(js), "fcm.googleapis.com") || strings.Contains(string(js), a.data.Settings.Push.VAPIDEnc) {
		t.Error("settingsJSON leaks push secrets")
	}
	// телефон не может менять настройки — нет таких методов
	if w := do("POST", "/m/api/settings", res.Token, map[string]bool{"enabled": false}); w.Code != 404 {
		t.Errorf("phone settings: %d", w.Code)
	}
	if w := do("POST", "/m/api/unpair", res.Token, nil); w.Code != 200 {
		t.Fatalf("unpair: %d", w.Code)
	}
	if w := do("GET", "/m/api/alerts", res.Token, nil); w.Code != 401 {
		t.Fatalf("after unpair: %d", w.Code)
	}
}

func TestPushStaticFiles(t *testing.T) {
	a := newTestApp(t)
	h := a.pushHandler()
	for path, f := range pushFiles {
		r := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("Content-Type") != f[1] || w.Body.Len() == 0 {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	r := httptest.NewRequest("GET", "/api/settings", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("panel API must not be reachable on the phone port: %d", w.Code)
	}
}

// view-роль не управляет пушами (общая проверка remoteForbidden).
func TestPushViewRole(t *testing.T) {
	for _, p := range []string{"push", "push/pair", "push/test", "push/remove"} {
		if remoteForbidden(p, "POST", "view") == "" {
			t.Errorf("view role must not POST %s", p)
		}
	}
	if remoteForbidden("push/firewall", "POST", "full") == "" {
		t.Error("firewall only on the server itself")
	}
}

// Точка подключения на рабочем месте (push_relay.go): сертификат выдаёт CA
// сервера на ключ рабочего места; телефон подключается к рабочему месту,
// запросы уходят на сервер по каналу рабочего места.
func TestPushRelay(t *testing.T) {
	srv := newTestApp(t)
	tok := "nm_" + newKey() + newKey()
	srv.mu.Lock()
	srv.data.Settings.RemoteAllow = true
	srv.data.Settings.RemoteUsers = []RemoteUser{{ID: "u1", Name: "Офис 2", Role: "full", TokenHash: hashToken(tok), Created: time.Now()}}
	srv.data.Settings.Push.Enabled = true
	srv.mu.Unlock()
	ts := httptest.NewTLSServer(srv.remoteHandler())
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	base, _ := url.Parse(ts.URL)
	ws := newTestApp(t)
	ws.rc = newRemoteConn(&connInfo{base: base, token: tok, fp: hex.EncodeToString(sum[:])})

	ctx := context.Background()
	cert, err := ws.pushRelayCert(ctx, []string{"192.168.5.10"})
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	ca, _, _ := srv.pushCALocked()
	srv.mu.Unlock()
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "192.168.5.10"}); err != nil {
		t.Fatalf("relay certificate must chain to the server CA: %v", err)
	}
	if _, err := ws.pushRelayCert(ctx, []string{"8.8.8.8"}); err == nil {
		t.Error("public IP must be refused")
	}

	h := pushPhoneHandler(ws.pushRelayAPI, ws.pushRelayCA)
	do := func(method, path, ptok string, body interface{}) *httptest.ResponseRecorder {
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.RemoteAddr = "192.168.5.77:4444"
		r.Header.Set("X-NM-User", "spoofed") // от телефона не принимается
		if ptok != "" {
			r.Header.Set("X-Push-Token", ptok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	srv.mu.Lock()
	srv.push.pairCode, srv.push.pairUntil = "RELAY-CODE-123456", time.Now().Add(time.Minute)
	srv.mu.Unlock()
	sub := testSub(t)
	sub["code"], sub["name"] = "RELAY-CODE-123456", "Galaxy"
	w := do("POST", "/m/api/pair", "", sub)
	if w.Code != 200 {
		t.Fatalf("pair via relay: %d %s", w.Code, w.Body)
	}
	var res struct{ Token string }
	json.Unmarshal(w.Body.Bytes(), &res)
	srv.mu.RLock()
	n := len(srv.data.Settings.Push.Devices)
	srv.mu.RUnlock()
	if n != 1 || res.Token == "" {
		t.Fatalf("device not stored on the server: %d", n)
	}
	if w := do("GET", "/m/api/alerts", res.Token, nil); w.Code != 200 {
		t.Fatalf("alerts via relay: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/m/api/alerts", "wrong-token-wrong-token-wrong", nil); w.Code != 401 {
		t.Fatalf("wrong phone token: %d", w.Code)
	}
	if w := do("GET", "/m/ca.crt", "", nil); w.Code != 200 || w.Header().Get("Content-Type") != "application/x-x509-ca-cert" {
		t.Fatalf("ca via relay: %d", w.Code)
	}
	if w := do("GET", "/m/api/../../api/settings", res.Token, nil); w.Code == 200 {
		t.Fatal("relay must pass only phone methods")
	}
	// рабочее место удалено на сервере: телефон получает 502, а не 401
	// (иначе он решит, что его отключили, и забудет токен)
	srv.mu.Lock()
	srv.data.Settings.RemoteUsers = nil
	srv.mu.Unlock()
	if w := do("GET", "/m/api/alerts", res.Token, nil); w.Code != 502 {
		t.Fatalf("workstation refused: %d", w.Code)
	}
	// «только просмотр» не получает сертификат точки подключения
	srv.mu.Lock()
	srv.data.Settings.RemoteUsers = []RemoteUser{{ID: "u2", Name: "Просмотр", Role: "view", TokenHash: hashToken(tok), Created: time.Now()}}
	srv.mu.Unlock()
	if _, err := ws.pushRelayCert(ctx, []string{"192.168.5.10"}); err == nil {
		t.Error("view role must not get a relay certificate")
	}
}

func TestLocalPushServerMode(t *testing.T) {
	a := newTestApp(t)
	w := httptest.NewRecorder()
	a.apiLocalPush(w, httptest.NewRequest("GET", "/api/local/push", nil), "")
	if w.Code != 400 {
		t.Errorf("server mode: %d", w.Code)
	}
}
