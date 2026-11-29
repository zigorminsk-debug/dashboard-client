package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func apiCall(t *testing.T, h http.Handler, method, path string, body interface{}, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if b, ok := body.([]byte); ok {
		rd = bytes.NewReader(b)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func routerHandler(a *App) http.Handler { return http.HandlerFunc(a.apiRouter) }

func seedClients(a *App) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.data.Settings.AgentListen = false // no listening sockets in tests
	gw := &Host{ID: "h-gw", Name: "MikroTik", Kind: "router", Conn: "direct", Address: "93.84.120.201", Ping: true, Enabled: true, Login: "admin", Password: "s3cret!"}
	srv := &Host{ID: "h-srv", Name: "Сервер 1С", Kind: "server", Conn: "vpn", VPN: "wireguard", VPNIP: "10.200.15.10", Ping: true, Enabled: true, ParentID: "h-gw", Notes: "1С"}
	a.data.Clients = append(a.data.Clients,
		&Client{ID: "c-1", Name: "Стоматология «Белая улыбка»", AgentKey: "key-one", Hosts: []*Host{gw, srv}, Secrets: "AnyDesk 123"},
		&Client{ID: "c-2", Name: "ИП Ковалёв", AgentKey: "key-two", Hosts: []*Host{{ID: "h-k", Name: "Роутер", Kind: "router", Conn: "direct", Address: "93.84.120.202", Ping: true, Enabled: true}}})
}

func exportFile(t *testing.T, a *App, req map[string]interface{}) []byte {
	t.Helper()
	rec := apiCall(t, routerHandler(a), "POST", "/api/transfer/export", req, nil)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "netmonitor-export-") {
		t.Fatalf("no attachment name: %q", rec.Header().Get("Content-Disposition"))
	}
	return rec.Body.Bytes()
}

func TestTransferEncryptedRoundTrip(t *testing.T) {
	src, dst := newTestApp(t), newTestApp(t)
	seedClients(src)
	dst.mu.Lock()
	dst.data.Settings.AgentListen = false
	dst.mu.Unlock()

	file := exportFile(t, src, map[string]interface{}{"secrets": true, "password": "Минск-2026"})
	if bytes.Contains(file, []byte("s3cret")) || bytes.Contains(file, []byte("93.84.120.201")) {
		t.Fatal("encrypted export must not contain plain data")
	}
	h := routerHandler(dst)
	// no password / wrong password -> 401
	for _, pw := range []string{"", "wrong"} {
		if rec := apiCall(t, h, "POST", "/api/transfer/import", map[string]interface{}{"data": file, "password": pw, "preview": true}, nil); rec.Code != 401 {
			t.Fatalf("password %q: want 401, got %d %s", pw, rec.Code, rec.Body.String())
		}
	}
	rec := apiCall(t, h, "POST", "/api/transfer/import", map[string]interface{}{"data": file, "password": "Минск-2026", "preview": true}, nil)
	var pv struct {
		Encrypted    bool `json:"encrypted"`
		Hosts        int  `json:"hosts"`
		HasPasswords bool `json:"hasPasswords"`
		Clients      []struct {
			Name  string `json:"name"`
			Match string `json:"match"`
			New   int    `json:"new"`
		} `json:"clients"`
	}
	json.Unmarshal(rec.Body.Bytes(), &pv)
	if rec.Code != 200 || !pv.Encrypted || pv.Hosts != 3 || len(pv.Clients) != 2 || !pv.HasPasswords || pv.Clients[0].Match != "" {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body.String())
	}
	rec = apiCall(t, h, "POST", "/api/transfer/import", map[string]interface{}{"data": file, "password": "Минск-2026"}, nil)
	var res importResult
	json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != 200 || res.Added != 2 || res.HostsAdded != 3 {
		t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
	}
	dst.mu.RLock()
	c := dst.findClientByName("Стоматология «Белая улыбка»")
	var gw, srv *Host
	if c != nil {
		for _, x := range c.Hosts {
			if x.Name == "MikroTik" {
				gw = x
			} else {
				srv = x
			}
		}
	}
	dst.mu.RUnlock()
	if c == nil || gw == nil || srv == nil {
		t.Fatal("client or hosts missing after import")
	}
	if gw.Password != "s3cret!" || c.Secrets != "AnyDesk 123" {
		t.Fatalf("secrets not transferred: %q %q", gw.Password, c.Secrets)
	}
	if srv.ParentID != gw.ID {
		t.Fatalf("dependency lost: parent %q, gw %q", srv.ParentID, gw.ID)
	}

	// the same file again: everything matches, nothing is duplicated
	rec = apiCall(t, h, "POST", "/api/transfer/import", map[string]interface{}{"data": file, "password": "Минск-2026"}, nil)
	res = importResult{}
	json.Unmarshal(rec.Body.Bytes(), &res)
	if res.Added != 0 || res.Updated != 2 || res.HostsAdded != 0 || res.HostsUpdated != 3 {
		t.Fatalf("second import must only update: %s", rec.Body.String())
	}
	dst.mu.RLock()
	n, hosts := len(dst.data.Clients), 0
	for _, c := range dst.data.Clients {
		hosts += len(c.Hosts)
	}
	dst.mu.RUnlock()
	if n != 2 || hosts != 3 {
		t.Fatalf("duplicates after second import: %d clients, %d hosts", n, hosts)
	}
	if m, _ := filepath.Glob(filepath.Join(dst.dir, "data.before-import-*.json")); len(m) == 0 {
		t.Fatal("no safety copy before import")
	}
}

func (a *App) findClientByName(name string) *Client {
	for _, c := range a.data.Clients {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestTransferWithoutSecretsKeepsLocalPasswords(t *testing.T) {
	src, dst := newTestApp(t), newTestApp(t)
	seedClients(src)
	seedClients(dst)
	dst.mu.Lock()
	dst.data.Clients[0].Hosts[0].Password = "local-pass"
	dst.data.Clients = dst.data.Clients[:1] // ИП Ковалёв is missing here
	dst.mu.Unlock()
	src.mu.Lock()
	src.data.Clients[0].Hosts[0].Address = "mail.belaya-ulybka-dental.by" // changed on the source
	src.mu.Unlock()

	file := exportFile(t, src, map[string]interface{}{"secrets": false, "clients": []string{"c-1", "c-2"}})
	if bytes.Contains(file, []byte("s3cret")) {
		t.Fatal("passwords exported although secrets=false")
	}
	rec := apiCall(t, routerHandler(dst), "POST", "/api/transfer/import", map[string]interface{}{"data": file, "clients": []string{"c-1"}}, nil)
	if rec.Code != 200 {
		t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
	}
	dst.mu.RLock()
	defer dst.mu.RUnlock()
	if len(dst.data.Clients) != 1 {
		t.Fatalf("only the selected client must be imported, have %d", len(dst.data.Clients))
	}
	gw := dst.data.Clients[0].Hosts[0]
	if gw.Address != "mail.belaya-ulybka-dental.by" || gw.Password != "local-pass" {
		t.Fatalf("merge: address %q password %q", gw.Address, gw.Password)
	}
}

func TestTransferReplaceAndServerMove(t *testing.T) {
	src, dst := newTestApp(t), newTestApp(t)
	seedClients(src)
	src.mu.Lock()
	src.data.Settings.AgentKey = "global-agent-key"
	src.mu.Unlock()
	_, srcFP, err := loadOrCreateCert(src.dir)
	if err != nil {
		t.Fatal(err)
	}
	dst.mu.Lock()
	dst.data.Settings.AgentListen = false
	dst.data.Clients = []*Client{{ID: "old", Name: "Старый клиент", AgentKey: "x"}}
	dst.mu.Unlock()
	if _, fp, _ := loadOrCreateCert(dst.dir); fp == srcFP {
		t.Fatal("test setup: certificates must differ")
	}

	file := exportFile(t, src, map[string]interface{}{"secrets": true, "server": true, "settings": true, "password": "pw"})
	rec := apiCall(t, routerHandler(dst), "POST", "/api/transfer/import",
		map[string]interface{}{"data": file, "password": "pw", "mode": "replace", "server": true}, nil)
	var res importResult
	json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != 200 || res.Removed != 1 || res.Added != 2 {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body.String())
	}
	_, dstFP, err := loadOrCreateCert(dst.dir)
	if err != nil || dstFP != srcFP {
		t.Fatalf("certificate not moved: %v %s != %s", err, dstFP, srcFP)
	}
	if _, err := os.Stat(filepath.Join(dst.dir, "agent-cert.pem.before-import")); err != nil {
		t.Fatal("old certificate must be kept as .before-import")
	}
	dst.mu.RLock()
	defer dst.mu.RUnlock()
	if dst.data.Settings.AgentKey != "global-agent-key" {
		t.Fatalf("agent key not moved: %q", dst.data.Settings.AgentKey)
	}
	if c := dst.findClientByName("ИП Ковалёв"); c == nil || c.AgentKey != "key-two" {
		t.Fatal("client agent keys must be kept on a server move")
	}
	if dst.findClientByName("Старый клиент") != nil {
		t.Fatal("replace must remove local clients")
	}
}

func TestTransferImportsOldExportAndBackup(t *testing.T) {
	src, dst := newTestApp(t), newTestApp(t)
	seedClients(src)
	dst.mu.Lock()
	dst.data.Settings.AgentListen = false
	dst.mu.Unlock()
	old := apiCall(t, routerHandler(src), "GET", "/api/export", nil, nil)
	if old.Code != 200 {
		t.Fatal(old.Body.String())
	}
	if strings.Contains(old.Body.String(), "remoteUsers") {
		t.Fatal("machine settings must not be exported")
	}
	rec := apiCall(t, routerHandler(dst), "POST", "/api/transfer/import", map[string]interface{}{"data": old.Body.Bytes(), "preview": true}, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"hosts":3`) {
		t.Fatalf("old export: %d %s", rec.Code, rec.Body.String())
	}
	if rec := apiCall(t, routerHandler(dst), "POST", "/api/transfer/import", map[string]interface{}{"data": []byte("hello")}, nil); rec.Code != 400 {
		t.Fatalf("garbage must be rejected: %d", rec.Code)
	}
}

// ---------------------------------------------------------------- CSV

func toCP1251(t *testing.T, s string) []byte {
	t.Helper()
	var out []byte
	for _, r := range s {
		switch {
		case r < 0x80:
			out = append(out, byte(r))
		case r >= 'А' && r <= 'я':
			out = append(out, byte(r-'А'+0xC0))
		case r == 'ё':
			out = append(out, 0xB8)
		case r == 'Ё':
			out = append(out, 0xA8)
		case r == '«':
			out = append(out, 0xAB)
		case r == '»':
			out = append(out, 0xBB)
		default:
			t.Fatalf("no cp1251 for %q", r)
		}
	}
	return out
}

func TestCSVImportCP1251AndMerge(t *testing.T) {
	a := newTestApp(t)
	seedClients(a)
	table := "Клиент;Узел;Тип;Адрес;Подключение;VPN;VPN IP;Зависит от;Важный;Логин;Пароль;Примечание\r\n" +
		"Стоматология «Белая улыбка»;MikroTik;;93.84.120.201;;;;;да;;;\r\n" + // empty cells keep values
		"Стоматология «Белая улыбка»;NAS;Хранилище;192.168.1.5;Через VPN;kerio;;MikroTik;нет;admin;nas-pw;в серверной\r\n" +
		"Аптека «Здоровье»;Касса;Компьютер;10.0.0.7;Агент;;;;;;;\r\n" +
		"ИП Ковалёв;Роутер;Роутер;93.84.120.202;Белый IP;;;;;;;Ковалёв\r\n"
	data := toCP1251(t, table)
	rows, err := parseHostsCSV(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || rows[0].client != "Стоматология «Белая улыбка»" {
		t.Fatalf("cp1251 not decoded: %+v", rows)
	}
	pv := a.importCSV(rows, true)
	if pv["added"] != 2 || pv["updated"] != 2 || pv["newClients"] != 1 {
		t.Fatalf("preview counts: %v", pv)
	}
	a.mu.RLock()
	n := len(a.data.Clients)
	a.mu.RUnlock()
	if n != 2 {
		t.Fatal("preview must not change data")
	}
	res := a.importCSV(rows, false)
	if res["added"] != 2 || res["updated"] != 2 {
		t.Fatalf("apply counts: %v", res)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	c := a.findClientByName("Стоматология «Белая улыбка»")
	var gw, nas *Host
	for _, h := range c.Hosts {
		switch h.Name {
		case "MikroTik":
			gw = h
		case "NAS":
			nas = h
		}
	}
	if gw == nil || nas == nil {
		t.Fatal("hosts missing")
	}
	if gw.Kind != "router" || gw.Login != "admin" || gw.Password != "s3cret!" || !gw.Critical {
		t.Fatalf("empty cells must keep values: %+v", gw)
	}
	if nas.Kind != "nas" || nas.Conn != "vpn" || nas.VPN != "kerio" || nas.VPNIP != "192.168.1.5" || nas.ParentID != gw.ID || nas.Password != "nas-pw" {
		t.Fatalf("new host: %+v", nas)
	}
	if ap := a.findClientByName("Аптека «Здоровье»"); ap == nil || len(ap.Hosts) != 1 || ap.Hosts[0].Conn != "agent" || ap.Hosts[0].Kind != "pc" {
		t.Fatal("new client from the table not created")
	}
	if k := a.findClientByName("ИП Ковалёв"); len(k.Hosts) != 1 || k.Hosts[0].Notes != "Ковалёв" {
		t.Fatal("existing host must be updated, not duplicated")
	}
}

func TestCSVExportRoundTrip(t *testing.T) {
	src, dst := newTestApp(t), newTestApp(t)
	seedClients(src)
	b := src.hostsCSV(true)
	if !bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) || !bytes.Contains(b, []byte("Клиент;Узел;Тип")) {
		t.Fatalf("csv header: %q", b[:60])
	}
	if !bytes.Contains(b, []byte("s3cret!")) || bytes.Contains(src.hostsCSV(false), []byte("s3cret!")) {
		t.Fatal("passwords column")
	}
	rows, err := parseHostsCSV(b)
	if err != nil {
		t.Fatal(err)
	}
	dst.importCSV(rows, false)
	dst.mu.RLock()
	defer dst.mu.RUnlock()
	c := dst.findClientByName("Стоматология «Белая улыбка»")
	if c == nil || len(c.Hosts) != 2 {
		t.Fatal("round trip lost hosts")
	}
	var gw, srv *Host
	for _, h := range c.Hosts {
		if h.Name == "MikroTik" {
			gw = h
		} else {
			srv = h
		}
	}
	if srv.Conn != "vpn" || srv.VPN != "wireguard" || srv.VPNIP != "10.200.15.10" || srv.ParentID != gw.ID || gw.Password != "s3cret!" {
		t.Fatalf("round trip: %+v / %+v", srv, gw)
	}
	if _, err := parseHostsCSV([]byte("a;b\r\n1;2\r\n")); err == nil {
		t.Fatal("table without the «Клиент» column must be rejected")
	}
}

// ---------------------------------------------------------------- server and workstations

func TestParseConnect(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	c, err := parseConnect(" nmsrv://192.168.1.10:8766/?t=nm_key&fp=" + strings.ToUpper(fp) + " ")
	if err != nil || c.base.String() != "https://192.168.1.10:8766" || c.token != "nm_key" || c.fp != fp {
		t.Fatalf("%v %+v", err, c)
	}
	if again, err := parseConnect(c.String()); err != nil || again.base.String() != c.base.String() || again.fp != fp {
		t.Fatal("String() must round-trip")
	}
	if c, err := parseConnect("nmsrv://srv.example.by/?t=k&tls=0"); err != nil || c.base.String() != "http://srv.example.by:8766" {
		t.Fatalf("default port / plain: %v %+v", err, c)
	}
	for _, bad := range []string{"", "https://1.2.3.4/?t=k", "nmsrv://1.2.3.4/?fp=" + fp, "nmsrv://1.2.3.4/?t=k"} {
		if _, err := parseConnect(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

// remoteServer starts the remote handler of a over TLS and returns a
// workstation connection for a new user with the given role.
func remoteServer(t *testing.T, a *App, role string) (*httptest.Server, *connInfo) {
	t.Helper()
	srv := httptest.NewTLSServer(a.remoteHandler())
	t.Cleanup(srv.Close)
	a.mu.Lock()
	a.data.Settings.AgentListen = false
	a.data.Settings.RemoteAllow = true
	a.mu.Unlock()
	rec := apiCall(t, routerHandler(a), "POST", "/api/remote/users", map[string]string{"name": "Иван — ноутбук", "role": role}, nil)
	var r struct {
		Token   string `json:"token"`
		Connect string `json:"connect"`
	}
	json.Unmarshal(rec.Body.Bytes(), &r)
	if rec.Code != 200 || !strings.HasPrefix(r.Connect, "nmsrv://") || len(r.Token) < 40 {
		t.Fatalf("add user: %d %s", rec.Code, rec.Body.String())
	}
	sum := sha256.Sum256(srv.Certificate().Raw)
	ci, _ := parseConnect("nmsrv://" + strings.TrimPrefix(srv.URL, "https://") + "/?t=" + r.Token + "&fp=" + hex.EncodeToString(sum[:]))
	return srv, ci
}

func TestRemoteWorkstationFullAccess(t *testing.T) {
	a := newTestApp(t)
	seedClients(a)
	_, ci := remoteServer(t, a, "full")
	rc := newRemoteConn(ci)
	who, err := rc.whoami(testCtx(t))
	if err != nil || who.User != "Иван — ноутбук" || who.Role != "full" || !who.Connected {
		t.Fatalf("whoami: %v %+v", err, who)
	}
	// the token is stored only as a hash
	a.mu.RLock()
	u := a.data.Settings.RemoteUsers[0]
	a.mu.RUnlock()
	if u.TokenHash == ci.token || u.TokenHash != hashToken(ci.token) {
		t.Fatal("token must be stored hashed")
	}
	var st struct {
		Clients []struct {
			Name string `json:"name"`
		} `json:"clients"`
	}
	if err := rc.do(testCtx(t), "GET", "state", nil, &st); err != nil || len(st.Clients) != 2 {
		t.Fatalf("state over the workstation link: %v %+v", err, st)
	}
	var cl struct {
		Client Client `json:"client"`
	}
	if err := rc.do(testCtx(t), "GET", "clients/c-1", nil, &cl); err != nil || cl.Client.Hosts[0].Password != "s3cret!" {
		t.Fatalf("full access must see passwords: %v", err)
	}
	// local-only endpoints are refused remotely
	if err := rc.do(testCtx(t), "POST", "quit", nil, nil); err == nil || !strings.Contains(err.Error(), "только на самом сервере") {
		t.Fatalf("quit must be refused: %v", err)
	}
	if err := rc.do(testCtx(t), "GET", "remote", nil, nil); err == nil {
		t.Fatal("workstation management must be refused remotely")
	}
	// the proxy used by the workstation GUI
	rec := httptest.NewRecorder()
	rc.proxy.ServeHTTP(rec, httptest.NewRequest("GET", "/api/state", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ИП Ковалёв") {
		t.Fatalf("proxy: %d %s", rec.Code, rec.Body.String())
	}
	// settings for a remote full user: no GUI token of the server, no keys of workstations
	var s map[string]interface{}
	if err := rc.do(testCtx(t), "GET", "settings", nil, &s); err != nil || s["guiToken"] != "" || s["remoteUsers"] != nil {
		t.Fatalf("settings: %v guiToken=%v users=%v", err, s["guiToken"], s["remoteUsers"])
	}
}

func TestRemoteWorkstationViewRole(t *testing.T) {
	a := newTestApp(t)
	seedClients(a)
	_, ci := remoteServer(t, a, "view")
	rc := newRemoteConn(ci)
	var cl struct {
		Client Client `json:"client"`
	}
	if err := rc.do(testCtx(t), "GET", "clients/c-1", nil, &cl); err != nil || cl.Client.Hosts[0].Password != "" || cl.Client.Secrets != "" {
		t.Fatalf("view role must not see passwords: %v %+v", err, cl.Client)
	}
	a.mu.RLock()
	pw := a.data.Clients[0].Hosts[0].Password
	a.mu.RUnlock()
	if pw != "s3cret!" {
		t.Fatal("hiding passwords must not change the server data")
	}
	if err := rc.do(testCtx(t), "POST", "ack", map[string]string{"id": ""}, nil); err != nil {
		t.Fatalf("view role may acknowledge alerts: %v", err)
	}
	if err := rc.do(testCtx(t), "POST", "check", map[string]string{"id": ""}, nil); err != nil {
		t.Fatalf("view role may run checks: %v", err)
	}
	for _, p := range []string{"clients", "settings", "transfer/export"} {
		if err := rc.do(testCtx(t), "POST", p, map[string]string{}, nil); err == nil || !strings.Contains(err.Error(), "недостаточно прав") {
			t.Fatalf("POST %s must be refused for view role: %v", p, err)
		}
	}
	if err := rc.do(testCtx(t), "DELETE", "clients/c-1", nil, nil); err == nil {
		t.Fatal("view role must not delete")
	}
	var s map[string]interface{}
	if err := rc.do(testCtx(t), "GET", "settings", nil, &s); err != nil || s["agentKey"] != "" || s["telegramToken"] != "" {
		t.Fatalf("view settings must be sanitized: %v", err)
	}
}

func TestRemoteAccessDenied(t *testing.T) {
	a := newTestApp(t)
	seedClients(a)
	srv, ci := remoteServer(t, a, "full")

	// wrong certificate fingerprint
	bad := *ci
	bad.fp = strings.Repeat("0", 64)
	if _, err := newRemoteConn(&bad).whoami(testCtx(t)); err == nil || !strings.Contains(err.Error(), "отпечат") {
		t.Fatalf("pinned certificate must be checked: %v", err)
	}
	// unknown key
	badKey := *ci
	badKey.token = "nm_" + strings.Repeat("x", 40)
	if _, err := newRemoteConn(&badKey).whoami(testCtx(t)); err == nil || !strings.Contains(err.Error(), "ключ") {
		t.Fatalf("unknown key: %v", err)
	}
	// browser without a session is sent to the login page; API answers 401
	cl := srv.Client()
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := cl.Get(srv.URL + "/")
	if err != nil || resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("browser: %v %v", err, resp)
	}
	resp.Body.Close()
	resp, _ = cl.Get(srv.URL + "/api/state")
	if resp.StatusCode != 401 {
		t.Fatalf("api without key: %d", resp.StatusCode)
	}
	resp.Body.Close()
	// browser login sets a session cookie
	resp, err = cl.PostForm(srv.URL+"/login", map[string][]string{"key": {ci.String()}})
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("login: %v %v", err, resp)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "nm_remote" {
			cookie = c
		}
	}
	resp.Body.Close()
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure {
		t.Fatal("session cookie")
	}
	req, _ := http.NewRequest("GET", srv.URL+"/api/state", nil)
	req.AddCookie(cookie)
	if resp, err = cl.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("api with session: %v %v", err, resp)
	}
	resp.Body.Close()
	// a browser POST without the CSRF header is refused
	req, _ = http.NewRequest("POST", srv.URL+"/api/check", strings.NewReader("{}"))
	req.AddCookie(cookie)
	if resp, _ = cl.Do(req); resp.StatusCode != 403 {
		t.Fatalf("csrf: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// deleting the workstation revokes the key at once
	a.mu.RLock()
	id := a.data.Settings.RemoteUsers[0].ID
	a.mu.RUnlock()
	if rec := apiCall(t, routerHandler(a), "DELETE", "/api/remote/users/"+id, nil, nil); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	if _, err := newRemoteConn(ci).whoami(testCtx(t)); err == nil {
		t.Fatal("deleted workstation must be refused")
	}
	// switching remote access off
	a.mu.Lock()
	a.data.Settings.RemoteAllow = false
	a.mu.Unlock()
	resp, _ = cl.Get(srv.URL + "/api/state")
	if resp.StatusCode != 403 {
		t.Fatalf("remote access off: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestRemoteSettingsNotOverwritten(t *testing.T) {
	a := newTestApp(t)
	_, ci := remoteServer(t, a, "full")
	rc := newRemoteConn(ci)
	var s Settings
	if err := rc.do(testCtx(t), "GET", "settings", nil, &s); err != nil {
		t.Fatal(err)
	}
	s.RemoteAllow, s.RemoteUsers, s.Role = false, nil, "client"
	s.DefaultInterval = 77
	if err := rc.do(testCtx(t), "POST", "settings", s, nil); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	got := a.data.Settings
	if got.DefaultInterval != 77 {
		t.Fatal("settings not saved")
	}
	if !got.RemoteAllow || len(got.RemoteUsers) != 1 || got.Role != "" {
		t.Fatalf("saving settings must not touch server/workstation fields: %+v %d %q", got.RemoteAllow, len(got.RemoteUsers), got.Role)
	}
}

func TestRemoteTokenProtectedOnDisk(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.Role, a.data.Settings.RemoteServer, a.data.Settings.RemoteToken = "client", "https://10.0.0.1:8766", "nm_secret_token_value"
	err := saveData(a.dir, a.data)
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(a.dir, "data.json"))
	if bytes.Contains(b, []byte("nm_secret_token_value")) {
		t.Fatal("workstation key must not be stored in plain text")
	}
	d, err := loadData(a.dir)
	if err != nil || d.Settings.RemoteToken != "nm_secret_token_value" {
		t.Fatalf("token not restored: %v %q", err, d.Settings.RemoteToken)
	}
	// a program started with this data works as a workstation
	b2, err := New(Options{DataDir: a.dir, Dev: true})
	if err != nil || !b2.clientMode() || b2.rc.info.base.Host != "10.0.0.1:8766" {
		t.Fatalf("workstation mode on start: %v", err)
	}
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}
