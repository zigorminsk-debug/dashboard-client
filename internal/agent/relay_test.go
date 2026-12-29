package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

// pinnedClient trusts only the certificate with fingerprint fp (as the
// agents behind a main agent do).
func pinnedClient(fp string) *http.Client {
	return (&Config{Server: "https://x", Fingerprint: fp, dryRun: true}).httpClient()
}

func TestRelayForwardsWithKeyOnly(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	var mu sync.Mutex
	var got []http.Header
	var bodies [][]byte
	nm := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, bodies = append(got, r.Header.Clone()), append(bodies, b)
		mu.Unlock()
		w.Write([]byte(`{"ok":true,"client":"Техноград"}`))
	}))
	defer nm.Close()
	sum := sha256.Sum256(nm.Certificate().Raw)
	cfg := &Config{Server: nm.URL, Key: "client-key", Fingerprint: hex.EncodeToString(sum[:]), dryRun: true}

	rl := newRelay("main-mid")
	rl.setConfig(cfg)
	port := freePort(t)
	rl.apply(port)
	defer rl.apply(0)
	st := rl.state()
	if st == nil || !st.Listening || len(st.Fingerprint) != 64 || st.Err != "" {
		t.Fatalf("relay not listening: %+v", st)
	}
	base := "https://127.0.0.1:" + strconv.Itoa(port)
	cl := pinnedClient(st.Fingerprint)

	post := func(key string) (int, string) {
		req, _ := http.NewRequest("POST", base+"/api/v1/report", bytes.NewReader([]byte(`{"hostname":"PC1"}`)))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("X-ZentrixCSL-Relay", "forged")       // must be replaced
		req.Header.Set("X-ZentrixCSL-Relay-Peer", "8.8.8.8") // must be replaced
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := post("client-key"); code != 200 || !strings.Contains(body, "Техноград") {
		t.Fatalf("forward: %d %s", code, body)
	}
	mu.Lock()
	if len(got) != 1 {
		t.Fatalf("Zentrix CSL got %d requests", len(got))
	}
	h := got[0]
	if h.Get("X-ZentrixCSL-Relay") != "main-mid" || h.Get("X-ZentrixCSL-Relay-Peer") != "127.0.0.1" || h.Get("Authorization") != "Bearer client-key" {
		t.Fatalf("headers: %v", h)
	}
	if string(bodies[0]) != `{"hostname":"PC1"}` {
		t.Fatalf("body changed: %s", bodies[0])
	}
	mu.Unlock()

	if code, _ := post("wrong"); code != 403 {
		t.Fatalf("wrong key: %d", code)
	}
	mu.Lock()
	if len(got) != 1 {
		t.Fatal("a report with a wrong key was forwarded")
	}
	mu.Unlock()
	st = rl.state()
	if st.Forwarded != 1 || st.Rejected != 1 || len(st.Peers) != 1 || st.Peers[0].IP != "127.0.0.1" || st.Peers[0].Reports != 1 {
		t.Fatalf("state: %+v", st)
	}
	if st.Keys != 0 {
		t.Fatalf("keys without RelayKeys: %d", st.Keys)
	}

	// Zentrix CSL named the common key for this main agent (Reply.RelayKeys,
	// 1.0.296): it is let through as is, another key still is not
	if code, body := post("common-key"); code != 403 || !strings.Contains(body, "обновите главного агента") {
		t.Fatalf("common key before RelayKeys: %d %s", code, body)
	}
	c2 := *cfg
	c2.RelayKeys = cleanRelayKeys([]string{report.RelayKeyHash("client-key"), strings.ToUpper(report.RelayKeyHash("common-key")), "junk"})
	rl.setConfig(&c2)
	if code, body := post("common-key"); code != 200 {
		t.Fatalf("common key from RelayKeys: %d %s", code, body)
	}
	if code, body := post("other-key"); code != 403 || strings.Contains(body, "обновите") {
		t.Fatalf("other key: %d %s", code, body)
	}
	mu.Lock()
	if len(got) != 2 || got[1].Get("Authorization") != "Bearer common-key" {
		t.Fatalf("forwarded: %d", len(got))
	}
	mu.Unlock()
	st = rl.state()
	if st.Keys != 2 || st.Forwarded != 2 || st.Rejected != 3 {
		t.Fatalf("state with RelayKeys: %+v", st)
	}

	// ping answers as Zentrix CSL (the installer's check)
	resp, err := cl.Get(base + "/api/v1/ping")
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&p)
	resp.Body.Close()
	if p["service"] != "Zentrix CSL" || p["relay"] != true {
		t.Fatalf("ping: %v", p)
	}
	// only the agent files of a release are passed on
	resp, _ = cl.Get(base + updater.RelayAssetPath + "ZentrixCSL-Setup-1.0.29.exe")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("foreign asset: %d", resp.StatusCode)
	}

	// another certificate: the agent behind refuses (pinning)
	if _, err := pinnedClient(strings.Repeat("0", 64)).Get(base + "/api/v1/ping"); err == nil {
		t.Fatal("pinning did not reject another certificate")
	}

	// the same certificate after a restart
	rl.apply(0)
	rl.apply(port)
	if st2 := rl.state(); st2.Fingerprint != st.Fingerprint {
		t.Fatal("the certificate changed after a restart")
	}
}

func TestRelayNetMonitorDown(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	cfg := &Config{Server: "https://127.0.0.1:" + strconv.Itoa(freePort(t)), Key: "k", Fingerprint: strings.Repeat("a", 64), dryRun: true}
	rl := newRelay("m")
	rl.setConfig(cfg)
	port := freePort(t)
	rl.apply(port)
	defer rl.apply(0)
	cl := pinnedClient(rl.state().Fingerprint)
	req, _ := http.NewRequest("POST", "https://127.0.0.1:"+strconv.Itoa(port)+"/api/v1/report", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer k")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if st := rl.state(); len(st.Peers) != 1 || st.Peers[0].LastErr == "" {
		t.Fatalf("peer error not kept: %+v", st.Peers)
	}
}

func TestRelayPortBusy(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rl := newRelay("m")
	rl.apply(ln.Addr().(*net.TCPAddr).Port)
	if st := rl.state(); st.Listening || !strings.Contains(st.Err, "занят") {
		t.Fatalf("busy port: %+v", st)
	}
	rl.apply(0)
	if rl.state() != nil {
		t.Fatal("state of a stopped relay")
	}
}

func TestLanPeer(t *testing.T) {
	for ip, want := range map[string]bool{
		"192.168.0.5": true, "10.1.2.3": true, "172.16.0.1": true, "127.0.0.1": true, "169.254.1.1": true, "fe80::1": true,
		"8.8.8.8": false, "1.1.1.1": false,
	} {
		if got := lanPeer(net.ParseIP(ip)); got != want {
			t.Errorf("lanPeer(%s) = %v", ip, got)
		}
	}
	if lanPeer(nil) {
		t.Error("nil")
	}
}

func TestRelayAssetNames(t *testing.T) {
	for n, want := range map[string]bool{
		// прежние имена (алиасы релиза для копий до 1.0.192)
		"NetMonitorAgent-1.0.29.exe": true, "NetMonitorAgent-legacy-1.0.29.exe": true, "SHA256SUMS.txt": true, "SHA256SUMS.txt.sig": true,
		// установка на Linux через главного агента (1.0.198)
		"install-agent.sh": true,
		// бренд 1.0.193
		"ZentrixCSL-Agent-1.0.29.exe": true, "ZentrixCSL-Agent-legacy-1.0.29.exe": true,
		"ZentrixCSL-Agent-linux-amd64-1.0.29.tar.gz": true, "ZentrixCSL-Agent-linux-arm64-1.0.29.tar.gz": true,
		// установщики и чужие файлы через релей не идут
		"ZentrixCSL-Setup-1.0.29.exe": false, "ZentrixCSL-1.0.29.exe": false, "NetMonitorAgent.zip": false, "../x": false,
	} {
		if relayAsset(n) != want {
			t.Errorf("relayAsset(%q) != %v", n, want)
		}
	}
}

// LatestVia accepts only links to the main agent itself.
func TestLatestViaRejectsForeignLinks(t *testing.T) {
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
	defer srv.Close()
	ctx := updater.WithClient(context.Background(), srv.Client())
	body = `{"tag_name":"v1.0.29","assets":[{"name":"NetMonitorAgent-1.0.29.exe","browser_download_url":"/api/v1/release/asset/NetMonitorAgent-1.0.29.exe"}]}`
	rel, err := updater.LatestVia(ctx, srv.URL)
	if err != nil || rel.Assets[0].URL != srv.URL+"/api/v1/release/asset/NetMonitorAgent-1.0.29.exe" {
		t.Fatalf("%v %+v", err, rel)
	}
	body = `{"tag_name":"v1.0.29","assets":[{"name":"NetMonitorAgent-1.0.29.exe","browser_download_url":"https://evil.example/a.exe"}]}`
	if _, err := updater.LatestVia(ctx, srv.URL); err == nil {
		t.Fatal("a foreign link was accepted")
	}
}

func TestParseNetProfiles(t *testing.T) {
	out := "junk\r\nNP|Ethernet0|Public|192.168.1.254/24,10.254.100.250/24\r\nNP|Radmin VPN|Private|26.81.173.109/8\r\nNP|a|b|c|DomainAuthenticated|\r\nNP|x\r\n"
	got := parseNetProfiles(out)
	if len(got) != 3 {
		t.Fatalf("profiles: %+v", got)
	}
	if got[0].Alias != "Ethernet0" || got[0].Category != "Public" || len(got[0].Addrs) != 2 || got[0].Addrs[1] != "10.254.100.250/24" {
		t.Fatalf("first: %+v", got[0])
	}
	if got[2].Alias != "a|b|c" || got[2].Category != "DomainAuthenticated" || got[2].Addrs == nil || len(got[2].Addrs) != 0 {
		t.Fatalf("alias with a bar, no addresses: %+v", got[2])
	}
	if parseNetProfiles("") != nil {
		t.Fatal("empty output")
	}
}

func TestRelayStateNets(t *testing.T) {
	old := relayNetProfiles
	defer func() { relayNetProfiles = old }()
	calls := 0
	relayNetProfiles = func() []report.NetProfile {
		calls++
		return []report.NetProfile{{Alias: "Ethernet0", Category: "Public", Addrs: []string{"192.168.1.254/24"}}}
	}
	r := newRelay("m")
	r.mu.Lock()
	r.port = 8767
	r.mu.Unlock()
	r.state() // starts the reading in the background
	deadline := time.Now().Add(3 * time.Second)
	for {
		if st := r.state(); len(st.Nets) == 1 && st.Nets[0].Category == "Public" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("network profiles not sent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.state()
	r.mu.Lock()
	n := calls
	r.mu.Unlock()
	if n != 1 {
		t.Fatalf("read %d times within 10 minutes", n)
	}
}

func TestRelayKeyOK(t *testing.T) {
	var nilCfg *Config
	if nilCfg.relayKeyOK("k") {
		t.Fatal("nil config")
	}
	c := &Config{Key: "own"}
	if !c.relayKeyOK("own") || c.relayKeyOK("") || c.relayKeyOK("other") || c.relayKeyOK("own ") {
		t.Fatal("own key only")
	}
	c.RelayKeys = cleanRelayKeys([]string{report.RelayKeyHash("client"), report.RelayKeyHash("client")})
	if len(c.RelayKeys) != 1 || !c.relayKeyOK("client") || !c.relayKeyOK("own") || c.relayKeyOK(report.RelayKeyHash("client")) {
		t.Fatalf("RelayKeys: %v", c.RelayKeys)
	}
	(&Config{}).relayKeyOK("") // an empty config lets nothing through
	if (&Config{RelayKeys: []string{report.RelayKeyHash("")}}).relayKeyOK("") {
		t.Fatal("empty key let through")
	}
	many := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		many = append(many, report.RelayKeyHash(strconv.Itoa(i)))
	}
	if n := len(cleanRelayKeys(many)); n != 8 {
		t.Fatalf("cleanRelayKeys kept %d", n)
	}
	if !sameKeys(nil, []string{}) || sameKeys([]string{"a"}, []string{"b"}) {
		t.Fatal("sameKeys")
	}
}

// viaServer (1.0.297): the release files from the mirror of Zentrix CSL —
// with the main agent's own key over its pinned channel; an older Zentrix
// CSL (no mirror header) is named; the full main agent falls back to it when
// GitHub fails.
func TestRelayViaServer(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	var auth atomic.Value
	var mirror atomic.Bool
	mirror.Store(true)
	nm := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		if !mirror.Load() {
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"требуется вход"}`))
			return
		}
		w.Header().Set(updater.MirrorHeader, "1")
		switch r.URL.Path {
		case updater.RelayLatestPath:
			w.Write([]byte(`{"tag_name":"v1.0.297","assets":[{"name":"ZentrixCSL-Agent-linux-amd64-1.0.297.tar.gz","browser_download_url":"/api/v1/release/asset/ZentrixCSL-Agent-linux-amd64-1.0.297.tar.gz"}]}`))
		case updater.RelayAssetPath + "ZentrixCSL-Agent-linux-amd64-1.0.297.tar.gz":
			w.Write([]byte("archive"))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":"в релизе нет файла"}`))
		}
	}))
	defer nm.Close()
	sum := sha256.Sum256(nm.Certificate().Raw)
	rl := newRelay("main-mid")
	rl.setConfig(&Config{Server: nm.URL, Key: "main-key", Fingerprint: hex.EncodeToString(sum[:]), dryRun: true})
	// GitHub «failed» a moment ago: the full main agent goes to Zentrix CSL at once
	rl.relErr, rl.relErrAt = errors.New("нет связи с GitHub"), time.Now()
	port := freePort(t)
	rl.apply(port)
	defer rl.apply(0)
	base := "https://127.0.0.1:" + strconv.Itoa(port)
	cl := pinnedClient(rl.state().Fingerprint)

	ctx := updater.WithClient(context.Background(), cl)
	rel, err := updater.LatestVia(ctx, base)
	if err != nil || rel.Tag != "v1.0.297" || len(rel.Assets) != 1 {
		t.Fatalf("latest via main agent: %v %+v", err, rel)
	}
	if auth.Load() != "Bearer main-key" {
		t.Fatalf("Zentrix CSL got %v", auth.Load())
	}
	resp, err := updater.Fetch(ctx, &rel.Assets[0])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "archive" {
		t.Fatalf("archive: %q", b)
	}
	if st := rl.state(); st.Updates != 1 {
		t.Fatalf("updates: %d", st.Updates)
	}
	// not an agent file: not even asked
	r2, _ := cl.Get(base + updater.RelayAssetPath + "ZentrixCSL-Setup-1.0.297.exe")
	r2.Body.Close()
	if r2.StatusCode != 404 {
		t.Fatalf("panel installer: %d", r2.StatusCode)
	}
	// a file that is not in the release: 404 from the mirror passed on
	r3, _ := cl.Get(base + updater.RelayAssetPath + "ZentrixCSL-Agent-9.exe")
	r3.Body.Close()
	if r3.StatusCode != 404 {
		t.Fatalf("missing file: %d", r3.StatusCode)
	}
	// an older Zentrix CSL: no mirror
	mirror.Store(false)
	r4, _ := cl.Get(base + updater.RelayLatestPath)
	body, _ := io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != 502 || !strings.Contains(string(body), "обновите Zentrix CSL") {
		t.Fatalf("old Zentrix CSL: %d %s", r4.StatusCode, body)
	}
	// no pinned TLS to Zentrix CSL: nothing is passed
	rl.setConfig(&Config{Server: "http://127.0.0.1:1", Key: "main-key", dryRun: true})
	r5, _ := cl.Get(base + updater.RelayLatestPath)
	body, _ = io.ReadAll(r5.Body)
	r5.Body.Close()
	if r5.StatusCode != 502 || !strings.Contains(string(body), "нет защищённой связи") {
		t.Fatalf("plain http: %d %s", r5.StatusCode, body)
	}
}
