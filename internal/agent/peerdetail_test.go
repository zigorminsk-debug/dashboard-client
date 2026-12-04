package agent

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func gzJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, _ := json.Marshal(v)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

func TestPeerDetail(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	rl := newRelay("main")
	rl.port = 8767 // listed as a main agent (not listening: the test talks to it directly)
	rl.peers["192.168.0.10"] = &report.RelayPeer{IP: "192.168.0.10", LastSeen: time.Now()}
	logon := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	full := &report.Report{AgentVersion: "1.0.47", Hostname: "PC65", OS: "Windows 11 IoT LTSC", Serial: "SN1", CPU: 10,
		Disks: []report.Disk{{Mount: "C:", FreePct: 35}}, StoppedSvcs: []report.Service{{Name: "Spooler"}},
		Events:     make([]report.Event, 50),
		LanDevices: []report.LanDevice{{IP: "1.2.3.4"}},
		Security:   &report.SecReport{FailedTotal: 3},
		Sessions:   []report.UserSession{{User: "CORP\\ivanov", Station: "Console", State: "active", LogonTime: logon}},
		SessionsOK: true}
	rl.notePeerReport("192.168.0.10", gzJSON(t, full), true)

	// the summary of the list carries the users
	st := rl.consoleState(nil)
	if len(st.Peers) != 1 || len(st.Peers[0].Sessions) != 1 || st.Peers[0].Sessions[0].User != "CORP\\ivanov" || !st.Peers[0].SessionsOK {
		t.Fatalf("summary: %+v", st.Peers)
	}
	m, rev, ok := rl.consolePeers(-1)
	if !ok || len(m) != 1 {
		t.Fatalf("peers: %v %d", ok, len(m))
	}
	d := m["192.168.0.10"]
	if d.Report.Serial != "SN1" || len(d.Report.Events) != 30 || d.Report.LanDevices != nil || d.FullAt.IsZero() {
		t.Fatalf("detail: %+v", d.Report)
	}
	if _, _, ok := rl.consolePeers(rev); ok {
		t.Fatal("unchanged must not be rewritten")
	}
	// a partial report: live values and users change, the rest stays
	part := &report.Report{AgentVersion: "1.0.47", Hostname: "PC65", Partial: true, CPU: 77, SessionsOK: true, Sessions: []report.UserSession{}}
	rl.notePeerReport("192.168.0.10", gzJSON(t, part), true)
	m, _, _ = rl.consolePeers(rev)
	d = m["192.168.0.10"]
	if d.Report.CPU != 77 || d.Report.Serial != "SN1" || len(d.Report.Sessions) != 0 || d.Report.Security == nil || len(d.Report.StoppedSvcs) != 1 {
		t.Fatalf("partial merge: %+v", d.Report)
	}
	// a full report without the security part keeps the last one
	full.Security, full.CPU = nil, 5
	rl.notePeerReport("192.168.0.10", gzJSON(t, full), true)
	m, _, _ = rl.consolePeers(0)
	if m["192.168.0.10"].Report.Security == nil || m["192.168.0.10"].Report.CPU != 5 {
		t.Fatal("security part lost")
	}
	// an agent older than 1.0.47: no users, the list says so
	rl.peers["192.168.0.11"] = &report.RelayPeer{IP: "192.168.0.11", LastSeen: time.Now()}
	rl.notePeerReport("192.168.0.11", []byte(`{"agentVersion":"1.0.40","hostname":"OLD","sessions":"broken"}`), false)
	st = rl.consoleState(nil)
	for _, p := range st.Peers {
		if p.IP == "192.168.0.11" && (p.SessionsOK || p.Sessions == nil || p.Host != "OLD") {
			t.Fatalf("old agent: %+v", p)
		}
	}
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), `"sessions":null`) {
		t.Fatal("nil sessions must be []")
	}

	// the console reads the file the service wrote
	m, _, _ = rl.consolePeers(-1)
	b, _ = json.Marshal(m)
	os.WriteFile(filepath.Join(Dir(), consolePeersFile), b, 0o600)
	c, _, do := stubConsole(t)
	_ = c
	auth := map[string]string{"Cookie": consoleCookie + "=" + c.token}
	os.WriteFile(filepath.Join(Dir(), consolePeersFile), b, 0o600)
	if code, body, _ := do("GET", "/api/peer?ip=192.168.0.10", "", auth); code != 200 || !strings.Contains(body, `"user":"CORP\\ivanov"`) || !strings.Contains(body, `"serial":"SN1"`) {
		t.Fatalf("api peer: %d %s", code, body)
	}
	if code, _, _ := do("GET", "/api/peer?ip=192.168.0.99", "", auth); code != 404 {
		t.Fatalf("unknown: %d", code)
	}
	if code, _, _ := do("GET", "/api/peer?ip=../x", "", auth); code != 400 {
		t.Fatalf("bad ip: %d", code)
	}
}
