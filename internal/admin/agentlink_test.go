package admin

import (
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// A partial report (first report of a new agent, the installer's check)
// keeps the heavy data of the previous one: alerts based on it stay open.
func TestPartialReportKeepsHeavy(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "common-key"

	// a brand-new agent: its partial report makes it appear at once
	if _, err := a.handleReport("common-key", "10.0.0.9", &report.Report{Hostname: "SRV-NEW", AgentVersion: "1.0.17", OS: "windows", Partial: true,
		Disks: []report.Disk{{Mount: "C:", Total: 100 << 30, Free: 60 << 30, FreePct: 60}}}); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	var sum agentSummary
	for _, r := range a.agents {
		if r.Hostname == "SRV-NEW" {
			sum = a.summarizeAgent(r, a.data.Settings)
		}
	}
	a.mu.RUnlock()
	if sum.ID == "" || !sum.Partial {
		t.Fatalf("a new agent must be listed after its partial report: %+v", sum)
	}

	if _, err := a.handleReport("common-key", "1.2.3.4", sampleReport()); err != nil {
		t.Fatal(err)
	}
	active := func() map[string]bool {
		a.mu.RLock()
		defer a.mu.RUnlock()
		m := map[string]bool{}
		for _, al := range a.alerts {
			if al.Active && al.AgentID != "" {
				m[al.Key] = true
			}
		}
		return m
	}
	before := active()
	if len(before) == 0 {
		t.Fatal("the sample report must raise alerts (stopped SQL, backups)")
	}
	part := &report.Report{Hostname: "SRV1", AgentVersion: "1.0.17", OS: "windows", Partial: true, CollectedAt: time.Now(),
		Disks: []report.Disk{{Mount: "C:", Total: 100 << 30, Free: 50 << 30, FreePct: 50}}}
	if _, err := a.handleReport("common-key", "1.2.3.4", part); err != nil {
		t.Fatal(err)
	}
	after := active()
	for k := range before {
		if !after[k] {
			t.Fatalf("alert %s was closed by a partial report", k)
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, r := range a.agents {
		if r.Hostname == "SRV1" && (len(r.Report.Apps) != 1 || r.Report.OS != "Windows Server 2019" || r.Report.Partial) {
			t.Fatalf("heavy data must be kept: %+v", r.Report)
		}
	}
}

// An agent pinned to another Zentrix CSL's certificate rejects the TLS
// handshake; the server notes it among the rejected connections.
func TestAgentCertRejectNoted(t *testing.T) {
	a := newTestApp(t)
	srv := httptest.NewUnstartedServer(a.agentHandler())
	srv.Config.ErrorLog = log.New(tlsErrLog{a}, "", 0)
	srv.StartTLS()
	defer srv.Close()
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
		VerifyConnection: func(tls.ConnectionState) error { return errors.New("отпечаток не совпадает") }}}}
	if _, err := cl.Get(srv.URL + "/api/v1/ping"); err == nil {
		t.Fatal("the handshake must fail")
	}
	var list []rejectedReport
	for i := 0; i < 50; i++ {
		a.mu.RLock()
		list = a.rejectedListLocked(time.Now())
		a.mu.RUnlock()
		if len(list) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(list) != 1 || list[0].Reason != rejectCert || list[0].IP != "127.0.0.1" {
		t.Fatalf("certificate rejection must be noted: %+v", list)
	}
}

func TestAgentAddresses(t *testing.T) {
	got := agentAddresses("nm.example.com", []string{"192.168.1.5 (Ethernet)", "nm.example.com (x)"})
	if len(got) < 2 || got[0].IP != "nm.example.com" || got[0].Title == "" {
		t.Fatalf("external address first: %+v", got)
	}
	found := false
	for _, x := range got {
		if x.IP == "192.168.1.5" && x.Title == "Ethernet" {
			found = true
		}
		if x.IP == "nm.example.com" && x.Title != got[0].Title {
			t.Fatal("duplicates must be dropped")
		}
	}
	if !found {
		t.Fatalf("LAN address with adapter name: %+v", got)
	}
}

// Only the report of `check` / the installer arrived and the service never
// reported: no endless «сбор данных…», the offline alert tells why.
func TestOnlyCheckReport(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "common-key"
	if _, err := a.handleReport("common-key", "10.0.0.9", &report.Report{Hostname: "SRV-CHK", AgentVersion: "1.0.20", OS: "windows", Partial: true}); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	var rec *AgentRec
	for _, r := range a.agents {
		if r.Hostname == "SRV-CHK" {
			rec = r
		}
	}
	rec.LastSeen = time.Now().Add(-2 * time.Hour)
	if s := a.summarizeAgent(rec, a.data.Settings); s.Partial {
		t.Fatal("an offline agent is not «collecting data»")
	}
	a.checkAgentsOfflineLocked()
	a.mu.Unlock()
	al := activeAlert(a, "agent:"+rec.ID+":offline")
	if al == nil || !strings.Contains(al.Message, "только проверочный отчёт") || strings.Contains(al.Message, `\\`) {
		t.Fatalf("offline alert: %+v", al)
	}
}
