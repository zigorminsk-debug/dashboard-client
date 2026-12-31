package admin

import (
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func vulnState(h VulnHost, id string) string {
	for _, c := range h.Checks {
		if c.ID == id {
			return c.State
		}
	}
	return ""
}

// Контроль уязвимостей: роли сервера, обновления, настройки и CISA KEV.
func TestVulnsReport(t *testing.T) {
	now := time.Now()
	a := secTestApp(t, now)
	dc := a.agents["dc1"]
	dc.LastSeen = now
	dc.Report = &report.Report{OS: "Microsoft Windows Server 2019 Standard",
		Apps:      []report.AppService{{Kind: "ad", Name: "NTDS"}, {Kind: "mssql", Name: "MSSQLSERVER", Version: "15.0"}},
		RDP:       &report.RdpStatus{Enabled: true, NLA: false, Port: 3389},
		WinUpdate: &report.WinUpdate{CheckedAt: now.Add(-time.Hour), Pending: 5, Security: 3},
		Antivirus: &report.Antivirus{Name: "Kaspersky", Enabled: true, RealTime: false}}
	// рабочая станция и сервер другого клиента
	a.agents["pc1"] = &AgentRec{ID: "pc1", ClientID: "c2", Hostname: "BUH-PC", Kind: "pc", LastSeen: now, Report: &report.Report{OS: "Windows 11 Pro"}}
	a.agents["s3"] = &AgentRec{ID: "s3", ClientID: "c3", Hostname: "GAMMA-SRV", LastSeen: now,
		Report: &report.Report{OS: "Microsoft Windows Server 2022 Standard", RDP: &report.RdpStatus{Enabled: true, NLA: true},
			WinUpdate: &report.WinUpdate{CheckedAt: now.Add(-time.Hour)}, Antivirus: &report.Antivirus{Name: "Kaspersky", Enabled: true, RealTime: true}}}

	w := httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/security/vulns.json?days=30", nil))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var r vulnReport
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]VulnHost{}
	for _, h := range r.Hosts {
		hosts[h.ID] = h
	}
	if _, ok := hosts["pc1"]; ok {
		t.Fatal("рабочая станция в контроле уязвимостей серверов")
	}
	h, ok := hosts["dc1"]
	if !ok {
		t.Fatalf("нет сервера: %+v", r.Hosts)
	}
	roles := map[string]bool{}
	for _, x := range h.Roles {
		roles[x.ID] = true
	}
	if !roles["dc"] || !roles["sql"] || !roles["rds"] {
		t.Fatalf("роли: %+v", h.Roles)
	}
	if vulnState(h, "rdp") != "crit" || vulnState(h, "av") != "crit" || vulnState(h, "wu") == "ok" || vulnState(h, "wu") == "" {
		t.Fatalf("проверки: %+v", h.Checks)
	}
	// уязвимость Windows из каталога KEV за период, а обновления не установлены
	if vulnState(h, "kev") != "crit" || len(h.KEV) == 0 {
		t.Fatalf("KEV: %+v %v", h.Checks, h.KEV)
	}
	if h.Score >= 50 || h.Crit < 3 {
		t.Fatalf("балл: %d крит=%d", h.Score, h.Crit)
	}
	if g := hosts["s3"]; g.Score <= h.Score || vulnState(g, "rdp") != "ok" {
		t.Fatalf("защищённый сервер: %+v", g)
	}
	for _, c := range r.Checks {
		if c.ID == "" || !strings.Contains(c.Why, "→") {
			t.Fatalf("проверка без цепочки «причина → последствие»: %+v", c)
		}
	}
	if r.KEVSum.Added != 3 || len(r.KEV) == 0 {
		t.Fatalf("сводка KEV: %+v %d", r.KEVSum, len(r.KEV))
	}

	// отчёт по клиенту: чужие серверы не попадают; CSP — без встроенного кода
	w = httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/security/vulns?days=7&client=c2", nil))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	checkLetterhead(t, "контроль уязвимостей", body)
	for _, want := range []string{`id="nm-vu-data"`, `<script src="/vulns.js"></script>`, `href="/vulns.css"`, "BETA-DC01"} {
		if !strings.Contains(body, want) {
			t.Errorf("нет %q", want)
		}
	}
	if strings.Contains(body, "GAMMA-SRV") {
		t.Error("в отчёт клиента попал чужой сервер")
	}
	if strings.Contains(body, "<script>") || inlineHandler.MatchString(body) {
		t.Fatal("встроенный код в отчёте")
	}
	m := regexp.MustCompile(`(?s)id="nm-vu-data">(.*?)</script>`).FindStringSubmatch(body)
	if m == nil || strings.Contains(m[1], "</") {
		t.Fatal("данные отчёта не экранированы")
	}
}

// ежедневная точка истории — одна в сутки, не больше vulnHistMax
func TestVulnTrack(t *testing.T) {
	now := time.Now()
	a := newTestApp(t)
	rec := &AgentRec{ID: "x", Hostname: "S", LastSeen: now, Report: &report.Report{OS: "Microsoft Windows Server 2022 Standard"}}
	a.agents["x"] = rec
	a.mu.Lock()
	a.vulnTrackLocked(rec, a.data.Settings, now)
	a.vulnTrackLocked(rec, a.data.Settings, now.Add(time.Minute))
	a.mu.Unlock()
	if len(rec.VulnHist) != 1 {
		t.Fatalf("точек: %d", len(rec.VulnHist))
	}
}
