package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// netMinutes builds per-minute measurements ending now.
func netMinutes(now time.Time, n int, f func(i int) report.NetMinute) []report.NetMinute {
	var out []report.NetMinute
	start := now.Add(-time.Duration(n)*time.Minute).Unix() / 60 * 60
	for i := 0; i < n; i++ {
		m := f(i)
		m.T = start + int64(i)*60
		out = append(out, m)
	}
	return out
}

func TestISPRecordStatsAndAlert(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1", ISP: "Beltelecom", ISPPhone: "123"}}
	now := time.Now()
	rep := sampleReport()
	rep.CollectedAt = now
	outStart := now.Add(-40 * time.Minute).Truncate(time.Second)
	rep.Net = &report.NetStats{Targets: []string{"1.1.1.1:443"},
		Minutes: netMinutes(now, 60, func(i int) report.NetMinute {
			m := report.NetMinute{N: 4, Sent: 8, Ms: 20, MaxMs: 25, Jit: 2}
			if i == 20 { // a 30-second outage
				m.Down, m.Lost, m.Ms = 2, 6, 20
			}
			if i >= 45 { // the last 15 minutes: 25% loss
				m.Lost, m.Ms = 2, 90
			}
			return m
		}),
		Outages: []report.NetOutage{{Start: outStart, End: outStart.Add(30 * time.Second)}}}
	if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	var rec *AgentRec
	for _, r := range a.agents {
		rec = r
	}
	a.mu.RUnlock()
	if rec.Net == nil || rec.Net.Min15 < 10 || rec.Net.Loss15 < 15 || len(rec.NetOutages) != 1 {
		t.Fatalf("net state: %+v outages %d", rec.Net, len(rec.NetOutages))
	}
	if rec.Report.Net == nil || len(rec.Report.Net.Minutes) != 0 {
		t.Fatal("minutes must not be stored in the report")
	}
	// the loss alert
	found := false
	a.mu.RLock()
	for _, al := range a.alerts {
		if al.Active && strings.HasSuffix(al.Key, ":isploss") {
			found = true
		}
	}
	a.mu.RUnlock()
	if !found {
		t.Fatal("loss alert expected")
	}
	// the same outage resent with its end must not duplicate
	rep2 := sampleReport()
	rep2.CollectedAt = time.Now()
	rep2.Net = &report.NetStats{Outages: []report.NetOutage{{Start: outStart, End: outStart.Add(30 * time.Second)}}}
	a.handleReport("k1", "1.2.3.4", rep2)
	if len(rec.NetOutages) != 1 {
		t.Fatalf("outage duplicated: %+v", rec.NetOutages)
	}
	// statistics of the last day
	a.mu.RLock()
	sts := a.ispStatsLocked(a.data.Clients[0], now.Add(-24*time.Hour), now.Add(time.Minute), true)
	a.mu.RUnlock()
	if len(sts) != 1 {
		t.Fatalf("stats: %+v", sts)
	}
	st := sts[0]
	if st.Source != "agent" || !st.HasAvail || st.Avail > 99.9 || st.Avail < 99 || st.Outages != 1 || st.DownSec != 30 || !st.HasLoss || st.Loss < 5 {
		t.Fatalf("stats: %+v", st)
	}
	if st.Verdict == "good" || st.Verdict == "none" || len(st.Problems) == 0 {
		t.Fatalf("verdict: %s %v", st.Verdict, st.Problems)
	}
	if len(st.days) == 0 || st.days[len(st.days)-1].Outages+st.days[0].Outages == 0 {
		t.Fatalf("days: %+v", st.days)
	}
	// API and the printable report
	w := httptest.NewRecorder()
	a.apiISP(w, httptest.NewRequest("GET", "/api/isp?days=1", nil))
	var resp struct {
		Items []ispStats `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Items) != 1 || resp.Items[0].ISP != "Beltelecom" {
		t.Fatalf("api: %v %s", err, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.apiISPReport(w, httptest.NewRequest("GET", "/api/isp/report?client=c1&days=1", nil))
	body := w.Body.String()
	for _, want := range []string{"Beltelecom", "Обрывы связи", "По дням", "SRV1", "Оценка"} {
		if !strings.Contains(body, want) {
			t.Fatalf("report lacks %q:\n%s", want, body)
		}
	}
	// the daily summary and Telegram
	a.mu.RLock()
	lines := a.ispDailyLinesLocked(time.Now())
	a.mu.RUnlock()
	if len(lines) != 0 { // one 30-second outage is not worth the summary
		t.Fatalf("daily lines: %v", lines)
	}
	if txt := a.tgCommand("/isp альфа"); !strings.Contains(txt, "Альфа") || !strings.Contains(txt, "обрывов связи: 1") {
		t.Fatalf("/isp: %s", txt)
	}
}

func TestISPFallbackToRouterChecks(t *testing.T) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Name: "Роутер", Kind: "router", Conn: "direct", Address: "93.1.1.1", Enabled: true}
	a.data.Clients = []*Client{{ID: "c1", Name: "Бета", Hosts: []*Host{h}}}
	now := time.Now()
	for i := 0; i < 120; i++ {
		t0 := now.Add(-time.Duration(120-i) * time.Minute)
		up := 1.0
		if i == 50 {
			up = 0
		}
		a.history.Add("host:h1:up", t0, up)
		a.history.Add("host:h1:ms", t0, 30)
	}
	a.mu.RLock()
	sts := a.ispStatsLocked(a.data.Clients[0], now.Add(-24*time.Hour), now, false)
	a.mu.RUnlock()
	if len(sts) != 1 || sts[0].Source != "server" || !sts[0].HasAvail || sts[0].Avail > 99.5 || sts[0].HasLoss || sts[0].AvgMs != 30 {
		t.Fatalf("fallback: %+v", sts)
	}
}

func TestISPVerdict(t *testing.T) {
	st := ispStats{HasAvail: true, Avail: 99.99, Coverage: 95, AvgMs: 20, HasLoss: true, Loss: 0.1, Jit: 3, PeakHour: -1}
	ispVerdict(&st, 7*24*time.Hour)
	if st.Verdict != "good" {
		t.Fatalf("good channel: %s %v", st.Verdict, st.Problems)
	}
	st = ispStats{HasAvail: true, Avail: 99.9, Coverage: 95, AvgMs: 40, HasLoss: true, Loss: 4, PeakHour: -1}
	ispVerdict(&st, 7*24*time.Hour)
	if st.Verdict != "bad" {
		t.Fatalf("4%% loss must be bad: %s", st.Verdict)
	}
	st = ispStats{HasAvail: true, Avail: 99.95, Coverage: 95, AvgMs: 30, PeakHour: 19, PeakMs: 120}
	ispVerdict(&st, 7*24*time.Hour)
	if st.Verdict != "fair" || !strings.Contains(strings.Join(st.Problems, " "), "19–20") {
		t.Fatalf("evening congestion: %s %v", st.Verdict, st.Problems)
	}
	st = ispStats{HasAvail: true, Avail: 100, Coverage: 1}
	ispVerdict(&st, 7*24*time.Hour)
	if st.Verdict != "none" {
		t.Fatal("too little data must give no verdict")
	}
}

func TestForecastsAndDisksCommand(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Гамма", AgentKey: "k1"}}
	rep := sampleReport()
	rep.Disks = []report.Disk{{Mount: "D:", Total: 100 << 30, Free: 10 << 30, FreePct: 10}}
	rep.Databases = []report.Database{{Instance: ".", Name: "buh", DataMB: 5000}}
	a.handleReport("k1", "1.2.3.4", rep)
	a.mu.Lock()
	var rec *AgentRec
	for _, r := range a.agents {
		rec = r
	}
	// 10 days of growth: 1 GB per day on D:, 200 MB per day of the database
	now := time.Now()
	a.history.Delete("agent:" + rec.ID + ":") // the point of the report above is newer than the series below
	for i := 0; i <= 40; i++ {                // every 6 hours, in time order
		t0 := now.Add(-time.Duration(40-i) * 6 * time.Hour)
		{
			x := float64(i) / 4
			a.history.Add("agent:"+rec.ID+":diskused:D:", t0, 80+x)
			a.history.Add("agent:"+rec.ID+":db:./buh", t0, 3000+200*x)
		}
	}
	rec.forecastAt = time.Time{}
	a.diskForecastsLocked(rec, now)
	disks, dbs := a.forecastsLocked(now)
	a.mu.Unlock()
	if len(disks) != 1 || disks[0].Days < 7 || disks[0].Days > 13 || disks[0].Client != "Гамма" {
		t.Fatalf("disk forecast: %+v", disks)
	}
	if len(dbs) != 1 || dbs[0].GrowthMB < 150 || dbs[0].GrowthMB > 250 {
		t.Fatalf("db growth: %+v", dbs)
	}
	txt := a.tgCommand("/disks")
	if !strings.Contains(txt, "D:") || !strings.Contains(txt, "заполнится") {
		t.Fatalf("/disks: %s", txt)
	}
}
