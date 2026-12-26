package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func trendRaised(rec *AgentRec) map[string]string {
	got := map[string]string{}
	raiseDiskTrends(rec, func(kind, sev, t, msg string) { got[kind] = sev + "|" + t + "|" + msg })
	return got
}

func TestDiskTrendGrowth(t *testing.T) {
	now := time.Now()
	rec := &AgentRec{ID: "a1"}
	put := func(at time.Time, p report.PhysDisk) {
		rec.Report = &report.Report{PhysDisks: []report.PhysDisk{p}}
		recordDiskHistLocked(rec, at)
	}
	disk := func(realloc, pending, crc int64) report.PhysDisk {
		return report.PhysDisk{Name: "WDC WD10EZEX", Serial: "S1", Health: "Healthy", Attrs: true, Reallocated: realloc, Pending: pending, CRCErrors: crc}
	}
	put(now.Add(-10*24*time.Hour), disk(3, 0, 0))
	put(now.Add(-9*24*time.Hour), disk(3, 0, 0))
	// отчёт без атрибутов (не прочитались) — не сброс в 0
	put(now.Add(-8*24*time.Hour), report.PhysDisk{Name: "WDC WD10EZEX", Serial: "S1", Health: "Healthy"})
	if h := rec.DiskHist["S1"]; h == nil || len(h.Pts) != 1 {
		t.Fatalf("unchanged values must not add points: %+v", h)
	}
	// старый рост (до окна 7 дней) — не тревога
	tr := diskTrendOf("S1", rec.DiskHist["S1"], now)
	if tr.Sev != "" || len(tr.Grow) != 0 {
		t.Fatalf("no growth expected: %+v", tr)
	}

	put(now.Add(-2*24*time.Hour), disk(11, 2, 0))
	rec.DiskHist["S1"].Seen = now // диск в отчётах (тревоги пропавшего диска не держатся)
	rec.diskTrendAt = time.Time{}
	(&App{}).diskTrendsLocked(rec, now)
	if len(rec.DiskTrends) != 1 || rec.DiskTrends[0].Sev != "warning" || rec.DiskTrends[0].Pending != 2 {
		t.Fatalf("warning expected: %+v", rec.DiskTrends)
	}
	got := trendRaised(rec)
	w := got["smart:trend:S1"]
	if !strings.HasPrefix(w, "warning|диск WDC WD10EZEX начал деградировать|") || !strings.Contains(w, "переназначенные сектора 3 → 11") ||
		!strings.Contains(w, "ожидающих переназначения: 2") || !strings.Contains(w, "(серийный S1)") {
		t.Fatalf("warning alert: %v", got)
	}

	// +50 ошибок поверхности за неделю — критично
	put(now.Add(-1*24*time.Hour), disk(60, 4, 0))
	rec.DiskHist["S1"].Seen = now
	rec.diskTrendAt = time.Time{}
	(&App{}).diskTrendsLocked(rec, now)
	got = trendRaised(rec)
	if c := got["smart:trendx:S1"]; !strings.HasPrefix(c, "critical|диск WDC WD10EZEX быстро деградирует|") {
		t.Fatalf("critical alert: %v", got)
	}
	if _, dup := got["smart:trend:S1"]; dup {
		t.Fatalf("warning must not be raised with critical: %v", got)
	}
	// не чаще точки в час: два изменения за час — одна точка
	n := len(rec.DiskHist["S1"].Pts)
	put(now.Add(-23*time.Hour), disk(61, 4, 0))
	put(now.Add(-23*time.Hour+10*time.Minute), disk(62, 4, 0))
	if h := rec.DiskHist["S1"]; len(h.Pts) != n+1 || h.Pts[len(h.Pts)-1].V["realloc"] != 62 {
		t.Fatalf("hourly merge: %+v", h.Pts)
	}
}

func TestDiskTrendInterfaceAndReset(t *testing.T) {
	now := time.Now()
	rec := &AgentRec{ID: "a2"}
	put := func(at time.Time, media, other int64) {
		rec.Report = &report.Report{Hardware: &report.Hardware{Disks: []report.HWDisk{{ID: "c0-32:1", Name: "Диск 32:1", Model: "ST600", LifeLeft: -1,
			ErrCounts: true, MediaErrors: media, OtherErrors: other}}}}
		recordDiskHistLocked(rec, at)
	}
	// счётчик ошибок носителя сбросился (диск заменили, серийного номера нет):
	// рост считается от нового значения, «прочие» выросли — интерфейс
	put(now.Add(-20*24*time.Hour), 100, 0)
	put(now.Add(-3*24*time.Hour), 0, 0)
	put(now.Add(-1*24*time.Hour), 0, 5)
	tr := diskTrendOf("c0-32:1", rec.DiskHist["c0-32:1"], now)
	if tr.Sev != "warning" || len(tr.Grow) != 1 || tr.Grow[0].Attr != "othererr" || tr.Grow[0].Was != 0 || tr.Grow[0].Now != 5 {
		t.Fatalf("interface growth: %+v", tr)
	}
	rec.DiskTrends = []DiskTrend{tr}
	got := trendRaised(rec)
	if w := got["smart:trend:c0-32:1"]; !strings.Contains(w, "ошибки интерфейса диска Диск 32:1 (ST600)") || !strings.Contains(w, "кабель") || strings.Contains(w, "серийный") {
		t.Fatalf("interface alert: %v", got)
	}
}

func TestDiskTrendWearForecast(t *testing.T) {
	now := time.Now()
	rec := &AgentRec{ID: "a3"}
	put := func(at time.Time, left int) {
		rec.Report = &report.Report{Hardware: &report.Hardware{Disks: []report.HWDisk{{ID: "c0-32:4", Serial: "SSD9", Name: "Диск 32:4", Media: "SSD", LifeLeft: left}}}}
		recordDiskHistLocked(rec, at)
	}
	put(now.Add(-60*24*time.Hour), 40)
	put(now.Add(-40*24*time.Hour), 30)
	put(now.Add(-20*24*time.Hour), 20)
	put(now, 20)
	tr := diskTrendOf("SSD9", rec.DiskHist["SSD9"], now)
	// 20% ресурса за 40 дней = 0,5%/сут; до 10% остатка (90% израсходовано) — 20 дней
	if tr.WearPerDay < 0.49 || tr.WearPerDay > 0.51 || tr.WearDays < 19 || tr.WearDays > 21 || !tr.HW {
		t.Fatalf("wear forecast: %+v", tr)
	}
	rec.DiskTrends = []DiskTrend{tr}
	if w := trendRaised(rec)["smart:wear:SSD9"]; !strings.HasPrefix(w, "warning|ресурс SSD Диск 32:4 скоро закончится|") {
		t.Fatalf("wear alert: %q", w)
	}
	// мало наблюдений — прогноза нет
	h := &DiskHist{Pts: []DiskPoint{{T: now.Add(-5 * 24 * time.Hour), W: 10}, {T: now, W: 11}}}
	if tr := diskTrendOf("x", h, now); tr.WearDays != -1 {
		t.Fatalf("no forecast expected: %+v", tr)
	}
}

func TestDiskTrendAlertViaReport(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Гамма", AgentKey: "k1"}}
	rep := sampleReport()
	rep.PhysDisks = []report.PhysDisk{{Name: "ST2000DM008", Serial: "ZA1", Health: "Healthy", Attrs: true, Pending: 3}}
	a.handleReport("k1", "1.2.3.4", rep)
	a.mu.Lock()
	defer a.mu.Unlock()
	var found *Alert
	for _, al := range a.alerts {
		if al.Active && strings.HasSuffix(al.Key, ":smart:trend:ZA1") && al.Severity == "warning" && strings.Contains(al.Title, "нечитаемые сектора") {
			found = al
		}
	}
	if found == nil {
		var keys []string
		for _, al := range a.alerts {
			keys = append(keys, al.Key+" "+al.Title)
		}
		t.Fatalf("pending sectors alert not raised: %v", keys)
	}
	if c := a.pushCatOfLocked(found); c != "srvdisk" {
		t.Fatalf("push group: %q", c)
	}
}
