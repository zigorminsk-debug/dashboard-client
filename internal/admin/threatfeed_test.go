package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Tests never download the real feeds: threatFeedGet answers from fixtures
// (set before any test starts, like the fake Telegram in diag_test.go).
func init() {
	threatFeedGet = func(ctx context.Context, u string, max int64) ([]byte, error) {
		if u == tfKEVURL {
			return []byte(testKEVJSON(time.Now())), nil
		}
		for _, s := range tfSources {
			if s.URL == u {
				return []byte(testRSS(s.Site, time.Now())), nil
			}
		}
		return nil, errors.New("тест: сеть запрещена: " + u)
	}
}

func testRSS(site string, now time.Time) string {
	d := func(h int) string { return now.Add(-time.Duration(h) * time.Hour).Format(time.RFC1123Z) }
	return `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>x</title>
<item><title>Шифровальщик атакует серверы 1С &amp; RDP</title><link>https://` + site + `/news/1</link><pubDate>` + d(2) + `</pubDate><description><![CDATA[<script>alert(1)</script>]]></description></item>
<item><title>Критическая уязвимость в Windows: выпущено обновление</title><link>https://` + site + `/news/2</link><pubDate>` + d(30) + `</pubDate></item>
<item><title>Старое</title><link>https://` + site + `/old</link><pubDate>` + d(24*200) + `</pubDate></item>
</channel></rss>`
}

func testKEVJSON(now time.Time) string {
	day := func(d int) string { return now.AddDate(0, 0, -d).Format("2006-01-02") }
	return `{"catalogVersion":"2026.11.29","count":4,"vulnerabilities":[
{"cveID":"CVE-2026-0001","vendorProject":"Microsoft","product":"Windows","vulnerabilityName":"Windows RDP RCE","dateAdded":"` + day(3) + `","shortDescription":"x","knownRansomwareCampaignUse":"Known"},
{"cveID":"CVE-2026-0002","vendorProject":"Microsoft","product":"Exchange Server","vulnerabilityName":"Exchange SSRF","dateAdded":"` + day(10) + `","shortDescription":"x","knownRansomwareCampaignUse":"Unknown"},
{"cveID":"CVE-2026-0003","vendorProject":"VMware","product":"ESXi","vulnerabilityName":"ESXi heap overflow","dateAdded":"` + day(20) + `","shortDescription":"x","knownRansomwareCampaignUse":"Known"},
{"cveID":"CVE-2020-0004","vendorProject":"Oracle","product":"WebLogic","vulnerabilityName":"old","dateAdded":"2020-01-01","shortDescription":"x","knownRansomwareCampaignUse":"Unknown"}]}`
}

func TestTfParseRSS(t *testing.T) {
	now := time.Now()
	items, err := tfParseRSS([]byte(testRSS("securelist.ru", now)), "securelist.ru", 10)
	if err != nil || len(items) != 3 {
		t.Fatalf("%v %d", err, len(items))
	}
	if items[0].Title != "Шифровальщик атакует серверы 1С & RDP" || items[0].Link != "https://securelist.ru/news/1" || items[0].Time.IsZero() {
		t.Fatalf("%+v", items[0])
	}
	// Atom: ссылка в атрибуте href, дата в updated
	atom := `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>A</title><link href="https://securelist.ru/a"/><updated>2026-11-28T10:00:00Z</updated></entry></feed>`
	items, err = tfParseRSS([]byte(atom), "securelist.ru", 10)
	if err != nil || len(items) != 1 || items[0].Link != "https://securelist.ru/a" || items[0].Time.IsZero() {
		t.Fatalf("atom: %v %+v", err, items)
	}
	// чужой домен, javascript: и http — ссылка отбрасывается, заголовок остаётся
	bad := `<rss><channel><item><title>B</title><link>javascript:alert(1)</link></item><item><title>C</title><link>https://evil.example/x</link></item></channel></rss>`
	items, err = tfParseRSS([]byte(bad), "securelist.ru", 10)
	if err != nil || len(items) != 2 || items[0].Link != "" || items[1].Link != "" {
		t.Fatalf("ссылки: %v %+v", err, items)
	}
	if _, err := tfParseRSS([]byte(`<html>не лента</html>`), "x", 10); err == nil {
		t.Fatal("пустая лента без ошибки")
	}
}

func TestTfParseKEVAndSummary(t *testing.T) {
	now := time.Now()
	ver, list, err := tfParseKEV([]byte(testKEVJSON(now)))
	if err != nil || ver != "2026.11.29" || len(list) != 4 || list[0].CVE != "CVE-2026-0001" || !list[0].Ransom {
		t.Fatalf("%v %s %+v", err, ver, list)
	}
	s := kevSummary(list, now, 30)
	if s.Total != 4 || s.Added != 3 || s.Ransom != 2 || s.MS != 2 {
		t.Fatalf("сводка: %+v", s)
	}
	if _, _, err := tfParseKEV([]byte(`{"vulnerabilities":[]}`)); err == nil {
		t.Fatal("пустой каталог без ошибки")
	}
}

func TestThreatFoots(t *testing.T) {
	now := time.Now()
	a := newTestApp(t)
	a.refreshThreatFeeds(time.Minute, time.Hour, 5*time.Second)
	feeds, kev, list := a.threatSnapshot(now, 30)
	if len(feeds) != len(tfSources) || kev.Added != 3 || len(list) != 4 {
		t.Fatalf("снимок: %d лент, %+v, %d", len(feeds), kev, len(list))
	}
	f := threatFoots(feeds, now, 8)
	if len(f) != 2*len(tfSources) {
		t.Fatalf("сноски (старше 4 месяцев не берутся): %d %+v", len(f), f)
	}
	// по очереди из разных источников, свежие — первыми
	if f[0].Src == f[1].Src || !strings.Contains(f[0].Title, "Шифровальщик") || !f[0].Fresh || f[0].Date != now.Add(-2*time.Hour).Local().Format("02.01.2006") {
		t.Fatalf("порядок: %+v", f[:2])
	}
	// кэш переживает перезапуск
	b := &App{dir: a.dir}
	feeds2, _, list2 := b.threatSnapshot(now, 30)
	if len(feeds2) != len(feeds) || len(list2) != 4 {
		t.Fatalf("кэш threatfeeds.json: %d %d", len(feeds2), len(list2))
	}
	// выключено в настройках — ни одного запроса
	c := newTestApp(t)
	c.data.Settings.ThreatFeedsOff = true
	calls := 0
	old := threatFeedGet
	threatFeedGet = func(ctx context.Context, u string, max int64) ([]byte, error) { calls++; return old(ctx, u, max) }
	defer func() { threatFeedGet = old }()
	c.refreshThreatFeeds(time.Minute, time.Hour, time.Second)
	if calls != 0 {
		t.Fatalf("запросов при выключенной загрузке: %d", calls)
	}
}

// источник недоступен — остаются прежние новости с пометкой «из кэша»
func TestThreatFeedOffline(t *testing.T) {
	a := newTestApp(t)
	a.refreshThreatFeeds(time.Minute, time.Hour, 5*time.Second)
	old := threatFeedGet
	threatFeedGet = func(ctx context.Context, u string, max int64) ([]byte, error) {
		return nil, fmt.Errorf("нет сети")
	}
	defer func() { threatFeedGet = old }()
	a.tfFetchFeed(tfSources[0])
	feeds, _, _ := a.threatSnapshot(time.Now(), 30)
	for _, f := range feeds {
		if f.ID == tfSources[0].ID && (!f.Offline || len(f.Items) == 0) {
			t.Fatalf("%+v", f)
		}
	}
}

// Новые разделы презентации: обстановка на момент выгрузки (сноски и KEV),
// контроль уязвимостей, инвентаризация; модели и серийные номера не попадают.
func TestPresentationExtras(t *testing.T) {
	now := time.Now()
	a := secTestApp(t, now)
	tr, fa := true, false
	a.agents["dc1"].Report = &report.Report{OS: "Windows Server 2012 R2 Standard",
		WinUpdate: &report.WinUpdate{CheckedAt: now.Add(-time.Hour), Pending: 3, Security: 2},
		RDP:       &report.RdpStatus{Enabled: true, NLA: false, Port: 3389},
		Antivirus: &report.Antivirus{Name: "Kaspersky", Enabled: true, RealTime: true},
		Security:  &report.SecReport{LogonAudit: &tr, AccessAudit: &fa}}
	a.agents["dc1"].LastSeen = now
	w := httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/presentation?days=30", nil))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	for _, bad := range []string{"PowerEdge", "ABC123", "ST600MM0208", "Bay 1", "BETA-DC01", "esx1", "Бета", "Альфа"} {
		if strings.Contains(body, bad) {
			t.Errorf("в презентацию попало %q", bad)
		}
	}
	m := regexp.MustCompile(`(?s)id="nm-pr-data">(.*?)</script>`).FindStringSubmatch(body)
	var p presentation
	if m == nil || json.Unmarshal([]byte(m[1]), &p) != nil {
		t.Fatal("нет данных презентации")
	}
	if p.Threat.Off || p.Threat.At == "" || len(p.Threat.Foots) == 0 || p.Threat.KEV.Added != 3 || len(p.Threat.Feeds) != len(tfSources) {
		t.Fatalf("обстановка: %+v", p.Threat)
	}
	for _, f := range p.Threat.Foots {
		if f.Src == "" || f.Date == "" || !strings.HasPrefix(f.Link, "https://") {
			t.Fatalf("сноска без источника, даты или ссылки: %+v", f)
		}
	}
	if p.Vuln.Servers == 0 || len(p.Vuln.Checks) == 0 || p.Vuln.SecPending == 0 {
		t.Fatalf("уязвимости: %+v", p.Vuln)
	}
	for _, c := range p.Vuln.Checks {
		if !strings.Contains(c.Why, "→") {
			t.Fatalf("нет цепочки «причина → последствие»: %+v", c)
		}
	}
	if len(p.Inv.Equip) == 0 || (p.Inv.Plan == nil && p.Inv.Fail == nil) {
		t.Fatalf("инвентаризация: %+v", p.Inv)
	}
	for _, e := range p.Inv.Equip {
		if e.Org == "" || e.Item == "" || e.Why == "" {
			t.Fatalf("позиция без организации, названия или обоснования: %+v", e)
		}
	}
	// выключено — без сносок и без запросов
	a.data.Settings.ThreatFeedsOff = true
	w = httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/presentation?days=30", nil))
	m = regexp.MustCompile(`(?s)id="nm-pr-data">(.*?)</script>`).FindStringSubmatch(w.Body.String())
	p = presentation{}
	if m == nil || json.Unmarshal([]byte(m[1]), &p) != nil || !p.Threat.Off || len(p.Threat.Foots) != 0 {
		t.Fatalf("выключено: %+v", p.Threat)
	}
}

func TestPrSpec(t *testing.T) {
	for in, want := range map[string]string{
		"600 ГБ, SAS, слот Bay 1, s/n S1": "600 ГБ, SAS",
		"Enclosure 1, 8 ГБ DDR4":          "8 ГБ DDR4",
		"600 ГБ, HDD, Bay 1":              "600 ГБ, HDD",
		`C:\Windows, 120 ГБ`:              "120 ГБ",
	} {
		if got := prSpec(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
