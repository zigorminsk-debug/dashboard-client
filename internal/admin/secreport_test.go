package admin

import (
	"encoding/json"
	"math/rand"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// secTestApp — данные аналитики + события безопасности: тревоги разных
// категорий, журнал сервера, атакующие адреса.
func secTestApp(t *testing.T, now time.Time) *App {
	t.Helper()
	a := analyticsApp(t, now)
	ago := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	ack := func(h int, m int) *time.Time { x := ago(h).Add(time.Duration(m) * time.Minute); return &x }
	end := func(h int) *time.Time { x := ago(h); return &x }
	a.agents["dc1"] = &AgentRec{ID: "dc1", ClientID: "c2", Hostname: "BETA-DC01", Kind: "server",
		Sec: &SecState{
			Journal: []SecNote{
				{Time: ago(3), Sev: "critical", Kind: "canary", Text: "Изменён файл-приманка \\\\BETA-DC01\\share"},
				{Time: ago(4), Sev: "warning", Kind: "user-created", Text: "создана учётная запись ivanov.p"},
				{Time: ago(5), Sev: "info", Kind: "lockout", Text: "не попадает: info"},
			},
			Attackers: []SecAttacker{
				{IP: "45.155.205.10", First: ago(40), Last: ago(2), Peak: 340, Users: []string{"Administrator", "ivanov.p", "CORP\\admin"}},
				{IP: "10.0.0.5", First: ago(40), Last: ago(2), Peak: 999, Users: []string{"x"}},         // локальный — не атака из интернета
				{IP: "91.10.10.10", First: ago(900), Last: ago(800), Peak: 50, Users: []string{"test"}}, // вне периода
			}}}
	a.incidents = append(a.incidents,
		&Incident{ID: "s1", Key: "agent:dc1:brute", ClientID: "c2", AgentID: "dc1", Severity: "critical", Title: "Бета / BETA-DC01: подбор паролей с 45.155.205.10", Start: ago(20), End: end(18), AckedAt: ack(20, 4)},
		&Incident{ID: "s2", Key: "agent:dc1:newadmin:petrov", ClientID: "c2", AgentID: "dc1", Severity: "critical", Title: "Бета / BETA-DC01: новый член группы Администраторы домена: petrov", Start: ago(10)},
		&Incident{ID: "s3", Key: "agent:dc1:canary:share", ClientID: "c2", AgentID: "dc1", Severity: "critical", Title: "BETA-DC01: изменён файл-приманка", Start: ago(3), AckedAt: ack(3, 12)},
		&Incident{ID: "s4", Key: "agent:hw1:threat:miner", ClientID: "c1", AgentID: "hw1", Severity: "warning", Title: "esx1: майнер", Start: ago(7), End: end(6)},
		// не считаются: принятая «ОК», закрытая молча, не безопасность
		&Incident{ID: "s5", Key: "agent:dc1:brute", ClientID: "c2", AgentID: "dc1", Severity: "critical", Title: "x", Start: ago(9), Closed: "approved"},
		&Incident{ID: "s6", Key: "agent:dc1:logclear:x", ClientID: "c2", AgentID: "dc1", Severity: "critical", Title: "x", Start: ago(9), Closed: "silent"})
	a.alerts = append(a.alerts, &Alert{ID: "sa", Key: "agent:dc1:newadmin:petrov", ClientID: "c2", Severity: "critical", Title: "x", Active: true, Since: ago(10)})
	return a
}

func TestSecCatOf(t *testing.T) {
	for kind, want := range map[string]string{"brute": "brute", "breach:1.2.3.4": "breach", "ransom": "ransom", "canary:x": "ransom",
		"newadmin:a": "admin", "newuser:b": "account", "logclear:s": "logclear", "shadowsgone:c": "shadows", "threat:m": "malware",
		"av": "av", "avthreat:z": "av", "anomaly:cpu": "anomaly", "lockouts:x": "lockout", "taskchg:t": "tasks", "cpu": "", "raid:disk:1": ""} {
		if got := secCatOfKind(kind); got != want {
			t.Errorf("%s: %q, want %q", kind, got, want)
		}
	}
	for _, c := range secCats {
		if c.ID == "" || c.Title == "" || !strings.HasPrefix(c.Color, "#") {
			t.Errorf("категория без названия или цвета: %+v", c)
		}
	}
}

func TestSecReportData(t *testing.T) {
	now := time.Now()
	a := secTestApp(t, now)
	a.mu.RLock()
	d := a.secReportLocked(30, "", now)
	one := a.secReportLocked(30, "c1", now)
	a.mu.RUnlock()
	var inc, jr int
	cats := map[string]int{}
	for _, e := range d.Events {
		if e.Src == "i" {
			inc++
			cats[e.Cat]++
		} else {
			jr++
		}
	}
	if inc != 4 || cats["brute"] != 1 || cats["admin"] != 1 || cats["ransom"] != 1 || cats["malware"] != 1 {
		t.Fatalf("тревоги: %d %v", inc, cats)
	}
	if jr != 2 {
		t.Fatalf("журнал (без info): %d", jr)
	}
	for _, e := range d.Events {
		if e.Title == "x" {
			t.Fatal("в отчёт попала принятая «ОК» или закрытая молча тревога")
		}
		if e.Cat == "brute" && (e.H != "BETA-DC01" || e.Ack != 4 || e.End == nil) {
			t.Fatalf("подбор паролей: %+v", e)
		}
		if e.Cat == "admin" && e.Src == "i" && e.Ack != -1 {
			t.Fatalf("неподтверждённая тревога: %+v", e)
		}
	}
	if len(d.Attackers) != 1 || d.Attackers[0].IP != "45.155.205.10" || d.Attackers[0].Peak != 340 || d.Attackers[0].Clients[0] != "c2" {
		t.Fatalf("атакующие: %+v", d.Attackers)
	}
	if d.Active != 1 {
		t.Fatalf("активных: %d", d.Active)
	}
	if len(one.Events) != 1 || one.Events[0].C != "c1" || len(one.Attackers) != 0 || len(one.Clients) != 1 {
		t.Fatalf("отчёт одного клиента: %+v", one)
	}
	// неделя: события старше 7 дней не входят
	a.mu.RLock()
	w := a.secReportLocked(1, "", now)
	a.mu.RUnlock()
	for _, e := range w.Events {
		if now.Sub(e.T) > 24*time.Hour {
			t.Fatalf("событие вне периода: %+v", e)
		}
	}
}

func TestSecReportPage(t *testing.T) {
	now := time.Now()
	a := secTestApp(t, now)
	a.data.Clients[1].Name = `Бета</script><script>alert(1)</script>`
	w := httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/security/report?days=30&client=c2", nil))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, body)
	}
	checkLetterhead(t, "отчёт по угрозам", body)
	for _, want := range []string{`id="nm-sr-data"`, `<script src="/secreport.js"></script>`, `<script src="/print.js"></script>`, `id="nm-print"`,
		`href="/secreport.css"`, "Анализ угроз", `value="c2" selected`, "BETA-DC01"} {
		if !strings.Contains(body, want) {
			t.Errorf("нет %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)") || strings.Contains(body, "<script>") || inlineHandler.MatchString(body) {
		t.Fatal("встроенный код или имя клиента вырвалось из JSON")
	}
	m := regexp.MustCompile(`(?s)id="nm-sr-data">(.*?)</script>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("нет блока данных")
	}
	var d secReport
	if err := json.Unmarshal([]byte(m[1]), &d); err != nil {
		t.Fatal(err)
	}
	if d.Client != "c2" || len(d.Events) == 0 {
		t.Fatalf("данные: %+v", d)
	}
	for _, e := range d.Events {
		if e.C != "c2" {
			t.Fatalf("чужой клиент в отчёте клиента: %+v", e)
		}
	}
}

// Презентация: настоящие названия клиентов, имена серверов, IP, личные
// логины и тексты тревог в страницу не попадают; контакты и разработчик — есть.
func TestPresentationAnonymous(t *testing.T) {
	now := time.Now()
	a := secTestApp(t, now)
	a.agents["fs"] = &AgentRec{ID: "fs", ClientID: "c3", Hostname: "GAMMA-1C-SRV", Kind: "server"}
	a.incidents = append(a.incidents, &Incident{ID: "g1", Key: "agent:fs:backup:Daily", ClientID: "c3", AgentID: "fs", Severity: "critical",
		Title: "Гамма / GAMMA-1C-SRV: резервная копия Daily не создана", Message: "\\\\192.168.7.15\\backup недоступен", Start: now.Add(-50 * time.Hour)})
	w := httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/presentation?days=30", nil))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	for _, bad := range []string{"Альфа", "Бета", "Гамма", "esx1", "BETA-DC01", "GAMMA-1C-SRV", "45.155.205.10", "192.168.7.15", "ivanov", "petrov",
		"Daily", "PowerEdge", "ABC123", "boss@alfa.by", "Ленина"} {
		if strings.Contains(body, bad) {
			t.Errorf("в презентацию попало %q", bad)
		}
	}
	checkLetterhead(t, "презентация", body)
	for _, want := range []string{`id="nm-pr-data"`, `<script src="/present.js"></script>`, `href="/present.css"`, "info@csl.by", "+375 29 337 14 12",
		"Компьютерная безопасность", "ООО «Сервис»"} {
		if !strings.Contains(body, want) {
			t.Errorf("нет %q", want)
		}
	}
	if strings.Contains(body, "<script>") || inlineHandler.MatchString(body) {
		t.Fatal("встроенный код в презентации")
	}
	m := regexp.MustCompile(`(?s)id="nm-pr-data">(.*?)</script>`).FindStringSubmatch(body)
	var p presentation
	if m == nil || json.Unmarshal([]byte(m[1]), &p) != nil {
		t.Fatal("нет данных презентации")
	}
	if p.Orgs != 3 || p.Total == 0 || p.Sec.Attackers != 1 || p.Sec.MaxPeak != 340 || len(p.Cases) == 0 || len(p.OrgRows) != 3 {
		t.Fatalf("сводка: orgs=%d total=%d sec=%+v cases=%d", p.Orgs, p.Total, p.Sec, len(p.Cases))
	}
	logins := map[string]bool{}
	for _, l := range p.Sec.Logins {
		logins[l.Title] = true
	}
	if !logins["administrator"] || !logins["admin"] || len(logins) != 2 {
		t.Fatalf("логины (только общеизвестные, без домена): %+v", p.Sec.Logins)
	}
	roles := map[string]bool{}
	groups := map[string]bool{}
	for _, c := range p.Cases {
		roles[c.Role] = true
		groups[c.Group] = true
		if c.Org == "" || strings.Contains(c.Org, "Альфа") {
			t.Fatalf("организация в примере: %+v", c)
		}
	}
	if !roles["контроллер домена"] || !roles["сервер 1С"] || !groups["security"] || !groups["backup"] || !groups["hardware"] {
		t.Fatalf("роли и разделы примеров: %v %v", roles, groups)
	}
	if p.Provider.Name != "ООО «Сервис»" || p.Dev.Email != "info@csl.by" {
		t.Fatalf("контакты: %+v %+v", p.Provider, p.Dev)
	}
}

func TestPresentationNames(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	real := map[string]bool{"северный вектор": true}
	names := prNames(rng, 200, real)
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Fatalf("повтор названия %q", n)
		}
		seen[n] = true
		if strings.Contains(strings.ToLower(n), "северный вектор") {
			t.Fatalf("совпало с настоящим клиентом: %q", n)
		}
	}
	if len(names) != 200 {
		t.Fatalf("названий: %d", len(names))
	}
	// при каждом открытии — новые
	a, b := prNames(rand.New(rand.NewSource(1)), 5, nil), prNames(rand.New(rand.NewSource(2)), 5, nil)
	if strings.Join(a, "|") == strings.Join(b, "|") {
		t.Fatal("названия не меняются")
	}
}

func TestPrRole(t *testing.T) {
	for host, want := range map[string]string{"SRV-DC01": "контроллер домена", "srv-1c": "сервер 1С", "SQL01": "сервер баз данных",
		"SRV-RDP01": "терминальный сервер", "SRV-FS": "файловый сервер", "MAIL": "почтовый сервер", "BACKUP01": "сервер резервного копирования", "SRV-APP": "сервер"} {
		if got := prRole(&AgentRec{Hostname: host, Kind: "server"}); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
	if prRole(&AgentRec{Hostname: "x", Source: "hardware"}) != "физический сервер" {
		t.Error("оборудование")
	}
}
