package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/snmp"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
)

func newTestApp(t *testing.T) *App {
	t.Helper()
	dir, err := os.MkdirTemp("", "nmtest")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		time.Sleep(100 * time.Millisecond) // background event writes
		os.RemoveAll(dir)
	})
	a, err := New(Options{DataDir: dir, Dev: true})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// ---------------------------------------------------------------- schedule

func TestMaintWindow(t *testing.T) {
	loc := time.Local
	mon := time.Date(2026, 11, 30, 2, 30, 0, 0, loc) // Monday
	w := MaintWindow{Days: []int{1}, From: "02:00", To: "04:00"}
	if !w.Active(mon) {
		t.Fatal("window must be active on Monday 02:30")
	}
	if w.Active(mon.Add(2 * time.Hour)) {
		t.Fatal("window must end at 04:00")
	}
	if w.Active(mon.AddDate(0, 0, 1)) {
		t.Fatal("window must not be active on Tuesday")
	}
	// over midnight: Sunday 23:00 – 01:00 belongs to Sunday
	night := MaintWindow{Days: []int{7}, From: "23:00", To: "01:00"}
	sun := time.Date(2026, 11, 29, 23, 30, 0, 0, loc)
	if !night.Active(sun) || !night.Active(sun.Add(time.Hour)) {
		t.Fatal("overnight window must cover Sunday 23:30 and Monday 00:30")
	}
	if night.Active(sun.Add(2 * time.Hour)) {
		t.Fatal("overnight window must end at 01:00")
	}
	if got := night.End(sun); got.Hour() != 1 || got.Day() != 30 {
		t.Fatalf("End = %v", got)
	}
	c := &Client{Maintenance: []MaintWindow{w}}
	if !c.IsPaused(mon) {
		t.Fatal("client must be paused during maintenance")
	}
	if ok, desc := inWindows(c.Maintenance, mon); !ok || !strings.Contains(desc, "04:00") {
		t.Fatalf("inWindows = %v %q", ok, desc)
	}
	if got := cleanWindows([]MaintWindow{{From: "25:00", To: "01:00"}, {Days: []int{0, 3, 9}, From: "1:00", To: "2:00"}}); len(got) != 1 || len(got[0].Days) != 1 {
		t.Fatalf("cleanWindows = %+v", got)
	}
}

func TestQuietHours(t *testing.T) {
	s := defaultSettings()
	s.QuietEnabled = true
	night := time.Date(2026, 11, 29, 3, 0, 0, 0, time.Local)
	day := time.Date(2026, 11, 29, 12, 0, 0, 0, time.Local)
	if !quietNow(s, night) || quietNow(s, day) {
		t.Fatal("quiet hours 23:00–08:00 broken")
	}
	s.QuietEnabled = false
	if quietNow(s, night) {
		t.Fatal("disabled quiet hours must not be active")
	}
}

func TestParseDur(t *testing.T) {
	for in, want := range map[string]int{"30": 30, "30м": 30, "2ч": 120, "1д": 1440, "3h": 180, "15min": 15} {
		if got, ok := parseDurMin(in); !ok || got != want {
			t.Errorf("parseDurMin(%q) = %d %v, want %d", in, got, ok, want)
		}
	}
	if _, ok := parseDurMin("abc"); ok {
		t.Error("abc must not parse")
	}
}

// ---------------------------------------------------------------- dependencies

func TestParentDependency(t *testing.T) {
	a := newTestApp(t)
	router := &Host{ID: "r", Name: "Роутер", Kind: "router", Enabled: true}
	srv := &Host{ID: "s", Name: "Сервер", Kind: "server", Enabled: true, ParentID: "r"}
	nas := &Host{ID: "n", Name: "NAS", Kind: "nas", Enabled: true, ParentID: "s"}
	c := &Client{ID: "c", Name: "Офис", Hosts: []*Host{router, srv, nas}}
	a.data.Clients = []*Client{c}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status["r"] = &HostStatus{State: "down", LastError: "нет ответа"}
	a.status["s"] = &HostStatus{State: "down"}
	a.status["n"] = &HostStatus{State: "down"}
	a.raiseLocked(alertSpec{Key: "host:r", ClientID: "c", HostID: "r", Severity: "critical", Title: "Офис: Роутер не отвечает", Message: "x"})
	a.raiseLocked(alertSpec{Key: "host:s", ClientID: "c", HostID: "s", Severity: "critical", Title: "Офис: Сервер не отвечает", Message: "x"})
	if p, _ := a.parentStatusLocked(c, nas.ParentID); p == nil || p.ID != "s" {
		t.Fatalf("parent of NAS = %v", p)
	}
	if d := descendants(c, "r"); len(d) != 2 {
		t.Fatalf("descendants = %d", len(d))
	}
	a.mergeChildrenLocked(c, "r", time.Now())
	a.refreshParentAlertLocked(c, "r")
	active := 0
	var title, msg string
	for _, al := range a.alerts {
		if al.Active {
			active++
			title, msg = al.Title, al.Message
		}
	}
	if active != 1 {
		t.Fatalf("expected one combined alert, got %d", active)
	}
	if !strings.Contains(title, "офис недоступен") || !strings.Contains(msg, "Сервер") || !strings.Contains(msg, "NAS") {
		t.Fatalf("combined alert: %q / %q", title, msg)
	}
	// a merged child's incident is closed silently
	for _, in := range a.incidents {
		if in.HostID == "s" && in.Closed != "silent" {
			t.Fatal("child incident must be closed silently")
		}
	}
	validateParents(&Client{Hosts: []*Host{{ID: "a", ParentID: "b"}, {ID: "b", ParentID: "a"}, {ID: "x", ParentID: "zz"}}})
}

func TestValidateParentsCycle(t *testing.T) {
	c := &Client{Hosts: []*Host{{ID: "a", ParentID: "b"}, {ID: "b", ParentID: "a"}, {ID: "x", ParentID: "missing"}, {ID: "y", ParentID: "y"}}}
	validateParents(c)
	if c.Hosts[0].ParentID != "" && c.Hosts[1].ParentID != "" {
		t.Fatal("cycle not broken")
	}
	if c.Hosts[2].ParentID != "" || c.Hosts[3].ParentID != "" {
		t.Fatal("invalid parents not cleared")
	}
}

func TestPrivateHost(t *testing.T) {
	for addr, want := range map[string]bool{"192.168.1.1": true, "10.0.0.5:3389": true, "26.12.1.4": true, "100.70.1.1": true,
		"8.8.8.8": false, "example.com": false, "93.84.1.1": false} {
		if got := isPrivateHost(addr); got != want {
			t.Errorf("isPrivateHost(%q) = %v", addr, got)
		}
	}
}

// ---------------------------------------------------------------- incidents

func TestIncidentLifecycle(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c", Name: "Клиент"}}
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "host:1", ClientID: "c", HostID: "1", Severity: "critical", Title: "Клиент: сервер не отвечает", Message: "ping"})
	if len(a.incidents) != 1 || a.incidents[0].End != nil {
		a.mu.Unlock()
		t.Fatal("incident not opened")
	}
	id := a.incidents[0].ID
	a.mu.Unlock()
	if !a.AddComment(id, "Перезагрузили роутер", "ui") {
		t.Fatal("comment not added")
	}
	a.Ack("")
	a.mu.Lock()
	a.resolveLocked("host:1", "восстановлен", false)
	in := a.incidents[0]
	a.mu.Unlock()
	if in.End == nil || in.AckedAt == nil || len(in.Comments) != 1 || in.Closed != "" {
		t.Fatalf("incident state: %+v", in)
	}
	// persistence
	a.saveIncidents()
	b := &App{dir: a.dir}
	b.loadIncidents()
	if len(b.incidents) != 1 || b.incidents[0].Comments[0].Text != "Перезагрузили роутер" {
		t.Fatal("incidents not persisted")
	}
	// one-shot alerts do not create incidents
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "x:1", Severity: "warning", Title: "t", OneShot: true})
	n := len(a.incidents)
	a.mu.Unlock()
	if n != 1 {
		t.Fatal("one-shot alert created an incident")
	}
}

func TestTelegramCommands(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Аптека Центр"}, {ID: "c2", Name: "Аптека Север"}, {ID: "c3", Name: "Склад"}}
	if out := a.tgCommand("/status"); !strings.Contains(out, "Всё работает") {
		t.Fatalf("/status: %s", out)
	}
	if out := a.tgCommand("/pause аптека 2ч"); !strings.Contains(out, "несколько") {
		t.Fatalf("ambiguous pause: %s", out)
	}
	if out := a.tgCommand("/pause склад 2ч"); !strings.Contains(out, "обслуживание") {
		t.Fatalf("pause: %s", out)
	}
	if c := a.findClient("c3"); !c.Paused || time.Until(c.PausedUntil) < 119*time.Minute {
		t.Fatalf("client not paused for 2h: %+v", c)
	}
	a.tgCommand("/resume склад")
	if a.findClient("c3").Paused {
		t.Fatal("resume failed")
	}
	if out := a.tgCommand("/ack 5"); !strings.Contains(out, "номер") {
		t.Fatalf("/ack: %s", out)
	}
	if !tgAllowed(Settings{TelegramChat: "123, -100555"}, -100555) || tgAllowed(Settings{TelegramChat: "123"}, 999) {
		t.Fatal("tgAllowed")
	}
}

// ---------------------------------------------------------------- history

func TestHistoryAndForecast(t *testing.T) {
	h := newHistory()
	start := time.Now().Add(-10 * 24 * time.Hour)
	// disk grows by 2 GB/day from 100 GB
	for i := 0; i < 10*24; i++ {
		ts := start.Add(time.Duration(i) * time.Hour)
		h.Add("d", ts, 100+2*float64(i)/24)
		h.Add("up", ts, map[bool]float64{true: 1, false: 0}[i%10 != 0])
	}
	pts := h.QueryRes("d", start, time.Now(), 1)
	if len(pts) < 200 {
		t.Fatalf("hourly points = %d", len(pts))
	}
	eta, slope := Forecast(pts, 120, 200, time.Now())
	if slope < 1.9 || slope > 2.1 {
		t.Fatalf("slope = %v", slope)
	}
	if d := eta.Hours() / 24; d < 39 || d > 41 {
		t.Fatalf("eta = %v days", d)
	}
	if v, n := h.Ratio("up", start, time.Now()); n == 0 || v < 0.89 || v > 0.91 {
		t.Fatalf("uptime ratio = %v (%d)", v, n)
	}
	// persistence
	path := t.TempDir() + "/h.bin"
	if err := h.Save(path); err != nil {
		t.Fatal(err)
	}
	h2 := loadHistory(path)
	if len(h2.QueryRes("d", start, time.Now(), 1)) != len(pts) {
		t.Fatal("history not persisted")
	}
	h2.Delete("d")
	if len(h2.Keys("")) != 1 {
		t.Fatal("delete failed")
	}
	if eta, _ := Forecast(pts[:3], 1, 2, time.Now()); eta != -1 {
		t.Fatal("too few points must give no forecast")
	}
}

// ---------------------------------------------------------------- backups

func TestPBKDF2Vector(t *testing.T) {
	// RFC 7914, section 11
	got := hex.EncodeToString(pbkdf2SHA256([]byte("passwd"), []byte("salt"), 1, 64))
	want := "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	if got != want {
		t.Fatalf("pbkdf2 = %s", got)
	}
}

func TestBackupSealOpen(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c", Name: "Клиент", Hosts: []*Host{{ID: "h", Name: "srv", Password: "secret"}}}}
	a.data.Settings.DataBackupPassword = "pa$$"
	a.data.Settings.DataBackupDir = t.TempDir()
	path, err := a.CreateBackup("test")
	if err != nil {
		t.Fatal(err)
	}
	files := listBackups(a.data.Settings.DataBackupDir)
	if len(files) != 1 || files[0].Encrypted != "password" || files[0].Path != path {
		t.Fatalf("listBackups = %+v", files)
	}
	b := readFile(t, path)
	if bytes.Contains(b, []byte("secret")) || bytes.Contains(b, []byte("Клиент")) {
		t.Fatal("backup is not encrypted")
	}
	if _, err := openBackup(b, "wrong"); err != errBackupPassword {
		t.Fatalf("wrong password: %v", err)
	}
	p, err := openBackup(b, "pa$$")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Data.Clients) != 1 || p.Data.Clients[0].Hosts[0].Password != "secret" {
		t.Fatal("backup content mismatch")
	}
	a.data.Clients = nil
	a.restorePayload(p, false)
	if len(a.data.Clients) != 1 || a.data.Clients[0].Name != "Клиент" {
		t.Fatal("restore failed")
	}
	// retention
	for i := 0; i < 5; i++ {
		writeTestFile(t, a.data.Settings.DataBackupDir+"/Zentrix CSL-2020-01-0"+string(rune('1'+i))+"_00-00.nmbak", "x")
	}
	pruneBackups(a.data.Settings.DataBackupDir, 3)
	if n := len(listBackups(a.data.Settings.DataBackupDir)); n != 3 {
		t.Fatalf("after prune: %d files", n)
	}
}

// ---------------------------------------------------------------- certificates & domains

func TestCertCheck(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	st := checkCert(context.Background(), strings.TrimPrefix(srv.URL, "https://"))
	if st.Error != "" {
		t.Fatal(st.Error)
	}
	if st.Expires.IsZero() || st.DaysLeft < 1 || st.Warning == "" {
		t.Fatalf("cert status: %+v", st)
	}
	_ = tls.VersionTLS12
}

func TestCertStagesAndAlerts(t *testing.T) {
	s := defaultSettings()
	s.CertWarnDays, s.CertCritDays = 30, 3
	if got := certStages(s); len(got) != 3 || got[0] != 30 || got[1] != 14 || got[2] != 3 {
		t.Fatalf("stages = %v", got)
	}
	a := newTestApp(t)
	a.data.Settings = s
	c := &Client{ID: "c", Name: "Клиент"}
	a.data.Clients = []*Client{c}
	a.mu.Lock()
	defer a.mu.Unlock()
	st := ExpiryStatus{Kind: "cert", Target: "mail.example.by", DaysLeft: 20, Expires: time.Now().AddDate(0, 0, 20)}
	a.expiryAlertLocked(c, st)
	st.DaysLeft = 10
	a.expiryAlertLocked(c, st)
	st.DaysLeft = 2
	a.expiryAlertLocked(c, st)
	var active []*Alert
	for _, al := range a.alerts {
		if al.Active {
			active = append(active, al)
		}
	}
	if len(active) != 1 || active[0].Severity != "critical" || !strings.Contains(active[0].Title, "2 дня") {
		t.Fatalf("alerts: %+v", active)
	}
	st.DaysLeft = 80
	a.expiryAlertLocked(c, st)
	for _, al := range a.alerts {
		if al.Active {
			t.Fatal("renewed certificate must resolve the alert")
		}
	}
}

func TestParseWhoisAndRDAP(t *testing.T) {
	by := "Domain Name: example.by\nRegistrar: Hoster.by\nCreation Date: 2015-03-12\nExpiration Date: 2027-03-12\n"
	exp, reg, err := parseWhois(by)
	if err != nil || exp.Format("2006-01-02") != "2027-03-12" || reg != "Hoster.by" {
		t.Fatalf("by: %v %v %v", exp, reg, err)
	}
	ru := "domain:        EXAMPLE.RU\nregistrar:     RU-CENTER-RU\npaid-till:     2027-05-01T21:00:00Z\n"
	if exp, _, err := parseWhois(ru); err != nil || exp.Year() != 2027 || exp.Month() != 5 {
		t.Fatalf("ru: %v %v", exp, err)
	}
	com := "   Registry Expiry Date: 2028-08-13T04:00:00Z\n   Registrar: Example Registrar, Inc.\n"
	if exp, _, err := parseWhois(com); err != nil || exp.Year() != 2028 {
		t.Fatalf("com: %v %v", exp, err)
	}
	if _, _, err := parseWhois("No match for domain"); err == nil || !strings.Contains(err.Error(), "не найден") {
		t.Fatalf("not found: %v", err)
	}
	rdap := `{"events":[{"eventAction":"registration","eventDate":"2000-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2029-02-03T10:00:00Z"}],
	"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Good Registrar"]]]}]}`
	exp, reg, err = parseRDAP([]byte(rdap))
	if err != nil || exp.Year() != 2029 || reg != "Good Registrar" {
		t.Fatalf("rdap: %v %v %v", exp, reg, err)
	}
	if got := splitList("https://mail.example.by/owa, vpn.example.by:8443\nexample.by;  example.by"); len(got) != 3 || got[0] != "mail.example.by" {
		t.Fatalf("splitList = %v", got)
	}
	if pluralDays(1) != "1 день" || pluralDays(3) != "3 дня" || pluralDays(11) != "11 дней" || pluralDays(22) != "22 дня" {
		t.Fatal("pluralDays")
	}
}

// runExpiryChecks: RDAP-сервер подменяется локальным, проверяется
// планировщик (первая проверка, тревога по порогу, чистка убранных целей).
func TestRunExpiryChecks(t *testing.T) {
	exp := time.Now().AddDate(0, 0, 20).UTC().Format(time.RFC3339)
	body := `{"events":[{"eventAction":"expiration","eventDate":"` + exp + `"}],
		"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Hoster.by"]]]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domain/example.by" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		io.WriteString(w, body)
	}))
	defer srv.Close()
	old := rdapBase
	rdapBase = srv.URL + "/domain/"
	t.Cleanup(func() { rdapBase = old })

	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа", Domains: "EXAMPLE.by"}
	a.data.Clients = []*Client{c}
	// устаревший статус убранного сертификата с активной тревогой — должен уйти
	a.expiry["cert|c1|old.example.by"] = ExpiryStatus{Kind: "cert", ClientID: "c1", Target: "old.example.by",
		Expires: time.Now().AddDate(0, 0, 5), DaysLeft: 5, CheckedAt: time.Now()}
	a.alerts = []*Alert{{Key: "cert:c1:old.example.by:30", ClientID: "c1",
		Severity: "warning", Title: "старая", Active: true, Since: time.Now()}}

	a.runExpiryChecks(true)

	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.expiry["domain|c1|example.by"]
	if st.Source != "rdap" || st.Registrar != "Hoster.by" || st.DaysLeft < 19 || st.DaysLeft > 20 || st.Error != "" {
		t.Fatalf("domain status: %+v", st)
	}
	var al *Alert
	for _, x := range a.alerts {
		if x.Key == "domain:c1:example.by:30" {
			al = x
		}
	}
	if al == nil || !al.Active || al.Severity != "warning" || !strings.Contains(al.Title, "истекает через "+pluralDays(st.DaysLeft)) {
		t.Fatalf("domain alert: %+v", al)
	}
	if _, ok := a.expiry["cert|c1|old.example.by"]; ok {
		t.Fatal("removed target kept in expiry")
	}
	for _, x := range a.alerts {
		if x.Key == "cert:c1:old.example.by:30" && x.Active {
			t.Fatal("alert of removed target still active")
		}
	}
}

// Сертификаты из хранилищ Windows (п.10): агент прислал — статус в expiry,
// тревога по порогу, запись в календаре «Сроки»; агент перестал присылать —
// статус и тревога ушли.
func TestStoreCertsToExpiry(t *testing.T) {
	a := newTestApp(t)
	na := time.Now().AddDate(0, 0, 20).UTC()
	c := &Client{ID: "c1", Name: "Альфа"}
	a.data.Clients = []*Client{c}
	sc := report.StoreCert{Store: "My", Thumb: "AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12",
		Subject: "CN=vpn.office.by, OU=IT", Issuer: "CN=Example CA, DC=local", NotAfter: na}
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "SRV-1C", ClientID: "c1", Report: &report.Report{Certs: []report.StoreCert{sc}}}

	a.runExpiryChecks(true)

	a.mu.Lock()
	st := a.expiry["cert|c1|store:ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"]
	if st.Source != "store" || st.Target != "vpn.office.by (SRV-1C)" || st.Issuer != "Example CA" || st.DaysLeft < 19 || st.DaysLeft > 20 {
		a.mu.Unlock()
		t.Fatalf("store cert status: %+v", st)
	}
	var al *Alert
	for _, x := range a.alerts {
		if x.Key == "cert:c1:vpn.office.by (srv-1c):30" {
			al = x
		}
	}
	cal := a.calendarLocked("c1", time.Now())
	a.mu.Unlock()
	if al == nil || !al.Active || al.Severity != "warning" || !strings.Contains(al.Title, "vpn.office.by") {
		t.Fatalf("store cert alert: %+v", al)
	}
	var item *CalendarItem
	for i := range cal {
		if cal[i].Auto && cal[i].Title == "vpn.office.by (SRV-1C)" {
			item = &cal[i]
		}
	}
	if item == nil || item.KindName != "SSL-сертификат" {
		t.Fatalf("calendar item: %+v", item)
	}

	// агент перестал присылать сертификат — статус и тревога уходят
	a.agents["a1"].Report.Certs = nil
	a.runExpiryChecks(true)
	a.mu.Lock()
	_, ok := a.expiry["cert|c1|store:ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"]
	a.mu.Unlock()
	if ok {
		t.Fatal("cert of silent agent kept")
	}
	for _, x := range a.alerts {
		if x.Key == "cert:c1:vpn.office.by (srv-1c):30" && x.Active {
			t.Fatal("alert of silent agent cert still active")
		}
	}

	// клиент на обслуживании: статус обновляется, тревога не поднимается
	a.agents["a1"].Report.Certs = []report.StoreCert{sc}
	c.Paused = true
	a.runExpiryChecks(true)
	a.mu.Lock()
	_, ok = a.expiry["cert|c1|store:ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"]
	a.mu.Unlock()
	if !ok {
		t.Fatal("cert of paused client lost")
	}
	for _, x := range a.alerts {
		if x.Key == "cert:c1:vpn.office.by (srv-1c):30" && x.Active {
			t.Fatal("alert raised for paused client")
		}
	}
}

func TestCertCN(t *testing.T) {
	if got := certCN("CN=vpn.office.by, OU=IT, DC=local"); got != "vpn.office.by" {
		t.Fatalf("certCN: %q", got)
	}
	if got := certCN("cn=mail.example.by"); got != "mail.example.by" {
		t.Fatalf("certCN lower: %q", got)
	}
	if got := certCN("7a:12:34"); got != "7a:12:34" {
		t.Fatalf("certCN no CN: %q", got)
	}
}

// ---------------------------------------------------------------- SNMP

// fakeSNMP answers GET/GETNEXT from a static MIB (snmp.Fake); change
// values with fakeSet.
var fakes = map[string]*snmp.Fake{}

func fakeSNMP(t *testing.T, community string, mib map[string]SNMPValue) string {
	t.Helper()
	f, err := snmp.NewFake(community, mib)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	fakes[f.Addr()] = f
	return f.Addr()
}

func TestSNMPPoll(t *testing.T) {
	str := func(s string) SNMPValue { return SNMPValue{Type: berOctetString, Bytes: []byte(s)} }
	i := func(v int64) SNMPValue { return SNMPValue{Type: berInteger, Int: v} }
	c64 := func(v uint64) SNMPValue { return SNMPValue{Type: berCounter64, Uint: v} }
	mib := map[string]SNMPValue{
		oidSysName:           str("office-gw"),
		oidSysDescr:          str("RouterOS RB4011"),
		oidSysUpTime:         {Type: berTimeTicks, Uint: 360000},
		oidIfName + ".1":     str("ether1-isp1"),
		oidIfName + ".2":     str("ether2-isp2"),
		oidIfOper + ".1":     i(1),
		oidIfOper + ".2":     i(2),
		oidIfIn64 + ".1":     c64(1000000),
		oidIfOut64 + ".1":    c64(500000),
		oidIfIn64 + ".2":     c64(0),
		oidIfOut64 + ".2":    c64(0),
		oidIfAlias + ".2":    str("Резерв"),
		"1.3.6.1.2.1.99.1.0": i(7),
	}
	addr := fakeSNMP(t, "secret", mib)
	host, port, _ := net.SplitHostPort(addr)
	p := 0
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	h := &Host{ID: "r", Address: host, SNMP: true, SNMPCommunity: "secret", SNMPPort: p, SNMPIfs: "ether2-isp2"}
	st := pollSNMP(context.Background(), h, nil)
	if st.Error != "" {
		t.Fatal(st.Error)
	}
	if st.SysName != "office-gw" || st.UptimeSec != 3600 || len(st.Ifs) != 2 {
		t.Fatalf("status: %+v", st)
	}
	if !st.Ifs[0].Up || st.Ifs[1].Up || !st.Ifs[1].Watched || st.Ifs[1].Alias != "Резерв" {
		t.Fatalf("ifs: %+v", st.Ifs)
	}
	// rate on the second poll
	fakes[addr].Set(oidIfIn64+".1", c64(1000000+125000*10))
	prev := *st
	prev.At = time.Now().Add(-10 * time.Second)
	st2 := pollSNMP(context.Background(), h, &prev)
	if r := st2.Ifs[0].InBps; r < 0.9e6 || r > 1.1e6 {
		t.Fatalf("rate = %v bps, want ~1 Mbps", r)
	}
	// wrong community -> timeout error
	h.SNMPCommunity = "bad"
	c := &SNMPClient{Addr: addr, Community: "bad", Timeout: 200 * time.Millisecond}
	if _, err := c.Get(context.Background(), oidSysName); err == nil {
		t.Fatal("wrong community must fail")
	}
	if counterRate(0xfffffff0, 0x10, false, 1) != 0x20*8 {
		t.Fatal("32-bit wrap")
	}
}

// ---------------------------------------------------------------- monthly report

func TestMonthlyReport(t *testing.T) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Name: "Сервер 1С", Kind: "server", Address: "10.0.0.2", Enabled: true}
	a.data.Clients = []*Client{{ID: "c", Name: "Клиент <A>", Hosts: []*Host{h}}}
	now := time.Now()
	// ascending order (oldest first): History.Add ignores points «in the past»
	// once a newer bucket exists, so a descending loop loses everything that
	// falls before local midnight — the test broke right after 00:00.
	for i := 99; i >= 0; i-- {
		a.history.Add("host:h1:up", now.Add(-time.Duration(i)*time.Minute), map[bool]float64{true: 1, false: 0}[i != 5])
	}
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "host:h1", ClientID: "c", HostID: "h1", Severity: "critical", Title: "Клиент: Сервер 1С не отвечает", Message: "ping"})
	a.mu.Unlock()
	a.AddComment(a.incidents[0].ID, "Перезапустили службу", "ui")
	rec := httptest.NewRecorder()
	a.apiMonthlyReport(rec, httptest.NewRequest("GET", "/api/report?client=c&month="+now.Format("2006-01"), nil))
	body := rec.Body.String()
	checkLetterhead(t, "отчёт за месяц", body)
	for _, want := range []string{"Клиент &lt;A&gt;", "Сервер 1С", "99.00%", "Перезапустили службу", "продолжается"} {
		if !strings.Contains(body, want) {
			t.Errorf("report misses %q", want)
		}
	}
	rec = httptest.NewRecorder()
	a.apiMonthlyReport(rec, httptest.NewRequest("GET", "/api/report?client=all", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Сервер 1С") {
		t.Fatal("summary report failed")
	}
	from, to := monthRange("2026-02", now)
	if from.Day() != 1 || to.Month() != 3 {
		t.Fatal("monthRange")
	}
}

// ---------------------------------------------------------------- agents

func TestBackupAndDBAnalysis(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c", Name: "Клиент", Backups: []BackupRule{{Name: "1С", Path: `D:\Backup`, Mask: "*.zip", MaxAgeHours: 26}, {Path: `E:\x`, Agent: "OTHER"}}}}
	tasks := backupTasksFor(a.data.Clients[0], "srv1")
	if len(tasks) != 1 || tasks[0].Mask != "*.zip" {
		t.Fatalf("tasks = %+v", tasks)
	}
	rep := sampleReport()
	reply, err := a.handleReport(a.data.Clients[0].AgentKey+"x", "1.2.3.4", rep)
	if err == nil {
		t.Fatal("wrong key accepted")
	}
	a.data.Clients[0].AgentKey = "k"
	reply, err = a.handleReport("k", "1.2.3.4", rep)
	if err != nil {
		t.Fatal(err)
	}
	if !reply.TasksSet || len(reply.BackupTasks) != 1 {
		t.Fatalf("reply: %+v", reply)
	}
	got := map[string]string{}
	for _, al := range a.alerts {
		if al.Active {
			got[al.Key[strings.LastIndex(al.Key, ":")+1:]] = al.Severity
			if strings.Contains(al.Key, ":backup:") || strings.Contains(al.Key, ":app:") || strings.Contains(al.Key, ":sqlbackup") || strings.Contains(al.Key, ":db:") {
				got[strings.SplitN(al.Key, ":", 3)[2]] = al.Severity
			}
		}
	}
	for _, k := range []string{"backup:1С", "backup:Windows Server Backup", "app:MSSQLSERVER", "sqlbackup", "db:./Old"} {
		if got[k] == "" {
			t.Errorf("missing alert %s (have %v)", k, got)
		}
	}
	if got["services"] != "" {
		t.Error("a stopped SQL service must not be reported twice")
	}
	// commands: queued, delivered with the next reply, results stored
	var aid string
	for id := range a.agents {
		aid = id
	}
	a.mu.Lock()
	cl, err := a.queueCommandLocked(aid, "service-restart", "MSSQLSERVER")
	if err != nil {
		a.mu.Unlock()
		t.Fatal(err)
	}
	if _, err := a.queueCommandLocked(aid, "format-c", ""); err == nil {
		t.Error("unknown command accepted")
	}
	if _, err := a.queueCommandLocked(aid, "service-stop", "x & del"); err == nil {
		t.Error("bad service name accepted")
	}
	a.mu.Unlock()
	reply, _ = a.handleReport("k", "1.2.3.4", rep)
	if len(reply.Commands) != 1 || reply.Commands[0].ID != cl.ID {
		t.Fatalf("commands not delivered: %+v", reply.Commands)
	}
	rep2 := sampleReport()
	rep2.CommandResults = append(rep2.CommandResults, reportResult(cl.ID))
	a.handleReport("k", "1.2.3.4", rep2)
	if cl.Status != "done" || !cl.OK {
		t.Fatalf("command log: %+v", cl)
	}
}

// An incident open at shutdown continues after a restart if the problem is
// still there, and is closed at the last known moment otherwise.
func TestIncidentResumeAfterRestart(t *testing.T) {
	dir, err := os.MkdirTemp("", "nmtest")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { time.Sleep(100 * time.Millisecond); os.RemoveAll(dir) })
	start := time.Now().Add(-time.Hour)
	list := []*Incident{
		{ID: "i1", Key: "host:a", Severity: "critical", Title: "A", Start: start, Comments: []Comment{{Time: start, Text: "звонил"}}},
		{ID: "i2", Key: "host:b", Severity: "critical", Title: "B", Start: start},
	}
	b, _ := json.Marshal(list)
	if err := os.WriteFile(filepath.Join(dir, "incidents.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{DataDir: dir, Dev: true})
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "host:a", Severity: "critical", Title: "A снова", Message: "x"})
	var al *Alert
	for _, x := range a.alerts {
		if x.Key == "host:a" && x.Active {
			al = x
		}
	}
	in1, in2 := a.findIncident("i1"), a.findIncident("i2")
	n := len(a.incidents)
	a.mu.Unlock()
	if al == nil || al.IncidentID != "i1" || !al.Since.Equal(in1.Start) || len(al.Comments) != 1 {
		t.Fatalf("alert must continue incident i1: %+v", al)
	}
	if in1.End != nil || n != 2 {
		t.Fatalf("i1 must be open again and no new incident created (n=%d)", n)
	}
	if in2.End == nil || in2.Closed != "" {
		t.Fatalf("i2 must stay closed as a normal incident: %+v", in2)
	}
}

// ---------------------------------------------------------------- VPN

func TestMigrateRadminHost(t *testing.T) {
	h := &Host{Conn: "radmin", RadminIP: "26.1.2.3", RadminNetwork: "clients"}
	migrateHost(h)
	if h.Conn != "vpn" || h.VPN != "radmin" || h.VPNIP != "26.1.2.3" || h.VPNNetwork != "clients" || h.RadminIP != "" {
		t.Fatalf("radmin host not migrated: %+v", h)
	}
	a := &Host{Conn: "auto", Address: "93.84.1.2", RadminIP: "26.1.2.4"}
	migrateHost(a)
	if a.Conn != "auto" || a.VPN != "radmin" || a.VPNIP != "26.1.2.4" {
		t.Fatalf("auto host not migrated: %+v", a)
	}
	w := &Host{Conn: "vpn", VPN: "wireguard", VPNIP: "10.8.0.5"}
	migrateHost(w)
	if w.VPN != "wireguard" || w.Conn != "vpn" {
		t.Fatalf("new host changed: %+v", w)
	}
	if got := hostAddrText(a); got != "93.84.1.2 / Radmin VPN 26.1.2.4" {
		t.Fatalf("hostAddrText = %q", got)
	}
}

func TestVPNDownIsLocalProblem(t *testing.T) {
	h := &Host{ID: "k", Name: "Сервер", Conn: "vpn", VPN: "kerio", VPNIP: "192.168.77.10", TCPPorts: "3389"}
	res := checkHost(context.Background(), h, 500)
	if res.vpnDown == nil || res.vpnDown.Label() != "Kerio Control VPN" {
		t.Fatalf("missing Kerio adapter must be reported as a local VPN problem: %+v", res)
	}
	if vpnAlertKey(h) != "vpn:local:kerio" {
		t.Fatal(vpnAlertKey(h))
	}
	// auto: the public address is still checked when the VPN is down
	h2 := &Host{Conn: "auto", Address: "127.0.0.1", VPN: "ideco", VPNIP: "10.128.0.5"}
	rs, err := hostRoutes(h2)
	if err != nil || len(rs) != 1 || rs[0].via != "direct" {
		t.Fatalf("auto with VPN down: %v %v", rs, err)
	}
}

// A check through a named adapter binds the source address of that adapter.
func TestCheckThroughNamedAdapter(t *testing.T) {
	var ad vpn.Adapter
	for _, x := range vpn.All() {
		if x.IP != "" {
			ad = x
			break
		}
	}
	if ad.Name == "" {
		t.Skip("no network adapters")
	}
	ln, err := net.Listen("tcp", ad.IP+":0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	h := &Host{Conn: "vpn", VPN: "other", VPNAdapter: ad.Name, VPNIP: ad.IP, TCPPorts: strconv.Itoa(port)}
	res := checkHost(context.Background(), h, 2000)
	if !res.ok || res.via != "vpn" || !strings.Contains(res.label, ad.Name) {
		t.Fatalf("check through %s failed: %+v", ad.Name, res)
	}
}

// Пробный режим ESXi (п.12): опрос оборудования принёс лицензию с датой —
// запись в expiry, тревога по порогу, строка в календаре «Сроки»; лицензия
// продлена (дата сменилась) — тревога пересчитана; опрос перестал присылать —
// чистка убирает запись и закрывает тревогу.
func TestEsxiLicenseToExpiry(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Домина"}
	a.data.Clients = []*Client{c}
	x := &report.Hardware{Licenses: []report.HWLicense{
		{Name: "VMware ESXi 8.0 Standard", Key: "JM4XA-2PK0H"},
		{Name: "Evaluation Mode", Key: "eval", Eval: true, Expires: time.Now().AddDate(0, 0, 20).UTC()},
	}}
	rec := &AgentRec{ID: "hw1", Hostname: "SRV-HV01", ClientID: "c1", Source: "hardware"}
	a.agents["hw1"] = rec
	rec.Report = hwReport(x) // как после applyHWLocked

	a.mu.Lock()
	a.esxiLicenseMergeLocked(c, rec, x, time.Now())
	st := a.expiry["esxi|c1|hw1"]
	var al *Alert
	for _, z := range a.alerts {
		if z.Key == "esxi:c1:srv-hv01:30" {
			al = z
		}
	}
	a.mu.Unlock()
	if st.Kind != "esxi" || st.Target != "SRV-HV01" || st.DaysLeft < 19 || st.DaysLeft > 20 {
		t.Fatalf("expiry: %+v", st)
	}
	if al == nil || !al.Active || al.Severity != "warning" || !strings.Contains(al.Title, "Пробная лицензия ESXi SRV-HV01") {
		t.Fatalf("alert: %+v", al)
	}
	a.mu.Lock()
	cal := a.calendarLocked("c1", time.Now())
	a.mu.Unlock()
	var item *CalendarItem
	for i := range cal {
		if cal[i].Title == "SRV-HV01" && cal[i].Kind == "esxi" {
			item = &cal[i]
		}
	}
	if item == nil || item.KindName != "Пробная лицензия ESXi" {
		t.Fatalf("calendar: %+v", item)
	}

	// чистка: лицензия есть в отчёте — runExpiryChecks не выбрасывает запись
	a.runExpiryChecks(true)
	a.mu.Lock()
	_, ok := a.expiry["esxi|c1|hw1"]
	a.mu.Unlock()
	if !ok {
		t.Fatal("esxi license pruned while reported")
	}

	// опрос перестал присылать пробный режим — запись и тревога ушли
	rec.Report = hwReport(&report.Hardware{Licenses: []report.HWLicense{{Name: "VMware ESXi 8.0 Standard", Key: "JM4XA-2PK0H"}}})
	a.runExpiryChecks(true)
	a.mu.Lock()
	_, ok = a.expiry["esxi|c1|hw1"]
	for _, z := range a.alerts {
		if z.Key == "esxi:c1:srv-hv01:30" && z.Active {
			a.mu.Unlock()
			t.Fatal("esxi alert still active after license removal")
		}
	}
	a.mu.Unlock()
	if ok {
		t.Fatal("esxi entry kept after removal")
	}

	// клиент на обслуживании: новая тревога не поднимается
	a.agents["hw1"].Report = nil
	x.Licenses[1].Expires = time.Now().AddDate(0, 0, 20).UTC()
	c.Paused = true
	a.mu.Lock()
	a.esxiLicenseMergeLocked(c, rec, x, time.Now())
	a.mu.Unlock()
	a.runExpiryChecks(true)
	a.mu.Lock()
	for _, z := range a.alerts {
		if z.Key == "esxi:c1:srv-hv01:14" && z.Active {
			a.mu.Unlock()
			t.Fatal("paused client raised esxi alert")
		}
	}
	a.mu.Unlock()
}

// certIsLocal: внутренние имена, одиночное имя и приватный IP — «локальные».
func TestCertIsLocal(t *testing.T) {
	local := []string{"Server-1C", "srv-1c.example.local", "PC73.LAN", "gw.corp", "host.internal",
		"srv.intra", "x.home", "a.localdomain", "192.168.10.7", "192.168.10.7:443", "10.0.0.1"}
	pub := []string{"vpn.office.by", "mail.example.com", "vpn.example.by:8443", "example.by", ""}
	for _, s := range local {
		if !certIsLocal(s) {
			t.Fatalf("must be local: %q", s)
		}
	}
	for _, s := range pub {
		if certIsLocal(s) {
			t.Fatalf("must be public: %q", s)
		}
	}
}

// «Не отслеживать SSL-сертификаты локальных серверов»: локальные цели
// (CertHosts и хранилища Windows) вычищаются вместе с тревогами, публичные —
// остаются; галочка снята — отслеживаются все.
func TestCertLocalOff(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа", CertHosts: "vpn.example.by:8443, srv-1c.example.local, 192.168.10.7:443"}
	a.data.Clients = []*Client{c}
	scLocal := report.StoreCert{Store: "My", Thumb: "AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12",
		Subject: "CN=srv-1c.example.local", NotAfter: time.Now().AddDate(0, 0, 20)}
	scPub := report.StoreCert{Store: "My", Thumb: "CD34CD34CD34CD34CD34CD34CD34CD34CD34CD34",
		Subject: "CN=vpn.example.by", NotAfter: time.Now().AddDate(0, 0, 20)}
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "SRV-1C", ClientID: "c1",
		Report: &report.Report{Certs: []report.StoreCert{scLocal, scPub}}}
	now := time.Now()
	a.mu.Lock()
	a.expiry["cert|c1|srv-1c.example.local"] = ExpiryStatus{Kind: "cert", ClientID: "c1", Target: "srv-1c.example.local",
		Expires: now.AddDate(0, 0, 20), DaysLeft: 20, CheckedAt: now}
	a.expiry["cert|c1|192.168.10.7:443"] = ExpiryStatus{Kind: "cert", ClientID: "c1", Target: "192.168.10.7:443",
		Expires: now.AddDate(0, 0, 20), DaysLeft: 20, CheckedAt: now}
	a.alerts = []*Alert{{Key: "cert:c1:192.168.10.7:443:30", ClientID: "c1", Severity: "warning", Title: "старая", Active: true}}
	a.mu.Unlock()

	// галочка выключена (по умолчанию) — ничего не вычищается (force=false:
	// всё свежее, сетевых проверок нет; чистка выполняется при каждом прогоне)
	a.runExpiryChecks(false)
	a.mu.Lock()
	_, l1 := a.expiry["cert|c1|srv-1c.example.local"]
	_, l2 := a.expiry["cert|c1|192.168.10.7:443"]
	st1 := a.expiry["cert|c1|store:ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"]
	st2 := a.expiry["cert|c1|store:cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34"]
	a.mu.Unlock()
	if !l1 || !l2 || st1.Source != "store" || st2.Source != "store" {
		t.Fatalf("off: local=%v priv=%v storeLocal=%+v storePub=%+v", l1, l2, st1, st2)
	}

	// галочка включена: локальные цель и сертификат хранилища уходят, публичные — остаются
	a.data.Settings.CertLocalOff = true
	a.runExpiryChecks(false)
	a.mu.Lock()
	_, l1 = a.expiry["cert|c1|srv-1c.example.local"]
	_, l2 = a.expiry["cert|c1|192.168.10.7:443"]
	st1ok := a.expiry["cert|c1|store:ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"]
	st2ok := a.expiry["cert|c1|store:cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34"]
	pubKept := a.expiry["cert|c1|vpn.example.by:8443"]
	var alActive bool
	for _, x := range a.alerts {
		if x.Key == "cert:c1:192.168.10.7:443:30" && x.Active {
			alActive = true
		}
	}
	a.mu.Unlock()
	if l1 || l2 || st1ok.Source == "store" {
		t.Fatalf("on: local cert=%v priv=%v storeLocal=%+v", l1, l2, st1ok)
	}
	if st2ok.Source != "store" || pubKept.CheckedAt.IsZero() {
		t.Fatalf("on: public store=%+v pub cert=%+v", st2ok, pubKept)
	}
	if alActive {
		t.Fatal("alert of the skipped local target still active")
	}
}

// Тревога «RDP без NLA»: поднимается при включённом RDP и выключенном NLA,
// снимается, когда NLA включён; при выключенном RDP тревоги нет (1.0.51).
func TestRdpNlaAlert(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-1C", ClientID: "c1",
		Report: &report.Report{Hostname: "SRV-1C", RDP: &report.RdpStatus{Enabled: true, NLA: false, Port: 3389}}}
	a.agents["ag1"] = rec
	a.mu.Lock()
	a.analyzeLocked(rec, a.data.Settings)
	var al *Alert
	for _, x := range a.alerts {
		if strings.HasSuffix(x.Key, "rdp-nla") && x.Active {
			al = x
		}
	}
	a.mu.Unlock()
	if al == nil || !strings.Contains(al.Title, "RDP без NLA") || !strings.Contains(al.Message, "Включить NLA") {
		t.Fatalf("rdp-nla alert: %+v", al)
	}
	// NLA включён — тревога уходит
	rec.Report.RDP.NLA = true
	a.mu.Lock()
	a.analyzeLocked(rec, a.data.Settings)
	active := false
	for _, x := range a.alerts {
		if strings.HasSuffix(x.Key, "rdp-nla") && x.Active {
			active = true
		}
	}
	a.mu.Unlock()
	if active {
		t.Fatal("alert must be resolved after NLA on")
	}
	// RDP выключен — тревоги нет
	rec.Report.RDP.NLA = false
	rec.Report.RDP.Enabled = false
	a.mu.Lock()
	a.analyzeLocked(rec, a.data.Settings)
	n := 0
	for _, x := range a.alerts {
		if strings.HasSuffix(x.Key, "rdp-nla") && x.Active {
			n++
		}
	}
	a.mu.Unlock()
	if n != 0 {
		t.Fatal("no alert when RDP is disabled")
	}
	// команды доступны и на странице, и очереди (allowedCommands)
	for _, act := range []string{"rdp-on", "rdp-nla-on"} {
		if _, ok := allowedCommands[act]; !ok {
			t.Fatalf("allowedCommands: %s missing", act)
		}
	}
}

// Тревога «базы антивируса устарели»: работающая защита + возраст баз больше
// порога; 0 — проверка выключена; при выключенной защите остаётся только
// тревога «антивирус выключен» (1.0.51).
func TestAvSigAlert(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-1C", ClientID: "c1",
		Report: &report.Report{Hostname: "SRV-1C", Antivirus: &report.Antivirus{Name: "Microsoft Defender", Enabled: true, RealTime: true, SigAgeDay: 20}}}
	a.agents["ag1"] = rec
	find := func() (sig, av bool) {
		for _, x := range a.alerts {
			if !x.Active {
				continue
			}
			if strings.HasSuffix(x.Key, "av-sig") {
				sig = true
			}
			if strings.HasSuffix(x.Key, "av") && !strings.HasSuffix(x.Key, "av-sig") {
				av = true
			}
		}
		return
	}
	a.mu.Lock()
	a.analyzeLocked(rec, a.data.Settings)
	sig, av := find()
	a.mu.Unlock()
	if !sig || av {
		t.Fatalf("sig age 20: av-sig=%v av=%v", sig, av)
	}
	rec.Report.Antivirus.SigAgeDay = 3
	a.mu.Lock()
	a.analyzeLocked(rec, a.data.Settings)
	sig, _ = find()
	a.mu.Unlock()
	if sig {
		t.Fatal("sig age 3: alert must be resolved")
	}
	a.data.Settings.AVSigAgeDays = 0
	rec.Report.Antivirus.SigAgeDay = 40
	a.mu.Lock()
	a.analyzeLocked(rec, a.data.Settings)
	sig, _ = find()
	// защита выключена + базы старые: только «антивирус выключен»
	a.data.Settings.AVSigAgeDays = 14
	rec.Report.Antivirus.SigAgeDay = 20
	rec.Report.Antivirus.Enabled = false
	rec.Report.Antivirus.RealTime = false
	a.analyzeLocked(rec, a.data.Settings)
	sig2, av2 := find()
	a.mu.Unlock()
	if sig {
		t.Fatal("threshold 0: no alert")
	}
	if sig2 || !av2 {
		t.Fatalf("av off: av-sig=%v av=%v", sig2, av2)
	}
	for _, act := range []string{"av-on", "av-update", "av-scan"} {
		if _, ok := allowedCommands[act]; !ok {
			t.Fatalf("allowedCommands: %s missing", act)
		}
	}
	if _, ok := ruleCommands["av-update"]; !ok {
		t.Fatal("ruleCommands: av-update missing")
	}
}

// Кнопка «🖨 Очистить очередь печати» на странице агента и её команда
// в белом списке очереди (allowedCommands) — иначе кнопка не пройдёт
// проверку при постановке команды.
func TestSpoolerCleanPanel(t *testing.T) {
	if _, ok := allowedCommands["spooler-clean"]; !ok {
		t.Fatal("allowedCommands: spooler-clean missing")
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`data-cmd="spooler-clean"`, `'spooler-clean': 'Очистка очереди печати'`} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// Кнопка «📄 Запросить отчёт» в карточке резервных копий использует ту же
// безопасную команду refresh, что и «Обновить данные», но находится рядом с
// заданиями: оператору не нужно искать её ниже в «Удалённых действиях».
func TestBackupReportButton(t *testing.T) {
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`📄 Запросить отчёт`,
		`title="Запросить у агента полный отчёт сейчас: задания резервного копирования`,
		`!a.source && r.commandsEnabled ?`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// «⬇ Установить RustDesk» (1.0.90): команда в белом списке, сервер собирает
// arg «url|server|key» из Настроек (url пуст = официальный MSI с сайта
// разработчика), не-http ссылка — отказ. Кнопка и поля в панели.
func TestRustdeskInstallCommand(t *testing.T) {
	a := newTestApp(t)
	if _, ok := allowedCommands["rustdesk-install"]; !ok {
		t.Fatal("rustdesk-install нет в allowedCommands")
	}
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-1", Report: &report.Report{CommandsEnabled: true}}
	a.agents["ag1"] = rec
	// пустые Настройки: url пуст — официальный MSI, server/key пусты
	cl, _, err := a.queueLocked("ag1", "rustdesk-install", "", nil)
	if err != nil {
		t.Fatalf("с официальным MSI по умолчанию команда должна проходить: %v", err)
	}
	if cl.Arg != "||" {
		t.Fatalf("arg = %q (ожидалось «||»)", cl.Arg)
	}
	a.data.Settings.RustDeskMSIURL = "ftp://srv/x.msi"
	if _, _, err := a.queueLocked("ag1", "rustdesk-install", "", nil); err == nil {
		t.Fatal("не-http ссылка должна быть отклонена")
	}
	a.data.Settings.RustDeskMSIURL = ""
	a.data.Settings.RustDeskServer = "26.1.2.3"
	a.data.Settings.RustDeskKey = "abc+/def="
	cl, _, err = a.queueLocked("ag1", "rustdesk-install", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cl.Arg != "|26.1.2.3|abc+/def=" {
		t.Fatalf("arg = %q (url|server|key из Настроек)", cl.Arg)
	}
	// постоянный пароль — отдельным полем команды, не в arg (1.0.110):
	// старые агенты неизвестное поле JSON игнорируют, журнал его не видит
	a.data.Settings.RustDeskPassword = "PaSS-w0rd"
	cl2, cmd2, err := a.queueLocked("ag1", "rustdesk-install", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cmd2.Password != "PaSS-w0rd" {
		t.Fatalf("Password = %q (ожидался из Настроек)", cmd2.Password)
	}
	if cl2.Arg != "|26.1.2.3|abc+/def=" {
		t.Fatalf("arg = %q (пароль не должен попадать в arg)", cl2.Arg)
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`'rustdesk-install': 'Установить RustDesk'`,
		`data-cmd="rustdesk-install"`,
		// кнопка подключения на странице агента (1.0.112, с 1.0.125 —
		// rustdesk://connection/new подставляет ID в окно программы, data-rd
		// включает автокопирование ID, если протокол не настроен)
		`rustdesk://connection/new/${esc(r.rustdeskId)}`,
		`data-rd="${esc(r.rustdeskId)}"`,
		`data-copy="${esc(r.rustdeskId)}"`,
		`rustdeskMsiUrl`,
		`rustdeskServer`,
		`rustdeskKey`,
		`rustdeskPassword`,
		// поля ввода в блоке «Установка агента» (рядом с адресом/ключом/сертификатом)
		`class="rd-srv"`,
		`class="rd-key"`,
		`class="rd-pwd"`,
		`rd-save`,
		// заявка «позвать администратора»: RustDesk ID рядом с телефоном,
		// клик подключает администратора к клиенту (1.0.99)
		`callRustDeskId`,
		`rustdesk://connection/new/${esc(rdId)}`,
		// кнопка 🩩 не пропадает с закрытой заявки — ID берётся живой у агента
		`isCall && cag && cag.rustdeskId ?`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// «🧑‍💻 PowerShell от имени…» (1.0.113): команда в белом списке; логин и
// пароль обязательны, не попадают в arg и живут только в памяти pending-
// команды; в панели — кнопка, окно ввода и отправка с cred.
func TestPsAsCommand(t *testing.T) {
	a := newTestApp(t)
	if _, ok := allowedCommands["ps-as"]; !ok {
		t.Fatal("ps-as нет в allowedCommands")
	}
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-1", Report: &report.Report{CommandsEnabled: true}}
	a.agents["ag1"] = rec
	if _, _, err := a.queueLocked("ag1", "ps-as", "Get-Date", nil); err == nil {
		t.Fatal("без логина/пароля команда должна отклоняться")
	}
	if _, _, err := a.queueLocked("ag1", "ps-as", "", &report.Credential{User: "adm", Password: "PaSS"}); err == nil {
		t.Fatal("пустой скрипт должен отклоняться")
	}
	cl, cmd, err := a.queueLocked("ag1", "ps-as", "Get-Date", &report.Credential{User: "adm", Password: "PaSS-w0rd"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Cred == nil || cmd.Cred.User != "adm" || cmd.Cred.Password != "PaSS-w0rd" {
		t.Fatalf("Cred не дошёл до команды: %+v", cmd.Cred)
	}
	if cl.Arg != "Get-Date" {
		t.Fatalf("arg = %q (пароль не должен попадать в arg)", cl.Arg)
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`data-cmd="ps-as"`,
		`'ps-as': 'PowerShell от имени администратора'`,
		`action: 'ps-as'`,
		`cred: { user, password }`,
		// консоль: область вывода и опрос агента за результатом (1.0.114)
		`id="pc-out"`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// Страница агента на широких экранах (4К): wide во всю ширину окна и
// две равные колонки .detail — иначе справа остаётся пустота.
func TestWideAgentPage(t *testing.T) {
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `v === 'dash' || v === 'agents' || v === 'agent'`) {
		t.Fatal("app.js: страница агента не включена в wide")
	}
	css, err := os.ReadFile("web/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), "#view.wide .detail") {
		t.Fatal("app.css: нет правила равных колонок .detail для wide")
	}
}

// ID удалённого доступа (1.0.90): из отчёта агента — в сводку (кнопки
// заявки «позвать администратора») и в «Систему» кликабельными ссылками.
func TestRemoteAccessIDs(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-1", Report: &report.Report{RustDeskID: "123456789", AnyDeskID: "987654321"}}
	a.agents["ag1"] = rec
	s := a.summarizeAgent(rec, a.data.Settings)
	if s.RustDeskID != "123456789" || s.AnyDeskID != "987654321" {
		t.Fatalf("summary: rust=%q any=%q", s.RustDeskID, s.AnyDeskID)
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`function remoteKv(`,
		`href="${scheme}://${esc(v)}"`,
		`href="rustdesk://connection/new/${esc(cag.rustdeskId)}"`,
		`href="anydesk://${esc(cag.anydeskId)}"`,
		`${remoteKv(r)}`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// «🧹 Лечение угрозы»: команда в белых списках очереди и правил, кнопка
// с подтверждением на тревогах процессных угроз и пункт автодействий.
func TestThreatHealPanel(t *testing.T) {
	if _, ok := allowedCommands["threat-heal"]; !ok {
		t.Fatal("allowedCommands: threat-heal missing")
	}
	if _, ok := ruleCommands["threat-heal"]; !ok {
		t.Fatal("ruleCommands: threat-heal missing")
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`'threat-heal': 'Лечение угрозы'`,
		`['threat-heal', 'Лечение угрозы']`,
		`/:threat:(miner|pool|hotcpu|masq|scan|syn|spam|peers|flood)(?::|$)/`,
		`b.dataset.afix === 'threat-heal'`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// WOL на вкладке «Устройства»: команда уходит агенту сети, который видел
// устройство; без MAC и без агента на связи — отказ с объяснением (1.0.51).
func TestLanWol(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	c := &Client{ID: "c1", Name: "Ромашка", AgentKey: "key1",
		Hosts: []*Host{{ID: "r", Name: "Роутер", Kind: "router", Conn: "direct", Address: "93.84.1.2", Enabled: true}}}
	a.data.Clients = append(a.data.Clients, c)
	now := time.Now()
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "SRV-1C", ClientID: "c1", LastSeen: now, Report: &report.Report{CommandsEnabled: true}}
	a.lan["c1"] = &LanState{Devices: []*LanDevice{
		{Key: "00:11:22:33:44:55", IP: "192.168.1.50", MAC: "00:11:22:33:44:55", SeenBy: []string{"ag1"}},
		{Key: "ip:192.168.1.60", IP: "192.168.1.60", SeenBy: []string{"ag1"}},
	}}
	a.mu.Unlock()
	post := func(key string) string {
		rec := httptest.NewRecorder()
		a.apiLan(rec, httptest.NewRequest("POST", "/api/lan/c1/wol", strings.NewReader(`{"key":"`+key+`"}`)), []string{"lan", "c1", "wol"})
		return rec.Body.String()
	}
	// без MAC
	if out := post("ip:192.168.1.60"); !strings.Contains(out, "неизвестен MAC") {
		t.Fatalf("no mac: %s", out)
	}
	// устройство не найдено
	if out := post("unknown"); !strings.Contains(out, "не найдено") {
		t.Fatalf("unknown: %s", out)
	}
	// успех: команда wol с MAC уходит агенту из SeenBy
	if out := post("00:11:22:33:44:55"); !strings.Contains(out, `"via":"SRV-1C"`) || !strings.Contains(out, "00:11:22:33:44:55") {
		t.Fatalf("ok: %s", out)
	}
	a.mu.Lock()
	cmd := a.agents["ag1"].Commands[len(a.agents["ag1"].Commands)-1]
	a.mu.Unlock()
	if cmd.Action != "wol" || cmd.Arg != "00:11:22:33:44:55" {
		t.Fatalf("queued: %s %s", cmd.Action, cmd.Arg)
	}
	// агент не на связи
	a.mu.Lock()
	a.agents["ag1"].LastSeen = now.Add(-2 * time.Hour)
	a.mu.Unlock()
	if out := post("00:11:22:33:44:55"); !strings.Contains(out, "нет агента") {
		t.Fatalf("stale agent: %s", out)
	}
	// команды запрещены на агенте
	a.mu.Lock()
	a.agents["ag1"].LastSeen = now
	a.agents["ag1"].Report.CommandsEnabled = false
	a.mu.Unlock()
	if out := post("00:11:22:33:44:55"); !strings.Contains(out, "нет агента") {
		t.Fatalf("commands off: %s", out)
	}
}

// ⚙ Автоустановка агентов (1.0.117): кнопка на вкладке «Устройства»,
// модальное окно с логином и паролем, маршрут API и хук в отчёте агента.
func TestAutoInstallUI(t *testing.T) {
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Автоустановка агентов", "autoInstallModal", "'autoinstall'", "ai-on"} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
	srv, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(srv), `p == "autoinstall"`) {
		t.Fatal("server.go: нет маршрута /api/autoinstall")
	}
	lan, err := os.ReadFile("lan.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lan), "autoInstallLocked") {
		t.Fatal("lan.go: нет хука автоустановки в mergeLanLocked")
	}
	ai, err := os.ReadFile("autoinstall.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ai), "AutoInstallOn") || !strings.Contains(string(ai), "selfIPs") {
		t.Fatal("autoinstall.go: нет настройки или проверки адресов сервера")
	}
}

// Компоновка по экранам (1.0.119): единая лестница брейкпоинтов в
// app.css, длинный текст в таблицах не схлопывается в «вертикальную
// строку» — min-width ячейки + обёртка .tw (вывод команды, события,
// соединения), карточки клиентов не переполняют узкий экран.
func TestResponsiveLayout(t *testing.T) {
	css, err := os.ReadFile("web/app.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"единая лестница",
		"td.pre { min-width: 260px; }",
		"td.brk { min-width: 240px; }",
		"minmax(min(360px, 100%), 1fr)",
		"@media (max-width: 900px) { .grid3",
		"@media (max-width: 1400px) { .detail { grid-template-columns: 1fr; } }",
		"@media (min-width: 1900px) { #view.wide .detail",
	} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("app.css: нет %q", want)
		}
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`moreBlock(cmds, 'команды', 4)}</table></div>`, // вывод команды в .tw
		`moreBlock(evGroups(r.events), 'события', 12)}</table></div>`,
		`class="small brk"`,                         // сообщение события с минимумом
		`<td class="mono" style="min-width:200px">`, // имя процесса с путём
		`min-width:84px`,                            // порты не в столбик
		`<div class="tw"><table class="small">${th.slice(0, 15)`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// Липкие шапки при прокрутке (1.0.120): шапка страницы, вкладки
// клиента, заголовки карточек и шапки таблиц цепляются слоями — всегда
// видно, какой тип данных смотришь; высоты слоёв считает updateStick.
func TestStickyHeaders(t *testing.T) {
	css, err := os.ReadFile("web/app.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"#view .toolbar { position: sticky; top: 0; z-index: 30;",
		"#view .tabs { position: sticky; top: var(--stick, 0px);",
		"#view .card h2, #view .card h3 { position: sticky; top: var(--stick2, 0px);",
		"#view .card .row:has(> h2)", // строка с бейджем липнет целиком
		"main table th { position: sticky; top: calc(var(--stick2, 0px) + var(--hh, 42px));",
		".g-toc { position: sticky; top: calc(var(--stick, 0px) + 12px);",
		".set-toc { position: sticky; top: calc(var(--stick, 0px) + 8px);",
		".bulkbar { position: sticky; top: var(--stick, 0px);",
		"min-height: 42px", // равная высота липких h2/h3
	} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("app.css: нет %q", want)
		}
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"function updateStick",
		"setProperty('--stick2'",
		"updateStick();", // вызов после каждой перерисовки (setHTML)
		"addEventListener('resize', updateStick)",
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js: нет %q", want)
		}
	}
}

// 1.0.163: RustDesk — только на рабочих ПК (просьба владельца). ПК без
// RustDesk обновился — ставим; ПК со стоящим — не трогаем; сервер обновился
// и RustDesk стоит — снимаем командой rustdesk-uninstall; сервер без
// RustDesk, агент старше 1.0.163 или версия не менялась — ничего.
func TestAutoRustDeskPCOnly(t *testing.T) {
	a := newTestApp(t)
	actions := func(rec *AgentRec) []string {
		var out []string
		for _, cl := range rec.Commands {
			out = append(out, cl.Action)
		}
		return out
	}
	run := func(osName, ver, rdID, oldVer string) *AgentRec {
		a.commands = nil
		rec := &AgentRec{ID: "ag1", Hostname: "H",
			Report: &report.Report{OS: osName, AgentVersion: ver, RustDeskID: rdID, CommandsEnabled: true}}
		a.agents["ag1"] = rec
		a.autoRustDeskLocked(rec, oldVer)
		return rec
	}
	if got := actions(run("Microsoft Windows 10 Pro", "1.0.163", "", "1.0.162")); len(got) != 1 || got[0] != "rustdesk-install" {
		t.Errorf("ПК без RustDesk должен получить установку: %v", got)
	}
	if got := actions(run("Microsoft Windows 10 Pro", "1.0.163", "123456789", "1.0.162")); len(got) != 0 {
		t.Errorf("ПК со стоящим RustDesk не трогаем: %v", got)
	}
	if got := actions(run("Microsoft Windows Server 2016 Standard", "1.0.163", "123456789", "1.0.162")); len(got) != 1 || got[0] != "rustdesk-uninstall" {
		t.Errorf("сервер со RustDesk должен получить удаление: %v", got)
	}
	if got := actions(run("Microsoft Windows Server 2016 Standard", "1.0.163", "", "1.0.162")); len(got) != 0 {
		t.Errorf("сервер без RustDesk не трогаем: %v", got)
	}
	if got := actions(run("Microsoft Windows Server 2016 Standard", "1.0.162", "123456789", "1.0.161")); len(got) != 0 {
		t.Errorf("агент до 1.0.163 команду не знает — не ставим в очередь: %v", got)
	}
	if got := actions(run("Microsoft Windows Server 2016 Standard", "1.0.163", "123456789", "1.0.163")); len(got) != 0 {
		t.Errorf("без смены версии не трогаем: %v", got)
	}
}
