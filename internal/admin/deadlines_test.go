package admin

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDaysUntil(t *testing.T) {
	now := time.Date(2026, 3, 28, 23, 30, 0, 0, time.Local) // late evening, DST weekend in Europe
	for _, c := range []struct {
		date string
		want int
	}{{"2026-03-28", 0}, {"2026-03-29", 1}, {"2026-04-28", 31}, {"2026-03-27", -1}, {"2025-03-28", -365}} {
		d, ok := parseDate(c.date)
		if !ok {
			t.Fatal(c.date)
		}
		if got := daysUntil(d, now); got != c.want {
			t.Errorf("%s: %d, want %d", c.date, got, c.want)
		}
	}
	if d, _ := parseDate("2026-01-31"); nextDate(d, "month").Format(dateLayout) != "2026-02-28" || nextDate(d, "quarter").Format(dateLayout) != "2026-04-30" {
		t.Error(nextDate(d, "month"), nextDate(d, "quarter"))
	}
	if d, _ := parseDate("2028-02-29"); nextDate(d, "year").Format(dateLayout) != "2029-02-28" {
		t.Error(nextDate(d, "year"))
	}
	if d, _ := parseDate("2026-05-10"); nextDate(d, "year").Format(dateLayout) != "2027-05-10" {
		t.Error(nextDate(d, "year"))
	}
}

func TestDeadlineStages(t *testing.T) {
	s := Settings{CertWarnDays: 30, CertCritDays: 7}
	if st := deadlineStages(s, 0); len(st) != 3 || st[0] != 30 || st[2] != 7 {
		t.Error(st)
	}
	if st := deadlineStages(s, 60); len(st) != 3 || st[0] != 60 || st[1] != 14 || st[2] != 7 {
		t.Error(st)
	}
	if st := deadlineStages(s, 5); len(st) != 2 || st[0] != 5 || st[1] != 1 {
		t.Error(st)
	}
	if calState(-1, []int{30, 7}) != "expired" || calState(7, []int{30, 7}) != "crit" || calState(20, []int{30, 7}) != "warn" || calState(31, []int{30, 7}) != "ok" {
		t.Error("calState")
	}
}

func TestDeadlinesAPI(t *testing.T) {
	a := newTestApp(t)
	h := routerHandler(a)
	a.mu.Lock()
	a.data.Settings.CertWarnDays, a.data.Settings.CertCritDays = 30, 7
	c := &Client{ID: "c1", Name: "Ромашка"}
	a.data.Clients = append(a.data.Clients, c)
	a.mu.Unlock()
	day := func(n int) string { return time.Now().AddDate(0, 0, n).Format(dateLayout) }

	if rec := apiCall(t, h, "POST", "/api/deadlines", map[string]interface{}{"clientId": "c1", "deadline": map[string]interface{}{"title": "", "date": day(5)}}, nil); rec.Code != 400 {
		t.Fatal("empty title accepted", rec.Code)
	}
	rec := apiCall(t, h, "POST", "/api/deadlines", map[string]interface{}{"clientId": "c1", "deadline": map[string]interface{}{
		"kind": "license", "title": "1С ПРОФ", "date": day(20), "repeat": "year"}}, nil)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var d Deadline
	json.Unmarshal(rec.Body.Bytes(), &d)
	if d.ID == "" || d.Kind != "license" {
		t.Fatal(d)
	}
	key := "deadline:c1:" + d.ID + ":30"
	if al := activeAlert(a, key); al == nil || al.Severity != "warning" || !strings.Contains(al.Title, "Лицензия «1С ПРОФ» — осталось 20 дней") {
		t.Fatalf("warning stage: %+v", al)
	}
	// moved closer: the critical stage replaces the warning
	d.Date = day(3)
	if rec := apiCall(t, h, "POST", "/api/deadlines", map[string]interface{}{"clientId": "c1", "deadline": d}, nil); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if activeAlert(a, key) != nil {
		t.Error("the warning stage is still active")
	}
	if al := activeAlert(a, "deadline:c1:"+d.ID+":7"); al == nil || al.Severity != "critical" {
		t.Fatalf("critical stage: %+v", al)
	}
	// the client form does not wipe the deadlines
	if rec := apiCall(t, h, "POST", "/api/clients", map[string]interface{}{"id": "c1", "name": "Ромашка"}, nil); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	a.mu.RLock()
	n := len(a.findClient("c1").Deadlines)
	a.mu.RUnlock()
	if n != 1 {
		t.Fatal("deadlines lost after saving the client:", n)
	}
	// renewal by a year (repeat) closes the alert and logs the old date
	if rec := apiCall(t, h, "POST", "/api/deadlines/c1/"+d.ID+"/renew", map[string]string{}, nil); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if activeAlert(a, "deadline:c1:"+d.ID+":7") != nil {
		t.Error("alert stays after renewal")
	}
	rec = apiCall(t, h, "GET", "/api/deadlines?client=c1", nil, nil)
	var cal struct{ Items []CalendarItem }
	json.Unmarshal(rec.Body.Bytes(), &cal)
	if len(cal.Items) != 1 || cal.Items[0].DaysLeft < 360 || cal.Items[0].State != "ok" || cal.Items[0].Client != "Ромашка" {
		t.Fatalf("%+v", cal.Items)
	}
	// renewal to an earlier date is refused
	if rec := apiCall(t, h, "POST", "/api/deadlines/c1/"+d.ID+"/renew", map[string]string{"date": day(1)}, nil); rec.Code != 400 {
		t.Error("earlier renewal accepted", rec.Code)
	}
	// overdue + auto (certificate) items and the iCalendar export
	rec = apiCall(t, h, "POST", "/api/deadlines", map[string]interface{}{"clientId": "c1", "deadline": map[string]interface{}{
		"kind": "warranty", "title": "Гарантия Dell R740, сервис-тег 7XK2; ДС", "date": day(-2), "warnDays": 60}}, nil)
	json.Unmarshal(rec.Body.Bytes(), &d)
	// stages for 60 days: 60, 14, 7 — overdue uses the last one
	if al := activeAlert(a, "deadline:c1:"+d.ID+":7"); al == nil || !strings.Contains(al.Title, "Ромашка: Гарантия Dell R740") || !strings.Contains(al.Title, "истёк 2 дня назад") {
		t.Errorf("overdue title: %+v", al)
	}
	a.mu.Lock()
	a.expiry["cert|c1|mail.romashka.by"] = ExpiryStatus{Kind: "cert", ClientID: "c1", Target: "mail.romashka.by", Expires: time.Now().AddDate(0, 0, 10), Issuer: "R11"}
	a.mu.Unlock()
	rec = apiCall(t, h, "GET", "/api/deadlines", nil, nil)
	json.Unmarshal(rec.Body.Bytes(), &cal)
	if len(cal.Items) != 3 || cal.Items[0].State != "expired" || !cal.Items[1].Auto || cal.Items[1].KindName != "SSL-сертификат" {
		t.Fatalf("%+v", cal.Items)
	}
	ics := apiCall(t, h, "GET", "/api/deadlines.ics", nil, nil).Body.String()
	for _, want := range []string{"BEGIN:VCALENDAR\r\n", "RRULE:FREQ=YEARLY", "TRIGGER:-P60D", `сервис-тег 7XK2\; ДС`, "END:VCALENDAR\r\n"} {
		if !strings.Contains(ics, want) {
			t.Errorf("ics: no %q", want)
		}
	}
	for _, l := range strings.Split(ics, "\r\n") {
		if len(l) > 75 {
			t.Errorf("ics line longer than 75 bytes: %q", l)
		}
	}
	if s := a.deadlinesText(30); !strings.Contains(s, "Ромашка") || !strings.Contains(s, "истёк 2 дня назад") || !strings.Contains(s, "mail.romashka.by") || strings.Contains(s, "1С ПРОФ") {
		t.Error(s)
	}
	// deletion closes the alert
	if rec := apiCall(t, h, "DELETE", "/api/deadlines/c1/"+d.ID, nil, nil); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if activeAlert(a, "deadline:c1:"+d.ID+":7") != nil {
		t.Error("alert stays after deletion")
	}
}
