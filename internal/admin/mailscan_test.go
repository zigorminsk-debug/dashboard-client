package admin

// Тесты «Почта и репутация» (mailscan.go, 1.0.75): DNS подменяется переменными
// mailTXT/mailMX/mailAddr — сети нет. Проверяются классификация SPF/DMARC/
// DKIM, DNSBL, тревога и её закрытие, еженедельный выбор клиента.

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mailFakeDNS(t *testing.T, txt map[string][]string, mx map[string][]string, a map[string][]string) {
	origTXT, origMX, origAddr, origPTR := mailTXT, mailMX, mailAddr, mailPTR
	t.Cleanup(func() { mailTXT, mailMX, mailAddr, mailPTR = origTXT, origMX, origAddr, origPTR })
	nx := &net.DNSError{Err: "no such host", IsNotFound: true}
	// PTR: ключ «ptr/<ip>» в карте a (1.0.284)
	mailPTR = func(_ context.Context, ip string) ([]string, error) {
		if v, ok := a["ptr/"+ip]; ok {
			return v, nil
		}
		return nil, nx
	}
	mailTXT = func(_ context.Context, domain string) ([]string, error) {
		if v, ok := txt[strings.TrimSuffix(domain, ".")]; ok {
			return v, nil
		}
		return nil, nx
	}
	mailMX = func(_ context.Context, domain string) ([]*net.MX, error) {
		if v, ok := mx[strings.TrimSuffix(domain, ".")]; ok {
			out := []*net.MX{}
			for i, h := range v {
				out = append(out, &net.MX{Host: h, Pref: uint16(10 + i)})
			}
			return out, nil
		}
		return nil, nx
	}
	mailAddr = func(_ context.Context, host string) ([]string, error) {
		if v, ok := a[host]; ok {
			return v, nil
		}
		return nil, nx
	}
}

func mailTestClient() *Client {
	return &Client{ID: "c1", Name: "Альфа", Domains: "romashka.by, extra.com", ExternalIP: "203.0.113.5"}
}

func TestMailScanClassification(t *testing.T) {
	mailFakeDNS(t,
		map[string][]string{
			"romashka.by":                   {"v=spf1 ip4:203.0.113.0/24 ~all", "v=DMARC1; p=none"},
			"_dmarc.romashka.by":            {"v=DMARC1; p=none; rua=mailto:d@r.by"},
			"google._domainkey.romashka.by": {"v=DKIM1; k=rsa; p=MIIB"},
			"extra.com":                     {"v=spf1 -all", "v=spf1 include:_spf.old.com ~all"}, // два SPF
			"_dmarc.extra.com":              {"v=DMARC1; p=reject"},
		},
		map[string][]string{"romashka.by": {"mail.romashka.by."}},
		map[string][]string{
			"5.113.0.203.b.barracudacentral.org": {"127.0.0.2"},
		})
	c := mailTestClient()
	res := scanMail(c, "manual")

	if len(res.Domains) != 2 {
		t.Fatalf("доменов: %d, надо 2 (максимум 3)", len(res.Domains))
	}
	d1 := res.Domains[0]
	if d1.Domain != "romashka.by" || !d1.SPF.Found || !d1.SPF.OK {
		t.Errorf("SPF romashka: %+v", d1.SPF)
	}
	if !d1.DMARC.Bad || !d1.DMARC.Found {
		t.Errorf("p=none должен быть bad: %+v", d1.DMARC)
	}
	if !d1.DKIM.Found || !d1.DKIM.OK || d1.DKIM.Selector != "google" {
		t.Errorf("DKIM: %+v", d1.DKIM)
	}
	if len(d1.MX) != 1 || !strings.HasSuffix(d1.MX[0], "mail.romashka.by") {
		t.Errorf("MX: %v", d1.MX)
	}
	// extra.com: два SPF — bad; DMARC reject — ok
	d2 := res.Domains[1]
	if !d2.SPF.Bad || d2.SPF.OK {
		t.Errorf("двойной SPF: %+v", d2.SPF)
	}
	if !d2.DMARC.OK {
		t.Errorf("p=reject: %+v", d2.DMARC)
	}
	// DNSBL: Barracuda listed
	foundBL := false
	for _, b := range res.DNSBL {
		if b.Name == "Barracuda" && b.Listed {
			foundBL = true
		}
	}
	if !foundBL {
		t.Errorf("DNSBL не нашёл Barracuda: %+v", res.DNSBL)
	}
	if res.Problems < 3 { // DMARC p=none + двойной SPF + DNSBL
		t.Errorf("problems=%d", res.Problems)
	}
}

func TestMailScanMissingRecords(t *testing.T) {
	mailFakeDNS(t, map[string][]string{}, map[string][]string{}, map[string][]string{})
	c := mailTestClient()
	res := scanMail(c, "manual")
	d := res.Domains[0]
	if !d.SPF.Bad {
		t.Errorf("отсутствие SPF — проблема: %+v", d.SPF)
	}
	if !d.DMARC.Bad {
		t.Errorf("отсутствие DMARC — проблема: %+v", d.DMARC)
	}
	if !strings.Contains(d.DKIM.Note, "типовых селекторов") {
		t.Errorf("DKIM note: %q", d.DKIM.Note)
	}
	if len(res.DNSBL) != 0 {
		t.Errorf("пустой DNSBL не должен давать listed: %+v", res.DNSBL)
	}
}

func TestMailApplyAndResolve(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{mailTestClient()}
	now := time.Now()

	// проблемы → тревога «предупреждение»
	bad := &MailScanResult{At: now, Source: "manual", IP: "203.0.113.5", Problems: 2,
		Domains: []MailDomain{{Domain: "romashka.by", SPF: MailCheck{Bad: true, Note: "SPF не найден"}}},
		DNSBL:   []MailDNSBL{{Zone: "zen", Name: "Spamhaus", Listed: true}}}
	a.mu.Lock()
	a.applyMailScanLocked(a.data.Clients[0], bad)
	var found *Alert
	for _, al := range a.alerts {
		if al.Key == "mail:c1" && al.Active {
			found = al
		}
	}
	a.mu.Unlock()
	if found == nil || found.Severity != "warning" {
		t.Fatalf("тревога «почта» не поднята: %+v", found)
	}
	if !strings.Contains(found.Message, "Spamhaus") || !strings.Contains(found.Message, "SPF не найден") {
		t.Errorf("текст тревоги: %q", found.Message)
	}

	// всё исправлено → тревога закрыта
	good := &MailScanResult{At: now.Add(time.Minute), Source: "manual",
		Domains: []MailDomain{{Domain: "romashka.by",
			SPF:   MailCheck{Found: true, OK: true, Note: "-all"},
			DMARC: MailCheck{Found: true, OK: true, Note: "p=reject"},
			DKIM:  MailCheck{Found: true, OK: true, Selector: "google"}}}}
	a.mu.Lock()
	a.applyMailScanLocked(a.data.Clients[0], good)
	a.mu.Unlock()
	a.mu.RLock()
	active := false
	for _, al := range a.alerts {
		if al.Key == "mail:c1" && al.Active {
			active = true
		}
	}
	saved := a.mailScans["c1"]
	a.mu.RUnlock()
	if active {
		t.Error("тревога не закрыта после исправления")
	}
	if saved == nil || saved.Source != "manual" {
		t.Errorf("результат не сохранён: %+v", saved)
	}
}

func TestMailWeeklyCheck(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	c := mailTestClient()
	c.Domains = "" // клиенты без доменов и без внешнего IP не проверяются
	nc := &Client{ID: "c2", Name: "Бета", Domains: "", ExternalIP: ""}
	a.data.Clients = []*Client{c, nc}

	// нет данных для проверки → pick не выбирается, panic не будет
	a.mailCheck(now)

	// клиент с данными проверяется первым же тиком (после часа)
	c2 := mailTestClient()
	c2.ID, c2.Name = "c3", "Гамма"
	a.data.Clients = []*Client{c2, nc}
	mailFakeDNS(t,
		map[string][]string{"romashka.by": {"v=spf1 -all"}, "_dmarc.romashka.by": {"v=DMARC1; p=reject"}},
		map[string][]string{}, map[string][]string{})
	a.mailCheck(now.Add(2 * time.Hour))
	a.mu.RLock()
	res := a.mailScans["c3"]
	a.mu.RUnlock()
	if res == nil || res.Source != "auto" {
		t.Fatalf("автопроверка не выполнена: %+v", res)
	}
	// час не прошёл — повтор не выполняется
	a.mailCheck(now.Add(2 * time.Hour).Add(time.Minute))
	a.mu.RLock()
	at := a.mailScans["c3"].At
	a.mu.RUnlock()
	if !at.Equal(res.At) {
		t.Error("повторная проверка раньше часа")
	}
}

func TestMailScanAPIValidation(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	// POST без данных для проверки — 400
	r := httptest.NewRequest("POST", "/api/mailscan", strings.NewReader(`{"id":"c1"}`))
	w := httptest.NewRecorder()
	a.apiMailScan(w, r)
	if w.Code != 400 {
		t.Fatalf("POST без доменов/IP: код %d, надо 400", w.Code)
	}
	// неизвестный клиент — 404
	r = httptest.NewRequest("POST", "/api/mailscan", strings.NewReader(`{"id":"нет"}`))
	w = httptest.NewRecorder()
	a.apiMailScan(w, r)
	if w.Code != 404 {
		t.Fatalf("чужой клиент: код %d", w.Code)
	}
	// GET без результатов — scan: null
	r = httptest.NewRequest("GET", "/api/mailscan?client=c1", nil)
	w = httptest.NewRecorder()
	a.apiMailScan(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"scan":null`) {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
}

func TestRevealAudit(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}

	r := httptest.NewRequest("POST", "/api/audit/reveal",
		strings.NewReader(`{"what":"Пароль узла «SRV-1C»","clientId":"c1"}`))
	w := httptest.NewRecorder()
	a.apiRevealAudit(w, r)
	if w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body.String())
	}
	// запись в журнале с пользователем, без значения секрета
	found := false
	a.mu.RLock()
	for _, e := range a.events {
		if strings.Contains(e.Title, "Просмотр секрета") && strings.Contains(e.Message, "Пароль узла «SRV-1C»") {
			found = true
		}
	}
	a.mu.RUnlock()
	if !found {
		t.Fatal("нет записи в журнале о просмотре секрета")
	}
	// дедупликация: тот же секрет тем же пользователем в 5 минут — новой записи нет
	r = httptest.NewRequest("POST", "/api/audit/reveal",
		strings.NewReader(`{"what":"Пароль узла «SRV-1C»","clientId":"c1"}`))
	w = httptest.NewRecorder()
	a.apiRevealAudit(w, r)
	a.mu.RLock()
	n := 0
	for _, e := range a.events {
		if strings.Contains(e.Title, "Просмотр секрета") {
			n++
		}
	}
	a.mu.RUnlock()
	if n != 1 {
		t.Fatalf("записей о просмотре: %d, надо 1 (дедупликация)", n)
	}
	// пустой what — 400
	r = httptest.NewRequest("POST", "/api/audit/reveal", strings.NewReader(`{"what":""}`))
	w = httptest.NewRecorder()
	a.apiRevealAudit(w, r)
	if w.Code != 400 {
		t.Fatalf("пустой what: код %d", w.Code)
	}
	// другой пользователь/секрет — новая запись
	r = httptest.NewRequest("POST", "/api/audit/reveal",
		strings.NewReader(`{"what":"Учётные данные клиента","clientId":"c1"}`))
	w = httptest.NewRecorder()
	a.apiRevealAudit(w, r)
	a.mu.RLock()
	n = 0
	for _, e := range a.events {
		if strings.Contains(e.Title, "Просмотр секрета") {
			n++
		}
	}
	a.mu.RUnlock()
	if n != 2 {
		t.Fatalf("записей после нового секрета: %d, надо 2", n)
	}
}
