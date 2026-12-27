package admin

// Тесты контроля попадания в спам и письма о выводе (1.0.284): расшифровка
// ответов Spamhaus, отказ публичного DNS — не листинг, свои почтовые серверы
// и PTR, DBL, письмо провайдеру/для формы, RDAP, защита API.

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDNSBLAnswer(t *testing.T) {
	cases := []struct {
		zone, ans, list string
		listed, err     bool
	}{
		{"zen.spamhaus.org", "127.0.0.2", "SBL", true, false},
		{"zen.spamhaus.org", "127.0.0.3", "CSS", true, false},
		{"zen.spamhaus.org", "127.0.0.4", "XBL", true, false},
		{"zen.spamhaus.org", "127.0.0.9", "DROP", true, false},
		{"zen.spamhaus.org", "127.0.0.11", "PBL", true, false},
		{"zen.spamhaus.org", "127.255.255.254", "", false, true}, // публичный DNS — отказ, не листинг
		{"zen.spamhaus.org", "127.255.255.255", "", false, true},
		{"zen.spamhaus.org", "93.184.216.34", "", false, false}, // перехват DNS провайдером
		{"dbl.spamhaus.org", "127.0.1.2", "DBL", true, false},
		{"dbl.spamhaus.org", "127.0.1.104", "DBL", true, false},
		{"dbl.spamhaus.org", "127.0.1.255", "", false, true},
		{"b.barracudacentral.org", "127.0.0.2", "", true, false},
		{"bl.spamcop.net", "127.255.255.254", "", false, true},
	}
	for _, c := range cases {
		list, listed, e := dnsblAnswer(c.zone, c.ans)
		if list != c.list || listed != c.listed || (e != "") != c.err {
			t.Errorf("%s %s: list=%q listed=%v err=%q", c.zone, c.ans, list, listed, e)
		}
	}
}

// Отказ Spamhaus через публичный DNS — пометка «недостоверно», а не тревога.
func TestMailScanPublicResolverNotListed(t *testing.T) {
	mailFakeDNS(t, map[string][]string{}, map[string][]string{},
		map[string][]string{"5.113.0.203.zen.spamhaus.org": {"127.255.255.254"}})
	res := scanMail(&Client{ID: "c1", Name: "Альфа", ExternalIP: "203.0.113.5"}, "manual")
	if len(res.DNSBL) != 0 || res.Problems != 0 {
		t.Fatalf("отказ сервиса посчитан листингом: %+v problems=%d", res.DNSBL, res.Problems)
	}
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "публичный") {
		t.Fatalf("нет пометки о недостоверной проверке: %v", res.Errors)
	}
}

// Свой почтовый сервер (MX в домене клиента): DNSBL и PTR; чужой MX — нет.
func TestMailScanOwnMXAndPTR(t *testing.T) {
	mailFakeDNS(t,
		map[string][]string{"romashka.by": {"v=spf1 -all"}, "_dmarc.romashka.by": {"v=DMARC1; p=reject"},
			"extra.com": {"v=spf1 -all"}, "_dmarc.extra.com": {"v=DMARC1; p=reject"}},
		map[string][]string{"romashka.by": {"mail.romashka.by."}, "extra.com": {"mx.yandex.net."}},
		map[string][]string{
			"mail.romashka.by":                    {"198.51.100.7", "10.0.0.5"}, // локальный не берётся
			"mx.yandex.net":                       {"77.88.21.249"},             // чужой MX — не проверяется
			"7.100.51.198.zen.spamhaus.org":       {"127.0.0.3", "127.0.0.11"},
			"romashka.by.dbl.spamhaus.org":        {"127.0.1.2"},
			"5.113.0.203.zen.spamhaus.org":        {"127.0.0.10"}, // PBL офиса — справочно
			"ptr/203.0.113.5":                     {"static-5.provider.by."},
			"249.21.88.77.zen.spamhaus.org":       {"127.0.0.2"},
			"249.21.88.77.b.barracudacentral.org": {"127.0.0.2"},
		})
	res := scanMail(mailTestClient(), "auto")
	if len(res.MXIPs) != 1 || res.MXIPs[0] != "198.51.100.7" {
		t.Fatalf("MX-адреса клиента: %v", res.MXIPs)
	}
	if len(res.NoPTR) != 1 || res.NoPTR[0] != "198.51.100.7" {
		t.Errorf("нет PTR у почтового сервера не замечен: %v", res.NoPTR)
	}
	if res.PTR["203.0.113.5"] != "static-5.provider.by" {
		t.Errorf("PTR офиса: %v", res.PTR)
	}
	var mx, dbl, office *MailDNSBL
	for i, b := range res.DNSBL {
		switch b.Kind {
		case "mx":
			mx = &res.DNSBL[i]
		case "domain":
			dbl = &res.DNSBL[i]
		case "office":
			office = &res.DNSBL[i]
		}
		if b.Target == "77.88.21.249" {
			t.Errorf("чужой MX проверен: %+v", b)
		}
	}
	if mx == nil || mx.List != "CSS, PBL" || mx.Soft {
		t.Errorf("листинг MX: %+v", mx)
	}
	if dbl == nil || dbl.Target != "romashka.by" || dbl.List != "DBL" {
		t.Errorf("DBL домена: %+v", dbl)
	}
	if office == nil || !office.Soft {
		t.Errorf("PBL офиса должен быть справочным: %+v", office)
	}
	// проблемы: MX в CSS + DBL + нет PTR (PBL офиса не считается)
	if res.Problems != 3 {
		t.Errorf("problems=%d, надо 3", res.Problems)
	}
}

func TestDelistPlanAndLetter(t *testing.T) {
	c := mailTestClient()
	res := &MailScanResult{At: time.Date(2026, 11, 29, 9, 30, 0, 0, time.UTC), IP: "203.0.113.5",
		PTR: map[string]string{"203.0.113.5": "static-5.provider.by"}}
	sbl := MailDNSBL{Name: "Spamhaus", List: "SBL, PBL", Code: "127.0.0.2, 127.0.0.10", Target: "203.0.113.5", Kind: "office", Listed: true}
	if p := delistPlanFor(sbl); p.Who != "isp" {
		t.Fatalf("SBL — через провайдера: %+v", p)
	}
	L := delistCompose(c, res, sbl, "", "abuse@provider.by", "Provider LLC")
	if L.To != "abuse@provider.by" || !strings.Contains(L.Subject, "203.0.113.5") || !strings.Contains(L.Subject, "SBL") {
		t.Errorf("письмо провайдеру: %+v", L)
	}
	for _, want := range []string{"«Альфа»", "static-5.provider.by", "check.spamhaus.org", "--- English ---", reportSender.Email, "romashka.by"} {
		if !strings.Contains(L.Text, want) {
			t.Errorf("в письме нет %q", want)
		}
	}
	// без abuse — подсказка, куда писать
	if L2 := delistCompose(c, res, sbl, "", "", ""); L2.To != "" || !strings.Contains(L2.ToNote, "не найден") {
		t.Errorf("без abuse: %+v", L2)
	}
	// CSS — текст для формы, с «что сделано»
	css := MailDNSBL{Name: "Spamhaus", List: "CSS", Code: "127.0.0.3", Target: "203.0.113.5", Kind: "office"}
	L3 := delistCompose(c, res, css, "Сменили пароль взломанного ящика", "", "")
	if L3.Plan.Who != "self" || !strings.Contains(L3.Text, "Сменили пароль") {
		t.Errorf("CSS: %+v", L3)
	}
	if p := delistPlanFor(MailDNSBL{Name: "SpamCop"}); p.Who != "wait" {
		t.Errorf("SpamCop истекает сам: %+v", p)
	}
	if delistPrimary("PBL, SBL") != "SBL" {
		t.Error("SBL важнее PBL")
	}
}

func TestCleanEmail(t *testing.T) {
	for in, want := range map[string]string{
		"abuse@provider.by":           "abuse@provider.by",
		" abuse@provider.by ":         "abuse@provider.by",
		"Abuse <abuse@provider.by>":   "",
		"abuse@provider.by\r\nBcc: x": "",
		"a@b":                         "",
		"a@b.by,c@d.by":               "",
		"нет":                         "",
	} {
		if got := cleanEmail(in); got != want {
			t.Errorf("cleanEmail(%q)=%q, надо %q", in, got, want)
		}
	}
}

func TestRDAPAbuse(t *testing.T) {
	orig := rdapGet
	t.Cleanup(func() { rdapGet = orig })
	var asked string
	rdapGet = func(_ context.Context, url string) ([]byte, error) {
		asked = url
		return []byte(`{"name":"PROVIDER-NET","entities":[
		  {"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Provider LLC"]]],
		   "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"],["email",{},"text","abuse@provider.by"]]]}]}]}`), nil
	}
	email, org, err := rdapAbuse(context.Background(), "203.0.113.5")
	if err != nil || email != "abuse@provider.by" || org != "Provider LLC" || asked != "https://rdap.org/ip/203.0.113.5" {
		t.Fatalf("rdap: %q %q %v (%s)", email, org, err, asked)
	}
	// заголовок в адресе — отбрасывается
	rdapGet = func(context.Context, string) ([]byte, error) {
		return []byte(`{"entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","x@y.by\r\nBcc: z@w.by"]]]}]}`), nil
	}
	if email, _, err := rdapAbuse(context.Background(), "203.0.113.5"); email != "" || err == nil {
		t.Errorf("инъекция заголовка прошла: %q", email)
	}
	rdapGet = func(context.Context, string) ([]byte, error) { return nil, errors.New("нет сети") }
	if _, _, err := rdapAbuse(context.Background(), "203.0.113.5"); err == nil {
		t.Error("ошибка сети потеряна")
	}
	if _, _, err := rdapAbuse(context.Background(), "../etc"); err == nil {
		t.Error("не-IP принят")
	}
}

// Новые листинги возвращаются для автоматического письма; повторные — нет;
// история писем переносится между проверками.
func TestMailApplyFreshListings(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{mailTestClient()}
	c := a.data.Clients[0]
	hit := MailDNSBL{Zone: "zen.spamhaus.org", Name: "Spamhaus", Listed: true, Target: "203.0.113.5", Kind: "office", List: "SBL"}
	soft := MailDNSBL{Zone: "zen.spamhaus.org", Name: "Spamhaus", Listed: true, Target: "198.51.100.1", Kind: "office", List: "PBL", Soft: true}
	a.mu.Lock()
	defer a.mu.Unlock()
	fresh := a.applyMailScanLocked(c, &MailScanResult{At: time.Now(), IP: "203.0.113.5", DNSBL: []MailDNSBL{hit, soft}, Problems: 1})
	if len(fresh) != 1 || fresh[0].List != "SBL" {
		t.Fatalf("новый листинг: %+v", fresh)
	}
	a.recordDelistLocked("c1", MailDelist{Name: "Spamhaus", List: "SBL", Target: "203.0.113.5", To: "abuse@provider.by", At: time.Now()})
	fresh = a.applyMailScanLocked(c, &MailScanResult{At: time.Now(), IP: "203.0.113.5", DNSBL: []MailDNSBL{hit}, Problems: 1})
	if len(fresh) != 0 {
		t.Errorf("повторный листинг снова «новый»: %+v", fresh)
	}
	if res := a.mailScans["c1"]; len(res.Delist) != 1 {
		t.Errorf("история писем потеряна: %+v", res.Delist)
	}
	var al *Alert
	for _, x := range a.alerts {
		if x.Key == "mail:c1" && x.Active {
			al = x
		}
	}
	if al == nil || !strings.Contains(al.Message, "Письмо о выводе") || !strings.Contains(al.Message, "SBL") {
		t.Errorf("тревога без подсказки о письме: %+v", al)
	}
}

func TestMailDelistAPI(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{mailTestClient()}
	a.mailScans = map[string]*MailScanResult{"c1": {At: time.Now(), IP: "203.0.113.5",
		DNSBL: []MailDNSBL{{Zone: "zen.spamhaus.org", Name: "Spamhaus", Listed: true, Target: "203.0.113.5", Kind: "office", List: "CSS", Code: "127.0.0.3"}}}}
	// GET: готовое письмо (CSS — без RDAP)
	r := httptest.NewRequest("GET", "/api/mailscan/delist?client=c1&target=203.0.113.5&name=Spamhaus", nil)
	w := httptest.NewRecorder()
	a.apiMailDelist(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"who":"self"`) || !strings.Contains(w.Body.String(), "CSS delisting request") {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	post := func(body string) int {
		r := httptest.NewRequest("POST", "/api/mailscan/delist", strings.NewReader(body))
		w := httptest.NewRecorder()
		a.apiMailDelist(w, r)
		return w.Code
	}
	// не листинг из проверки — 404 (кнопка не отправляет произвольные письма)
	if c := post(`{"client":"c1","target":"8.8.8.8","name":"Spamhaus","to":"a@b.by","subject":"s","text":"t"}`); c != 404 {
		t.Errorf("чужой адрес: %d", c)
	}
	if c := post(`{"client":"c1","target":"203.0.113.5","name":"Spamhaus","to":"x@y.by\r\nBcc: z@w.by","subject":"s","text":"t"}`); c != 400 {
		t.Errorf("инъекция в «Кому»: %d", c)
	}
	if c := post(`{"client":"c1","target":"203.0.113.5","name":"Spamhaus","to":"a@b.by","subject":"s\r\nBcc: z@w.by","text":"t"}`); c != 400 {
		t.Errorf("инъекция в теме: %d", c)
	}
	if c := post(`{"client":"c1","target":"203.0.113.5","name":"Spamhaus","to":"a@b.by,c@d.by,e@f.by,g@h.by","subject":"s","text":"t"}`); c != 400 {
		t.Errorf("больше 3 получателей: %d", c)
	}
	// SMTP не настроен — 502 с понятной ошибкой, без записи «отправлено»
	if c := post(`{"client":"c1","target":"203.0.113.5","name":"Spamhaus","to":"a@b.by","subject":"s","text":"t"}`); c != 502 {
		t.Errorf("без SMTP: %d", c)
	}
	if len(a.mailScans["c1"].Delist) != 0 {
		t.Error("неотправленное письмо записано как отправленное")
	}
	// повтор в течение часа — 429
	a.mailScans["c1"].Delist = []MailDelist{{Name: "Spamhaus", Target: "203.0.113.5", To: "a@b.by", At: time.Now()}}
	if c := post(`{"client":"c1","target":"203.0.113.5","name":"Spamhaus","to":"a@b.by","subject":"s","text":"t"}`); c != 429 {
		t.Errorf("повтор: %d", c)
	}
}
