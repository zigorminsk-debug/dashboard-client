package admin

// Письмо о выводе из чёрного списка (1.0.284). Владелец: «реализуй контроль
// попадания почты в спам с автоматическим написанием письма на сервис об
// выводе из спам хаус».
//
// Как Spamhaus на самом деле принимает запросы (spamhaus.org, check.spamhaus.org):
//   - SBL и DROP: удалить может ТОЛЬКО провайдер, которому принадлежит IP, —
//     его abuse-служба пишет в Spamhaus, объяснив, как устранена причина.
//     Поэтому Zentrix CSL пишет письмо провайдеру: адрес abuse находит по
//     RDAP (реестр RIPE/ARIN… через rdap.org), текст — по-русски и
//     по-английски, чтобы провайдер мог переслать его как есть;
//   - CSS, XBL, PBL, DBL: удаление — только через форму на check.spamhaus.org
//     (почтой Spamhaus такие запросы не принимает, автоматизация формы
//     запрещена правилами и ведёт к блокировке адреса). Zentrix CSL готовит
//     текст для поля «что сделано» и ссылку; CSS истекает сам примерно через
//     3 суток после последнего спама;
//   - Barracuda, PSBL — своя форма на сайте; SpamCop истекает сам через 24 ч.
//
// Автоматически (при новом листинге): письмо оператору (Настройки → «Почта
// (SMTP)» → «Получатели по умолчанию») с готовым текстом и порядком действий.
// Если включено «Отправлять письмо провайдеру автоматически», письмо по SBL/DROP
// сразу уходит в abuse-службу провайдера (не чаще раза в 7 дней на листинг).
// Повторные запросы до устранения причины Spamhaus считает злоупотреблением,
// поэтому в автоматическом письме не утверждается, что проблема решена.
//
// Безопасность: письмо уходит только по листингу из последней проверки
// (кнопка не превращается в отправку произвольных писем), адрес получателя
// проверяется net/mail, тема и текст — без CR/LF-инъекций заголовков, текст
// экранируется в HTML. RDAP — только https, ответ до 1 МБ, таймаут 10 с.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	delistAutoEvery = 7 * 24 * time.Hour // автоматическое письмо провайдеру — не чаще
	delistManualGap = time.Hour          // повторная ручная отправка того же листинга
	delistTextMax   = 8000
)

// MailDelist — отправленное письмо о выводе.
type MailDelist struct {
	Name   string    `json:"name"`   // Spamhaus, Barracuda…
	List   string    `json:"list"`   // SBL, CSS…
	Target string    `json:"target"` // IP или домен
	To     string    `json:"to"`
	At     time.Time `json:"at"`
	Auto   bool      `json:"auto,omitempty"`
}

// delistPlan — кто и как выводит из списка.
type delistPlan struct {
	Who string `json:"who"` // isp — провайдер по письму; self — форма на сайте; wait — истечёт сам
	URL string `json:"url"`
	How string `json:"how"`
}

// delistPrimary: самый тяжёлый подсписок Spamhaus из «SBL, PBL».
func delistPrimary(list string) string {
	for _, l := range []string{"DROP", "SBL", "XBL", "CSS", "DBL", "PBL"} {
		for _, x := range strings.Split(list, ",") {
			if strings.TrimSpace(x) == l {
				return l
			}
		}
	}
	return strings.TrimSpace(list)
}

func delistPlanFor(b MailDNSBL) delistPlan {
	const shCheck = "https://check.spamhaus.org/"
	switch b.Name {
	case "Spamhaus":
		switch delistPrimary(b.List) {
		case "SBL", "DROP":
			return delistPlan{"isp", shCheck, "Из SBL выводит только провайдер, которому принадлежит IP: его abuse-служба пишет в Spamhaus и объясняет, как устранена причина. " +
				"Сначала найдите и устраните источник рассылки (взломанный ящик, заражённый компьютер, открытый релей), затем отправьте провайдеру письмо ниже. " +
				"Пока IP в SBL, удалить его из других списков Spamhaus нельзя."}
		case "XBL":
			return delistPlan{"self", shCheck, "XBL — с адреса работал заражённый компьютер или взломанное устройство (бот, прокси). Найдите и вылечите его (антивирус, смена паролей, закрыть лишние порты на роутере), " +
				"затем на check.spamhaus.org найдите IP и запросите удаление — в поле «что сделано» вставьте текст ниже. Без устранения причины адрес вернётся в список."}
		case "CSS":
			return delistPlan{"self", shCheck, "CSS — с адреса уходили письма с плохой репутацией (рассылка, взломанный ящик, неверные PTR/HELO). Устраните причину; листинг истекает сам примерно через 3 суток после последнего спама. " +
				"Ускорить — форма на check.spamhaus.org (число самостоятельных удалений ограничено), текст для поля «что сделано» — ниже."}
		case "PBL":
			return delistPlan{"self", shCheck, "PBL — адрес из абонентского диапазона провайдера: прямую отправку почты с него принимают немногие. Если с этого IP работает свой почтовый сервер, " +
				"запросите исключение на check.spamhaus.org (нужны статический IP и PTR) или отправляйте почту через сервер провайдера (smarthost)."}
		case "DBL":
			return delistPlan{"self", shCheck, "DBL — домен в списке спам-доменов: письма со ссылками на него попадают в спам. Обычно причина — взломанный сайт (фишинг, вредонос) или рассылка со ссылками на домен. " +
				"Устраните причину и запросите удаление на check.spamhaus.org — текст ниже."}
		}
		return delistPlan{"self", shCheck, "Найдите адрес на check.spamhaus.org — там указан список и порядок удаления."}
	case "Barracuda":
		return delistPlan{"self", "https://www.barracudacentral.org/rbl/removal-request", "Устраните причину рассылки, затем заполните форму запроса удаления на сайте Barracuda — текст для поля пояснения ниже."}
	case "SpamCop":
		return delistPlan{"wait", "https://www.spamcop.net/bl.shtml", "SpamCop удаляет адрес сам примерно через 24 часа после последней жалобы; ручного удаления нет. Найдите и устраните источник жалоб."}
	case "PSBL":
		return delistPlan{"self", "https://psbl.org/", "PSBL — удаление самостоятельно на сайте psbl.org (бесплатно) после устранения причины."}
	}
	return delistPlan{"self", "", "Найдите адрес на сайте этого списка и запросите удаление после устранения причины."}
}

// delistFind: листинг из последней проверки клиента.
func delistFind(res *MailScanResult, target, name string) (MailDNSBL, bool) {
	if res == nil {
		return MailDNSBL{}, false
	}
	for _, b := range res.DNSBL {
		if b.target(res) == target && b.Name == name {
			return b, true
		}
	}
	return MailDNSBL{}, false
}

type delistLetter struct {
	Plan    delistPlan `json:"plan"`
	To      string     `json:"to"`
	ToNote  string     `json:"toNote,omitempty"`
	Subject string     `json:"subject"`
	Text    string     `json:"text"`
}

// delistCompose пишет письмо. abuse/abuseOrg — найденная abuse-служба
// провайдера (для SBL/DROP); fixed — «что сделано» (пусто — нейтральная фраза).
func delistCompose(c *Client, res *MailScanResult, b MailDNSBL, fixed, abuse, abuseOrg string) delistLetter {
	plan := delistPlanFor(b)
	t := b.target(res)
	list := b.title()
	ptr := ""
	if res.PTR != nil {
		ptr = res.PTR[t]
	}
	when := res.At.UTC().Format("2006-01-02 15:04 UTC")
	s := reportSender
	doms := strings.Join(mailDomainList(c), ", ")
	fixedRu, fixedEn := strings.TrimSpace(fixed), strings.TrimSpace(fixed)
	if fixedRu == "" {
		fixedRu = "проводится проверка серверов, компьютеров и почтовых ящиков клиента на заражение и несанкционированную рассылку; о результатах сообщим дополнительно"
		fixedEn = "the customer's servers, workstations and mailboxes are being checked for compromise and unauthorised mailing; we will report the results"
	}
	sign := fmt.Sprintf("%s · %s\n%s · тел. %s · %s · %s", s.Name, s.Group, s.Address, s.Phone, s.Email, s.Site)
	signEn := fmt.Sprintf("%s (IT service provider of %q)\n%s · %s · %s", s.Name, c.Name, s.Phone, s.Email, s.Site)
	var ptrRu, ptrEn string
	if b.Kind != "domain" {
		if ptr != "" {
			ptrRu = "Обратная запись (PTR) адреса: " + ptr + ".\n"
			ptrEn = "Reverse DNS (PTR): " + ptr + ".\n"
		} else {
			ptrRu = "Обратная запись (PTR) адреса отсутствует — просим настроить её (Spamhaus требует корректные прямую и обратную записи почтового сервера).\n"
			ptrEn = "The address has no reverse DNS (PTR) record.\n"
		}
	}
	var L delistLetter
	L.Plan = plan
	switch plan.Who {
	case "isp":
		L.To, L.ToNote = abuse, abuseOrg
		if abuse == "" {
			L.ToNote = "abuse-адрес провайдера не найден по RDAP — укажите адрес abuse-службы (есть в договоре или на сайте провайдера)"
		}
		L.Subject = fmt.Sprintf("Запрос на исключение %s из Spamhaus %s / Spamhaus %s delisting request for %s", t, delistPrimary(b.List), delistPrimary(b.List), t)
		L.Text = fmt.Sprintf(`Здравствуйте!

IP-адрес %s, выделенный вашей сетью клиенту «%s», внесён в чёрный список Spamhaus %s (ответ DNSBL %s, обнаружено %s системой мониторинга Zentrix CSL). Из-за этого письма клиента попадают в спам или отклоняются.

Spamhaus принимает запросы на исключение из SBL только от провайдера, которому принадлежит адрес, поэтому просим:
1. Открыть сведения о листинге на %s (поиск по IP %s) — там номер записи SBL и причина.
2. После проверки направить в Spamhaus запрос на исключение (ссылка на странице листинга).

Принятые меры: %s.
%sПочтовые домены клиента: %s.

С уважением,
%s
(обслуживающая организация клиента «%s»)

--- English ---

Hello,

IP address %s, assigned by your network to your customer %q, is listed in Spamhaus %s (DNSBL return code %s, detected %s). As Spamhaus accepts SBL removal requests only from the network responsible for the address, please review the listing at %s and, once you are satisfied that the issue is resolved, request removal from the SBL team.

Remediation: %s.
%s
Regards,
%s
`, t, c.Name, list, b.Code, when, plan.URL, t, fixedRu, ptrRu, orDash(doms), sign, c.Name,
			t, c.Name, list, b.Code, when, plan.URL, fixedEn, ptrEn, signEn)
	case "wait":
		L.Subject = fmt.Sprintf("%s: %s в %s — удалится автоматически", c.Name, t, list)
		L.Text = fmt.Sprintf("%s в списке %s (ответ %s, обнаружено %s).\n\n%s\n", t, list, b.Code, when, plan.How)
	default:
		what := "IP address " + t
		if b.Kind == "domain" {
			what = "Domain " + t
		}
		L.Subject = fmt.Sprintf("%s delisting request for %s", list, t)
		L.Text = fmt.Sprintf(`%s (%s, return code %s, detected %s) belongs to our customer %q and is used for their business e-mail.

What caused the listing and what has been done: %s.
%sContact: %s, %s.
`, what, list, b.Code, when, c.Name, fixedEn, ptrEn, s.Email, s.Phone)
	}
	return L
}

// ---------- RDAP: abuse-служба провайдера ----------

// rdapGet подменяется в тестах.
var rdapGet = func(ctx context.Context, url string) ([]byte, error) {
	cl := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("слишком много перенаправлений")
		}
		if r.URL.Scheme != "https" {
			return errors.New("RDAP: перенаправление не на https")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("RDAP: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

type rdapEntity struct {
	Roles    []string          `json:"roles"`
	VCard    []json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity      `json:"entities"`
}

// vcardField: значение свойства vCard (jCard: ["vcard", [[name, {}, type, value], …]]).
func (e rdapEntity) vcardField(name string) string {
	if len(e.VCard) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(e.VCard[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var n, v string
		if json.Unmarshal(p[0], &n) != nil || !strings.EqualFold(n, name) {
			continue
		}
		if json.Unmarshal(p[3], &v) == nil && v != "" {
			return v
		}
	}
	return ""
}

func hasRole(roles []string, r string) bool {
	for _, x := range roles {
		if strings.EqualFold(x, r) {
			return true
		}
	}
	return false
}

// cleanEmail: один корректный адрес без имени, CR/LF и пробелов, иначе "".
func cleanEmail(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n\t ,;<>\"") {
		return ""
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || !strings.Contains(s[strings.LastIndexByte(s, '@')+1:], ".") {
		return ""
	}
	return s
}

// rdapAbuse: e-mail abuse-службы сети, в которой лежит IP, и название сети.
func rdapAbuse(ctx context.Context, ip string) (email, org string, err error) {
	if net.ParseIP(ip) == nil {
		return "", "", errors.New("не IP-адрес")
	}
	body, err := rdapGet(ctx, "https://rdap.org/ip/"+ip)
	if err != nil {
		return "", "", err
	}
	var n struct {
		Name     string       `json:"name"`
		Entities []rdapEntity `json:"entities"`
	}
	if err := json.Unmarshal(body, &n); err != nil {
		return "", "", errors.New("RDAP: неверный ответ")
	}
	var walk func([]rdapEntity, int)
	walk = func(es []rdapEntity, depth int) {
		for _, e := range es {
			if email == "" && hasRole(e.Roles, "abuse") {
				email = cleanEmail(e.vcardField("email"))
			}
			if org == "" && hasRole(e.Roles, "registrant") {
				org = trimRunes(e.vcardField("fn"), 120)
			}
			if depth < 4 {
				walk(e.Entities, depth+1)
			}
		}
	}
	walk(n.Entities, 0)
	if org == "" {
		org = trimRunes(n.Name, 120)
	}
	if email == "" {
		return "", org, errors.New("в RDAP нет abuse-адреса")
	}
	return email, org, nil
}

// delistLetterFor: письмо по листингу (RDAP для SBL/DROP — сетевой запрос, вне a.mu).
func (a *App) delistLetterFor(c *Client, res *MailScanResult, b MailDNSBL, fixed string) delistLetter {
	var abuse, org string
	if delistPlanFor(b).Who == "isp" {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		abuse, org, _ = rdapAbuse(ctx, b.target(res)) // ошибка — abuse пустой, ToNote объясняет
		cancel()
	}
	L := delistCompose(c, res, b, fixed, abuse, org)
	if abuse != "" && org != "" {
		L.ToNote = "abuse-служба сети «" + org + "» (найдено по RDAP)"
	}
	return L
}

// letterHTML: текст письма в HTML (экранирован, переносы сохранены) + подвал.
func letterHTML(text string) string {
	return `<div style="font:14px/1.5 'Segoe UI',Arial,sans-serif;white-space:pre-wrap">` + html.EscapeString(text) + `</div>`
}

func (a *App) recordDelistLocked(clientID string, d MailDelist) {
	if res := a.mailScans[clientID]; res != nil {
		res.Delist = append(res.Delist, d)
		if len(res.Delist) > 50 {
			res.Delist = res.Delist[len(res.Delist)-50:]
		}
	}
}

func lastDelist(res *MailScanResult, target, name string, auto bool) time.Time {
	var t time.Time
	if res == nil {
		return t
	}
	for _, d := range res.Delist {
		if d.Target == target && d.Name == name && (!auto || d.Auto) && d.At.After(t) {
			t = d.At
		}
	}
	return t
}

// delistAuto: новые листинги после проверки — письмо оператору с готовым
// текстом и, если разрешено, письмо провайдеру (SBL/DROP). Сеть — вне a.mu.
func (a *App) delistAuto(clientID string, fresh []MailDNSBL) {
	a.mu.RLock()
	c0 := a.findClient(clientID)
	res0 := a.mailScans[clientID]
	if c0 == nil || res0 == nil {
		a.mu.RUnlock()
		return
	}
	c := *c0
	res := *res0
	cfg := a.mailCfgLocked()
	autoISP := a.data.Settings.MailDelistAuto
	a.mu.RUnlock()

	for _, b := range fresh {
		L := a.delistLetterFor(&c, &res, b, "")
		t := b.target(&res)
		sent := ""
		if autoISP && L.Plan.Who == "isp" && L.To != "" && cfg.Host != "" &&
			time.Since(lastDelist(&res, t, b.Name, true)) > delistAutoEvery {
			if err := a.sendMail([]string{L.To}, L.Subject, letterHTML(L.Text), nil); err != nil {
				a.mu.Lock()
				a.logLocked("warning", clientID, "Письмо о выводе из чёрного списка не отправлено: "+c.Name, t+" → "+L.To+": "+err.Error())
				a.mu.Unlock()
			} else {
				sent = L.To
				a.mu.Lock()
				a.recordDelistLocked(clientID, MailDelist{Name: b.Name, List: b.List, Target: t, To: L.To, At: time.Now(), Auto: true})
				a.logLocked("info", clientID, "Письмо о выводе из чёрного списка отправлено автоматически: "+c.Name,
					fmt.Sprintf("%s (%s) → %s", t, b.title(), L.To))
				a.mu.Unlock()
				a.requestSave()
			}
		}
		// оператору — всегда, если настроена почта и есть получатели
		if cfg.Host == "" || len(cfg.To) == 0 {
			a.mu.Lock()
			a.logLocked("info", clientID, "Письмо о выводе из чёрного списка подготовлено: "+c.Name,
				fmt.Sprintf("%s (%s): карточка клиента → «Почта и репутация» → «✉ Письмо о выводе». Почта оператору не отправлена: не настроены SMTP или «Получатели по умолчанию».", t, b.title()))
			a.mu.Unlock()
			continue
		}
		var h strings.Builder
		h.WriteString(`<div style="font:14px/1.5 'Segoe UI',Arial,sans-serif">`)
		h.WriteString(`<p><b>` + html.EscapeString(c.Name) + `</b>: ` + html.EscapeString(dnsblProblem(&res, b)) + `.</p>`)
		h.WriteString(`<p><b>Что делать.</b> ` + html.EscapeString(L.Plan.How) + `</p>`)
		if L.Plan.URL != "" {
			h.WriteString(`<p>Сайт: <a href="` + html.EscapeString(L.Plan.URL) + `">` + html.EscapeString(L.Plan.URL) + `</a></p>`)
		}
		switch {
		case sent != "":
			h.WriteString(`<p>✅ Письмо провайдеру отправлено автоматически: ` + html.EscapeString(sent) + `.</p>`)
		case L.Plan.Who == "isp" && L.To != "":
			h.WriteString(`<p>Кому: ` + html.EscapeString(L.To) + ` (` + html.EscapeString(L.ToNote) + `). Отправить — кнопкой «✉ Письмо о выводе» в карточке клиента, дописав, что сделано.</p>`)
		case L.Plan.Who == "isp":
			h.WriteString(`<p>⚠ ` + html.EscapeString(L.ToNote) + `.</p>`)
		}
		if L.Plan.Who != "wait" {
			h.WriteString(`<p><b>Текст письма</b> (тема: ` + html.EscapeString(L.Subject) + `):</p>`)
			h.WriteString(`<pre style="white-space:pre-wrap;background:#f4f6f9;padding:10px;border-radius:6px;font:13px/1.45 Consolas,monospace">` + html.EscapeString(L.Text) + `</pre>`)
		}
		h.WriteString(string(reportFoot()) + `</div>`)
		subj := fmt.Sprintf("Zentrix CSL: %s — %s в чёрном списке %s", c.Name, t, b.title())
		if err := a.sendMail(cfg.To, subj, h.String(), nil); err != nil {
			a.mu.Lock()
			a.logLocked("warning", clientID, "Письмо о чёрном списке оператору не отправлено: "+c.Name, err.Error())
			a.mu.Unlock()
		}
	}
}

// apiMailDelist:
//
//	GET  /api/mailscan/delist?client=ID&target=IP&name=Spamhaus — готовое письмо;
//	POST /api/mailscan/delist {client,target,name,to,subject,text} — отправить.
func (a *App) apiMailDelist(w http.ResponseWriter, r *http.Request) {
	load := func(clientID, target, name string) (*Client, *MailScanResult, MailDNSBL, bool) {
		a.mu.RLock()
		defer a.mu.RUnlock()
		c := a.findClient(clientID)
		if c == nil {
			return nil, nil, MailDNSBL{}, false
		}
		res := a.mailScans[c.ID]
		b, ok := delistFind(res, target, name)
		if !ok {
			return nil, nil, MailDNSBL{}, false
		}
		cc, rr := *c, *res
		return &cc, &rr, b, true
	}
	switch r.Method {
	case "GET":
		q := r.URL.Query()
		c, res, b, ok := load(q.Get("client"), q.Get("target"), q.Get("name"))
		if !ok {
			writeErr(w, 404, "листинг не найден — обновите проверку почты")
			return
		}
		L := a.delistLetterFor(c, res, b, "")
		var sent []MailDelist
		for _, d := range res.Delist {
			if d.Target == b.target(res) && d.Name == b.Name {
				sent = append(sent, d)
			}
		}
		writeJSON(w, map[string]interface{}{"letter": L, "listing": b, "sent": sent})
	case "POST":
		var req struct {
			Client, Target, Name, To, Subject, Text string
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, "неверные данные: "+err.Error())
			return
		}
		c, res, b, ok := load(req.Client, req.Target, req.Name)
		if !ok {
			writeErr(w, 404, "листинг не найден — обновите проверку почты")
			return
		}
		var to []string
		for _, s := range splitMailTo(req.To) {
			e := cleanEmail(s)
			if e == "" {
				writeErr(w, 400, "неверный адрес получателя: "+trimRunes(s, 80))
				return
			}
			to = append(to, e)
		}
		if len(to) == 0 || len(to) > 3 {
			writeErr(w, 400, "укажите от 1 до 3 адресов получателя")
			return
		}
		subj := strings.TrimSpace(req.Subject)
		if subj == "" || utf8.RuneCountInString(subj) > 200 || strings.ContainsAny(subj, "\r\n") {
			writeErr(w, 400, "тема — одна строка до 200 символов")
			return
		}
		text := strings.TrimSpace(req.Text)
		if text == "" || utf8.RuneCountInString(text) > delistTextMax {
			writeErr(w, 400, fmt.Sprintf("текст письма — от 1 до %d символов", delistTextMax))
			return
		}
		t := b.target(res)
		if last := lastDelist(res, t, b.Name, false); time.Since(last) < delistManualGap {
			writeErr(w, 429, "письмо по этому листингу уже отправлено в "+last.Local().Format("15:04")+" — повторные запросы Spamhaus считает злоупотреблением")
			return
		}
		if err := a.sendMail(to, subj, letterHTML(text), nil); err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		a.mu.Lock()
		a.recordDelistLocked(c.ID, MailDelist{Name: b.Name, List: b.List, Target: t, To: strings.Join(to, ", "), At: time.Now()})
		a.logLocked("info", c.ID, "Письмо о выводе из чёрного списка отправлено: "+c.Name,
			fmt.Sprintf("%s (%s) → %s", t, b.title(), strings.Join(to, ", ")))
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 405, "method not allowed")
	}
}
