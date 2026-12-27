package admin

// Почта и репутация домена (1.0.75, пункт 6 плана «инструменты»).
//
// Молча сломанная почта — тот же класс проблем, что истёкший SSL Белгруза:
// всё работает, пока внезапно не перестаёт. Zentrix CSL проверяет по DNS:
//   - SPF у домена (одна запись, «-all»/«~all», не «+all»);
//   - DMARC у _dmarc.домен (p=quarantine/reject, не p=none, не отсутствие);
//   - DKIM по типовым селекторам (google, default, selector1/2, mail, k1, s1,
//     dkim) — если селектор другой, DKIM может быть настроен;
//   - MX-записи (есть ли куда доставлять почту);
//   - DNSBL: внешний IP офиса в чёрных списках (Spamhaus ZEN, Barracuda,
//     SpamCop, PSBL) — если IP в списке, письма клиентов не доходят.
//
// Контроль попадания почты в спам (1.0.284):
//   - ответ Spamhaus расшифровывается: SBL, CSS, XBL, PBL, DROP; ответы
//     127.255.255.x — это отказ сервиса (запрос через публичный DNS 8.8.8.8 /
//     1.1.1.1, превышен лимит), а не «IP в списке»: раньше такой ответ давал
//     ложную тревогу, теперь — пометку «проверка недостоверна»;
//   - собственные почтовые серверы клиента (MX в доменах клиента, например
//     mail.romashka.by) проверяются по тем же спискам и на обратную запись
//     PTR — без неё письма сервера уходят в спам;
//   - домены клиента — по Spamhaus DBL (письма со ссылкой на домен из DBL
//     попадают в спам);
//   - SORBS убран: сервис закрыт в 2024 году;
//   - на каждый листинг автоматически пишется письмо о выводе (maildelist.go).
//
// Сторонние API не используются: только DNS-запросы с сервера Zentrix CSL.
// Кнопка «✉ Проверить сейчас» на главной вкладке карточки клиента; раз в
// неделю проверка повторяется сама (по одному клиенту за раз, как «Внешние
// порты»). Проблемы — тревога «предупреждение» с инцидентом; когда всё
// исправлено — тревога закрывается. Результаты — в data.json (MailScans).

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	mailScanEvery        = 7 * 24 * time.Hour // автоматическая перепроверка
	mailDNSTimeout       = 3 * time.Second
	mailDomainsMax       = 3 // сколько доменов клиента проверять за раз
	mailDKIMSelectorsMax = 8 // типовых селекторов на домен
)

// mailDKIMSelectors: типовые селекторы DKIM (как у основных почтовых систем).
var mailDKIMSelectors = []string{"google", "default", "selector1", "selector2", "mail", "k1", "s1", "dkim"}

// mailDNSBL: зоны чёрных списков IP; ответ 127.0.0.x означает «в списке»
// (расшифровка — dnsblAnswer).
var mailDNSBL = []struct{ Zone, Name string }{
	{"zen.spamhaus.org", "Spamhaus"},
	{"b.barracudacentral.org", "Barracuda"},
	{"bl.spamcop.net", "SpamCop"},
	{"psbl.surriel.com", "PSBL"},
}

// mailDBLZone: Spamhaus DBL — чёрный список доменов.
const mailDBLZone = "dbl.spamhaus.org"

// mailMXIPsMax: сколько адресов собственных почтовых серверов клиента проверять.
const mailMXIPsMax = 3

// MailScanResult — результат проверки почты клиента.
type MailScanResult struct {
	At         time.Time    `json:"at"`
	Source     string       `json:"source"` // manual, auto
	DurationMs int64        `json:"durationMs"`
	IP         string       `json:"ip,omitempty"`      // внешний IP офиса, для DNSBL
	Domains    []MailDomain `json:"domains,omitempty"` // до mailDomainsMax из Client.Domains
	DNSBL      []MailDNSBL  `json:"dnsbl,omitempty"`   // списки, где IP найден
	Errors     []string     `json:"errors,omitempty"`  // сетевые ошибки (DNS недоступен…)
	Problems   int          `json:"problems"`          // сколько проблем (для бейджа)
	// 1.0.284: собственные почтовые серверы клиента (IP из MX в доменах
	// клиента), обратные записи и письма о выводе из чёрных списков.
	MXIPs  []string          `json:"mxIps,omitempty"`
	PTR    map[string]string `json:"ptr,omitempty"`    // IP → имя по обратной записи
	NoPTR  []string          `json:"noPtr,omitempty"`  // почтовые серверы без PTR (проблема)
	Delist []MailDelist      `json:"delist,omitempty"` // отправленные письма о выводе (переносятся между проверками)
}

// MailDomain — состояние почтовых записей одного домена.
type MailDomain struct {
	Domain string    `json:"domain"`
	MX     []string  `json:"mx,omitempty"`
	SPF    MailCheck `json:"spf"`
	DKIM   MailCheck `json:"dkim"`
	DMARC  MailCheck `json:"dmarc"`
}

// MailCheck — одна проверка (SPF/DKIM/DMARC): ok — настроено нормально;
// note — человеческое пояснение; bad — есть проблема.
type MailCheck struct {
	Found    bool   `json:"found"`
	OK       bool   `json:"ok"`
	Bad      bool   `json:"bad,omitempty"` // тревожная настройка (+all, p=none)
	Note     string `json:"note"`
	Record   string `json:"record,omitempty"`
	Selector string `json:"selector,omitempty"`
}

// mailDNS overrides for tests.
var (
	mailTXT = func(ctx context.Context, domain string) ([]string, error) {
		return net.DefaultResolver.LookupTXT(ctx, domain)
	}
	mailMX = func(ctx context.Context, domain string) ([]*net.MX, error) {
		return net.DefaultResolver.LookupMX(ctx, domain)
	}
	mailAddr = func(ctx context.Context, host string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, host)
	}
)

func mailCtx(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, mailDNSTimeout)
}

// mailDomainList: до mailDomainsMax доменов из Client.Domains.
func mailDomainList(c *Client) []string {
	var out []string
	for _, d := range splitList(c.Domains) {
		d = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(d)), ".")
		if d == "" || strings.ContainsAny(d, " /\\") {
			continue
		}
		out = append(out, d)
		if len(out) >= mailDomainsMax {
			break
		}
	}
	return out
}

// checkSPF: TXT у апекса; ok — ровно одна v=spf1 с мягкой/жёсткой политикой.
func checkSPF(ctx context.Context, domain string) MailCheck {
	mc := MailCheck{}
	txts, err := mailTXT(ctx, domain)
	if err != nil && !isDNSNotFound(err) {
		mc.Note = "нет ответа DNS: " + mailErrText(err)
		mc.Bad = true
		return mc
	}
	var spf []string
	for _, t := range txts {
		t = strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			spf = append(spf, t)
		}
	}
	switch {
	case len(spf) == 0:
		mc.Note = "SPF не найден — подделать письма от вашего домена просто"
		mc.Bad = true
		return mc
	case len(spf) > 1:
		mc.Found, mc.Bad = true, true
		mc.Note = fmt.Sprintf("несколько SPF-записей (%d) — получатели не знают, какой верить; оставьте одну", len(spf))
		mc.Record = strings.Join(spf, " | ")
		return mc
	}
	mc.Found, mc.Record = true, spf[0]
	rest := strings.ToLower(spf[0])
	switch {
	case strings.Contains(rest, "+all"):
		mc.Bad = true
		mc.Note = "+all — разрешает отправку ВСЕМ: SPF не защищает. Замените на -all"
	case strings.Contains(rest, "-all"):
		mc.OK = true
		mc.Note = "жёсткая политика (-all) — чужие письма отклоняются"
	case strings.Contains(rest, "~all"):
		mc.OK = true
		mc.Note = "мягкая политика (~all) — чужие письма попадают в спам"
	case strings.Contains(rest, "?all"):
		mc.Note = "?all — нейтральная политика: SPF ничего не проверяет; поставьте -all"
	default:
		mc.Note = "механизм «all» не задан: поставьте -all в конце записи"
	}
	return mc
}

// checkDMARC: TXT у _dmarc.домен; p=none — слабая, quarantine/reject — ок.
func checkDMARC(ctx context.Context, domain string) MailCheck {
	mc := MailCheck{}
	txts, err := mailTXT(ctx, "_dmarc."+domain)
	if err != nil && !isDNSNotFound(err) {
		mc.Note = "нет ответа DNS: " + mailErrText(err)
		mc.Bad = true
		return mc
	}
	var rec string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			rec = strings.TrimSpace(t)
			break
		}
	}
	if rec == "" {
		mc.Note = "DMARC не найден — получатели не знают, что делать с подделками"
		mc.Bad = true
		return mc
	}
	mc.Found, mc.Record = true, rec
	low := strings.ToLower(rec)
	switch {
	case strings.Contains(low, "p=reject"):
		mc.OK = true
		mc.Note = "p=reject — подделки отклоняются"
	case strings.Contains(low, "p=quarantine"):
		mc.OK = true
		mc.Note = "p=quarantine — подделки попадают в спам"
	case strings.Contains(low, "p=none"):
		mc.Bad = true
		mc.Note = "p=none — DMARC только наблюдает; когда отчёты настроятся, поставьте p=quarantine"
	default:
		mc.Note = "политика не задана: добавьте p=quarantine"
	}
	return mc
}

// checkDKIM: TXT у <селектор>._domainkey.домен по типовым селекторам. ДКІМ,
// найденный по любому типовом селектору, считается настроенным (ok=true);
// найденный, но без записи — «не найден из типовых селекторов» (bad=false —
// не тревога: селектор может быть своим).
func checkDKIM(ctx context.Context, domain string) MailCheck {
	mc := MailCheck{}
	var lastErr error
	for _, sel := range mailDKIMSelectors[:mailDKIMSelectorsMax] {
		txts, err := mailTXT(ctx, sel+"._domainkey."+domain)
		if err != nil {
			if !isDNSNotFound(err) {
				lastErr = err
			}
			continue
		}
		for _, t := range txts {
			low := strings.ToLower(t)
			if strings.Contains(low, "v=dkim1") || strings.Contains(low, "p=") {
				mc.Found, mc.OK, mc.Selector = true, true, sel
				mc.Note = "DKIM найден (селектор «" + sel + "»)"
				mc.Record = t
				return mc
			}
		}
	}
	if lastErr != nil {
		mc.Note = "нет ответа DNS: " + mailErrText(lastErr)
		mc.Bad = true
		return mc
	}
	mc.Note = "не найден из типовых селекторов (" + strings.Join(mailDKIMSelectors, ", ") + ") — если селектор свой, DKIM может быть настроен"
	return mc
}

// checkMX: адреса доставки почты домена.
func checkMX(ctx context.Context, domain string, mc *MailDomain) {
	mxs, err := mailMX(ctx, domain)
	if err == nil {
		sort.Slice(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
		for _, m := range mxs {
			mc.MX = append(mc.MX, fmt.Sprintf("%d %s", m.Pref, strings.TrimSuffix(m.Host, ".")))
		}
	}
}

// dnsblAnswer разбирает ответ DNSBL. listed — адрес в списке; list —
// подсписок Spamhaus (SBL, CSS, XBL, PBL, DROP, DBL); errText — служебный
// ответ (отказ, лимит): это НЕ листинг, а недостоверная проверка.
//
// Коды Spamhaus: 127.0.0.2 SBL, .3 CSS, .4–.7 XBL, .9 DROP, .10–.11 PBL;
// DBL — 127.0.1.2–.99 (домен спамеров, фишинг, вредонос), 127.0.1.102–.199
// (взломанный честный домен), 127.0.1.255 — запрос IP в DBL;
// 127.255.255.252 — опечатка в зоне, .254 — запрос через публичный
// DNS-сервер, .255 — превышен лимит запросов.
func dnsblAnswer(zone, answer string) (list string, listed bool, errText string) {
	ip := net.ParseIP(strings.TrimSpace(answer)).To4()
	if ip == nil || ip[0] != 127 {
		return "", false, "" // не 127.x — не ответ DNSBL (перехват DNS провайдером)
	}
	if ip[1] == 255 && ip[2] == 255 {
		switch ip[3] {
		case 254:
			return "", false, "запрос отклонён: DNS-сервер компьютера с Zentrix CSL — публичный (8.8.8.8, 1.1.1.1…), Spamhaus такие не обслуживает. Укажите DNS провайдера или свой"
		case 255:
			return "", false, "превышен лимит бесплатных запросов"
		case 252:
			return "", false, "неверное имя зоны"
		}
		return "", false, "служебный ответ " + ip.String()
	}
	if ip[1] != 0 {
		return "", false, "неизвестный ответ " + ip.String()
	}
	switch zone {
	case "zen.spamhaus.org":
		if ip[2] == 0 {
			switch {
			case ip[3] == 2:
				return "SBL", true, ""
			case ip[3] == 3:
				return "CSS", true, ""
			case ip[3] >= 4 && ip[3] <= 7:
				return "XBL", true, ""
			case ip[3] == 9:
				return "DROP", true, ""
			case ip[3] == 10 || ip[3] == 11:
				return "PBL", true, ""
			}
		}
		return "", false, "неизвестный ответ " + ip.String()
	case mailDBLZone:
		if ip[2] == 1 {
			switch {
			case ip[3] == 255:
				return "", false, "DBL не принимает запросы IP-адресов"
			case ip[3] >= 2 && ip[3] <= 99:
				return "DBL", true, ""
			case ip[3] >= 102 && ip[3] <= 199:
				return "DBL", true, ""
			}
		}
		return "", false, "неизвестный ответ " + ip.String()
	}
	if ip[2] == 0 && ip[3] >= 2 && ip[3] < 255 {
		return "", true, ""
	}
	return "", false, "неизвестный ответ " + ip.String()
}

// dnsblQuery: одна зона; hit != nil — адрес (домен) в списке.
func dnsblQuery(ctx context.Context, name, zone, label, target, kind string) (hit *MailDNSBL, errs []string) {
	mctx, cancel := mailCtx(ctx)
	addrs, err := mailAddr(mctx, name+"."+zone)
	cancel()
	if err != nil {
		return nil, nil // NXDOMAIN — нет в списке; таймаут — как раньше, без тревоги
	}
	var lists, codes []string
	listed := false
	for _, a := range addrs {
		list, ok, e := dnsblAnswer(zone, a)
		if e != "" {
			errs = append(errs, label+" ("+target+"): "+e)
			continue
		}
		if !ok {
			continue
		}
		listed = true
		codes = append(codes, strings.TrimSpace(a))
		if list != "" && !containsStr(lists, list) {
			lists = append(lists, list)
		}
	}
	if !listed {
		return nil, errs
	}
	sort.Strings(codes)
	h := &MailDNSBL{Zone: zone, Name: label, Listed: true, Target: target, Kind: kind,
		Code: strings.Join(codes, ", "), List: strings.Join(lists, ", ")}
	// PBL офиса — «адрес абонентского диапазона»: проблема, только если почта
	// уходит прямо с него (тогда он же — MX-сервер клиента, kind=mx)
	h.Soft = kind == "office" && h.List == "PBL"
	return h, errs
}

// checkDNSBL: A-запись <rev-ip>.<зона> по всем спискам mailDNSBL. kind —
// office (внешний IP офиса) или mx (собственный почтовый сервер клиента).
func checkDNSBL(ctx context.Context, ip, kind string) (out []MailDNSBL, errs []string) {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return nil, nil
	}
	rev := fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
	for _, zone := range mailDNSBL {
		h, e := dnsblQuery(ctx, rev, zone.Zone, zone.Name, v4.String(), kind)
		errs = append(errs, e...)
		if h != nil {
			out = append(out, *h)
		}
	}
	return out, errs
}

// checkDBL: домен клиента в Spamhaus DBL.
func checkDBL(ctx context.Context, domain string) (*MailDNSBL, []string) {
	return dnsblQuery(ctx, domain, mailDBLZone, "Spamhaus", domain, "domain")
}

// mailServerIPs: публичные IPv4 собственных почтовых серверов клиента — MX,
// чьё имя лежит в одном из доменов клиента (mail.romashka.by). MX чужих
// почтовых служб (Яндекс, Google, Microsoft) не проверяются: их адреса —
// общие, удалить их из списка клиент не может.
func mailServerIPs(ctx context.Context, doms []MailDomain, office string) []string {
	var out []string
	for _, d := range doms {
		for _, mx := range d.MX {
			f := strings.Fields(mx)
			if len(f) == 0 {
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(f[len(f)-1], "."))
			own := false
			for _, dd := range doms {
				if host == dd.Domain || strings.HasSuffix(host, "."+dd.Domain) {
					own = true
				}
			}
			if !own {
				continue
			}
			mctx, cancel := mailCtx(ctx)
			addrs, err := mailAddr(mctx, host)
			cancel()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				c := canonIP(a)
				if c == "" || net.ParseIP(c).To4() == nil || c == office || containsStr(out, c) {
					continue
				}
				out = append(out, c)
				if len(out) >= mailMXIPsMax {
					return out
				}
			}
		}
	}
	return out
}

// MailDNSBL — адрес или домен в чёрном списке.
type MailDNSBL struct {
	Zone   string `json:"zone"`
	Name   string `json:"name"`
	Listed bool   `json:"listed"`
	Target string `json:"target,omitempty"` // IP или домен (пусто в данных до 1.0.284 — IP офиса)
	Kind   string `json:"kind,omitempty"`   // office, mx, domain
	Code   string `json:"code,omitempty"`   // ответ DNSBL: 127.0.0.3
	List   string `json:"list,omitempty"`   // подсписок Spamhaus: SBL, CSS, XBL, PBL, DROP, DBL
	Soft   bool   `json:"soft,omitempty"`   // PBL у IP офиса — справочно, не тревога
}

// target: IP или домен листинга (для данных до 1.0.284 — IP офиса).
func (b MailDNSBL) target(res *MailScanResult) string {
	if b.Target != "" {
		return b.Target
	}
	return res.IP
}

func (b MailDNSBL) title() string {
	if b.List != "" {
		return b.Name + " " + b.List
	}
	return b.Name
}

// dnsblProblem — строка тревоги о листинге.
func dnsblProblem(res *MailScanResult, b MailDNSBL) string {
	t := b.target(res)
	switch b.Kind {
	case "domain":
		return fmt.Sprintf("домен %s в чёрном списке %s — письма со ссылками на него попадают в спам", t, b.title())
	case "mx":
		return fmt.Sprintf("почтовый сервер %s в чёрном списке %s — его письма попадают в спам или не доходят", t, b.title())
	}
	return fmt.Sprintf("IP %s в чёрном списке %s — письма с этого адреса не доходят", t, b.title())
}

// mailPTR: обратная запись (подменяется в тестах).
var mailPTR = func(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}

func isDNSNotFound(err error) bool {
	if de, ok := err.(*net.DNSError); ok && de.IsNotFound {
		return true
	}
	return false
}

func mailErrText(err error) string {
	if de, ok := err.(*net.DNSError); ok && de.Timeout() {
		return "DNS не отвечает (таймаут)"
	}
	return trimRunes(err.Error(), 120)
}

// scanMail проверяет почтовые DNS клиента. Сеть (до ~10 с на домен) —
// вызывать из goroutine/worker, не под a.mu.
func scanMail(c *Client, source string) *MailScanResult {
	started := time.Now()
	ctx := context.Background()
	res := &MailScanResult{At: time.Now(), Source: source}
	if ip, ok := extTargetClean(c.ExternalIP); ok {
		if v4 := net.ParseIP(ip).To4(); v4 != nil {
			res.IP = v4.String()
		}
	}
	for _, domain := range mailDomainList(c) {
		mc := MailDomain{Domain: domain}
		mctx, cancel := mailCtx(ctx)
		mc.SPF = checkSPF(mctx, domain)
		cancel()
		mctx, cancel = mailCtx(ctx)
		mc.DMARC = checkDMARC(mctx, domain)
		cancel()
		mctx, cancel = mailCtx(ctx)
		mc.DKIM = checkDKIM(mctx, domain)
		cancel()
		mctx, cancel = mailCtx(ctx)
		checkMX(mctx, domain, &mc)
		cancel()
		for _, chk := range []*MailCheck{&mc.SPF, &mc.DMARC, &mc.DKIM} {
			if chk.Bad {
				res.Problems++
			}
		}
		res.Domains = append(res.Domains, mc)
	}
	if res.IP != "" {
		hits, errs := checkDNSBL(ctx, res.IP, "office")
		res.DNSBL = append(res.DNSBL, hits...)
		res.Errors = append(res.Errors, errs...)
	}
	res.MXIPs = mailServerIPs(ctx, res.Domains, res.IP)
	for _, ip := range res.MXIPs {
		hits, errs := checkDNSBL(ctx, ip, "mx")
		res.DNSBL = append(res.DNSBL, hits...)
		res.Errors = append(res.Errors, errs...)
	}
	for _, d := range res.Domains {
		h, errs := checkDBL(ctx, d.Domain)
		res.Errors = append(res.Errors, errs...)
		if h != nil {
			res.DNSBL = append(res.DNSBL, *h)
		}
	}
	// обратные записи: у почтового сервера без PTR письма уходят в спам
	for i, ip := range append([]string{res.IP}, res.MXIPs...) {
		if ip == "" {
			continue
		}
		mctx, cancel := mailCtx(ctx)
		names, err := mailPTR(mctx, ip)
		cancel()
		if err == nil && len(names) > 0 {
			if res.PTR == nil {
				res.PTR = map[string]string{}
			}
			res.PTR[ip] = strings.TrimSuffix(names[0], ".")
		} else if i > 0 && (err == nil || isDNSNotFound(err)) {
			res.NoPTR = append(res.NoPTR, ip)
		}
	}
	for _, b := range res.DNSBL {
		if !b.Soft {
			res.Problems++
		}
	}
	res.Problems += len(res.NoPTR)
	res.DurationMs = time.Since(started).Milliseconds()
	res.Errors = uniqStrings(res.Errors)
	if len(mailDomainList(c)) == 0 && res.IP == "" {
		res.Problems = 0
	}
	return res
}

// applyMailScanLocked сохраняет результат, пишет в журнал и поднимает/закрывает
// тревогу «почта» (как «Внешние порты»). Возвращает листинги, которых не
// было в прошлой проверке, — на них автоматически пишется письмо о выводе
// (delistAuto, вне a.mu).
func (a *App) applyMailScanLocked(c *Client, res *MailScanResult) (fresh []MailDNSBL) {
	if a.mailScans == nil {
		a.mailScans = map[string]*MailScanResult{}
	}
	prev := a.mailScans[c.ID]
	seen := map[string]bool{}
	if prev != nil {
		for _, b := range prev.DNSBL {
			seen[b.Name+"|"+b.target(prev)+"|"+b.List] = true
		}
		// история писем о выводе — за 90 дней
		for _, d := range prev.Delist {
			if time.Since(d.At) < 90*24*time.Hour {
				res.Delist = append(res.Delist, d)
			}
		}
	}
	for _, b := range res.DNSBL {
		if !b.Soft && !seen[b.Name+"|"+b.target(res)+"|"+b.List] {
			fresh = append(fresh, b)
		}
	}
	a.mailScans[c.ID] = res

	var probs []string
	for _, d := range res.Domains {
		if d.SPF.Bad {
			probs = append(probs, d.Domain+": "+d.SPF.Note)
		}
		if d.DMARC.Bad {
			probs = append(probs, d.Domain+": "+d.DMARC.Note)
		}
		if d.DKIM.Bad {
			probs = append(probs, d.Domain+": DKIM "+d.DKIM.Note)
		}
	}
	listed := false
	for _, b := range res.DNSBL {
		if b.Soft {
			continue
		}
		probs = append(probs, dnsblProblem(res, b))
		listed = true
	}
	for _, ip := range res.NoPTR {
		probs = append(probs, "почтовый сервер "+ip+": нет обратной записи DNS (PTR) — его письма уходят в спам; PTR настраивает провайдер, которому принадлежит адрес")
	}

	verb := "Автопроверка почты"
	if res.Source == "manual" {
		verb = "Проверка почты"
	}
	if len(probs) > 0 {
		a.logLocked("warning", c.ID, verb+": "+c.Name, strings.Join(probs, "; "))
	} else if res.Source == "manual" || len(res.Domains) > 0 {
		a.logLocked("info", c.ID, verb+": "+c.Name,
			"Проблем не найдено: SPF, DMARC и DKIM настроены"+dnsblCleanNote(res)+".")
	}
	if len(res.Errors) > 0 {
		a.logLocked("warning", c.ID, verb+": "+c.Name+" — проверка чёрных списков недостоверна", strings.Join(res.Errors, "; "))
	}

	key := "mail:" + c.ID
	if len(probs) > 0 {
		if c.IsPaused(time.Now()) {
			return // обслуживание: как «Внешние порты», не поднимаем
		}
		hint := " Проверьте DNS у держателя домена."
		if listed {
			hint = " Письмо о выводе из чёрного списка подготовлено: карточка клиента → «Почта и репутация» → «✉ Письмо о выводе»." + hint
		}
		a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, Severity: "warning",
			Title:   c.Name + ": настройки почты",
			Message: strings.Join(probs, "; ") + "." + hint})
	} else {
		a.resolveLocked(key, c.Name+": настройки почты в порядке", false)
	}
	return fresh
}

func dnsblCleanNote(res *MailScanResult) string {
	if res.IP != "" || len(res.MXIPs) > 0 {
		ips := append([]string{}, res.MXIPs...)
		if res.IP != "" {
			ips = append([]string{res.IP}, ips...)
		}
		return "; IP " + strings.Join(ips, ", ") + " не в чёрных списках"
	}
	return ""
}

// mailCheck: раз в час берёт клиента с самым старым результатом (или без
// него) и проверяет заново — механика «Внешних портов».
func (a *App) mailCheck(now time.Time) {
	a.mu.Lock()
	if now.Sub(a.mailTick) < time.Hour {
		a.mu.Unlock()
		return
	}
	a.mailTick = now
	var pick *Client
	var oldest time.Time
	for _, c := range a.data.Clients {
		if c.IsPaused(now) || (len(mailDomainList(c)) == 0 && strings.TrimSpace(c.ExternalIP) == "") {
			continue
		}
		at := time.Time{}
		if res := a.mailScans[c.ID]; res != nil {
			at = res.At
			if now.Sub(at) < mailScanEvery {
				continue
			}
		}
		if pick == nil || at.Before(oldest) {
			pick, oldest = c, at
		}
	}
	if pick == nil {
		a.mu.Unlock()
		return
	}
	clientID := pick.ID
	a.mu.Unlock()

	res := scanMail(pick, "auto")
	var fresh []MailDNSBL
	a.mu.Lock()
	if c := a.findClient(clientID); c != nil {
		fresh = a.applyMailScanLocked(c, res)
	}
	a.mu.Unlock()
	a.requestSave()
	if len(fresh) > 0 {
		go a.delistAuto(clientID, fresh)
	}
}

// apiMailScan: GET /api/mailscan?client=ID — последний результат (или null);
// POST /api/mailscan {id} — проверить сейчас (синхронно, DNS до ~15 с).
func (a *App) apiMailScan(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		a.mu.RLock()
		var res *MailScanResult
		if c := a.findClient(r.URL.Query().Get("client")); c != nil {
			res = a.mailScans[c.ID]
		}
		a.mu.RUnlock()
		if res == nil {
			writeJSON(w, map[string]interface{}{"scan": nil})
			return
		}
		writeJSON(w, map[string]interface{}{"scan": res})
	case "POST":
		var req struct {
			ID string `json:"id"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, "неверные данные: "+err.Error())
			return
		}
		a.mu.RLock()
		c := a.findClient(req.ID)
		hasData := c != nil && (len(mailDomainList(c)) > 0 || strings.TrimSpace(c.ExternalIP) != "")
		a.mu.RUnlock()
		if c == nil {
			writeErr(w, 404, "клиент не найден")
			return
		}
		if !hasData {
			writeErr(w, 400, "нечего проверять: укажите домены («Редактировать» → «Домены (почта, сайт)») и внешний IP офиса")
			return
		}
		res := scanMail(c, "manual")
		var fresh []MailDNSBL
		a.mu.Lock()
		if c := a.findClient(req.ID); c != nil {
			fresh = a.applyMailScanLocked(c, res)
		}
		a.mu.Unlock()
		a.requestSave()
		if len(fresh) > 0 {
			go a.delistAuto(req.ID, fresh)
		}
		writeJSON(w, res)
	default:
		writeErr(w, 405, "method not allowed")
	}
}
