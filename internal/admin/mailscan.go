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
//   - DNSBL: внешний IP офиса в чёрных списках (Barracuda, Spamcop, SORBS,
//     Spamhaus zen) — если IP в списке, письма клиентов не доходят.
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

// mailDNSBL: зоны чёрных списков; ответ 127.0.0.x означает «в списке».
var mailDNSBL = []struct{ Zone, Name string }{
	{"b.barracudacentral.org", "Barracuda"},
	{"bl.spamcop.net", "SpamCop"},
	{"dnsbl.sorbs.net", "SORBS"},
	{"zen.spamhaus.org", "Spamhaus"},
}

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

// checkDNSBL: A-запись <rev-ip>.<зона>; 127.0.0.x — IP в списке.
func checkDNSBL(ctx context.Context, ip string) []MailDNSBL {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return nil
	}
	rev := fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
	var out []MailDNSBL
	for _, zone := range mailDNSBL {
		mctx, cancel := mailCtx(ctx)
		addrs, err := mailAddr(mctx, rev+"."+zone.Zone)
		cancel()
		if err != nil {
			continue
		}
		listed := false
		for _, a := range addrs {
			if a4 := net.ParseIP(a).To4(); a4 != nil && a4[0] == 127 {
				listed = true
			}
		}
		if listed {
			out = append(out, MailDNSBL{Zone: zone.Zone, Name: zone.Name, Listed: true})
		}
	}
	return out
}

type MailDNSBL struct {
	Zone   string `json:"zone"`
	Name   string `json:"name"`
	Listed bool   `json:"listed"`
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
		mctx, cancel := mailCtx(ctx)
		res.DNSBL = checkDNSBL(mctx, res.IP)
		cancel()
		res.Problems += len(res.DNSBL)
	}
	res.DurationMs = time.Since(started).Milliseconds()
	if len(mailDomainList(c)) == 0 && res.IP == "" {
		res.Problems = 0
	}
	return res
}

// applyMailScanLocked сохраняет результат, пишет в журнал и поднимает/закрывает
// тревогу «почта» (как «Внешние порты»).
func (a *App) applyMailScanLocked(c *Client, res *MailScanResult) {
	if a.mailScans == nil {
		a.mailScans = map[string]*MailScanResult{}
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
	for _, b := range res.DNSBL {
		probs = append(probs, fmt.Sprintf("IP %s в чёрном списке %s — письма с этого адреса не доходят", res.IP, b.Name))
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

	key := "mail:" + c.ID
	if len(probs) > 0 {
		if c.IsPaused(time.Now()) {
			return // обслуживание: как «Внешние порты», не поднимаем
		}
		a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, Severity: "warning",
			Title:   c.Name + ": настройки почты",
			Message: strings.Join(probs, "; ") + " Проверьте DNS у держателя домена."})
	} else {
		a.resolveLocked(key, c.Name+": настройки почты в порядке", false)
	}
}

func dnsblCleanNote(res *MailScanResult) string {
	if res.IP != "" {
		return "; IP " + res.IP + " не в чёрных списках"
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
	a.mu.Lock()
	if c := a.findClient(clientID); c != nil {
		a.applyMailScanLocked(c, res)
	}
	a.mu.Unlock()
	a.requestSave()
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
		a.mu.Lock()
		if c := a.findClient(req.ID); c != nil {
			a.applyMailScanLocked(c, res)
		}
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, res)
	default:
		writeErr(w, 405, "method not allowed")
	}
}
