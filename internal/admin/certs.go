package admin

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// ExpiryStatus is the state of a TLS certificate or a domain registration.
type ExpiryStatus struct {
	Kind      string    `json:"kind"` // cert, domain
	ClientID  string    `json:"clientId"`
	Target    string    `json:"target"`
	Expires   time.Time `json:"expires,omitempty"`
	DaysLeft  int       `json:"daysLeft"`
	Subject   string    `json:"subject,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	Registrar string    `json:"registrar,omitempty"`
	Source    string    `json:"source,omitempty"` // rdap, whois
	Warning   string    `json:"warning,omitempty"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checkedAt"`
}

func splitList(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\t' || r == '\r' }) {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(strings.TrimPrefix(p, "https://"), "http://")
		p = strings.TrimSuffix(p, "/")
		if i := strings.IndexByte(p, '/'); i >= 0 {
			p = p[:i]
		}
		if p != "" && !seen[strings.ToLower(p)] {
			seen[strings.ToLower(p)] = true
			out = append(out, p)
		}
	}
	return out
}

// checkCert connects to host[:port] and reads the server certificate.
func checkCert(ctx context.Context, target string) ExpiryStatus {
	st := ExpiryStatus{Kind: "cert", Target: target, CheckedAt: time.Now()}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, "443"
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		st.Error = "нет соединения: " + shortNetErr(err)
		return st
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	sni := host
	if net.ParseIP(host) != nil {
		sni = ""
	}
	tc := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		st.Error = "TLS: " + err.Error()
		return st
	}
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		st.Error = "сервер не прислал сертификат"
		return st
	}
	leaf := cs.PeerCertificates[0]
	st.Expires = leaf.NotAfter
	st.DaysLeft = daysLeft(leaf.NotAfter, time.Now())
	st.Subject = leaf.Subject.CommonName
	if st.Subject == "" && len(leaf.DNSNames) > 0 {
		st.Subject = leaf.DNSNames[0]
	}
	st.Issuer = leaf.Issuer.CommonName
	if len(leaf.Issuer.Organization) > 0 {
		st.Issuer = strings.TrimSpace(leaf.Issuer.Organization[0] + " " + leaf.Issuer.CommonName)
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{Intermediates: inter, DNSName: sni}
	if _, err := leaf.Verify(opts); err != nil {
		var hn x509.HostnameError
		switch {
		case errors.As(err, &hn):
			st.Warning = "сертификат выдан на другое имя (" + strings.Join(leaf.DNSNames, ", ") + ")"
		case leaf.Issuer.String() == leaf.Subject.String():
			st.Warning = "самоподписанный сертификат"
		default:
			st.Warning = "цепочка не проверена: " + err.Error()
		}
	}
	return st
}

func daysLeft(t, now time.Time) int {
	d := t.Sub(now)
	if d < 0 {
		return -int((-d).Hours()/24) - 1
	}
	return int(d.Hours() / 24)
}

func shortNetErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 {
		s = s[i+2:]
	}
	return s
}

// ---------------------------------------------------------------- domains

var rdapBase = "https://rdap.org/domain/"

// checkDomain finds the registration expiry date via RDAP, falling back to
// WHOIS (needed for .by and other ccTLDs without RDAP).
func checkDomain(ctx context.Context, domain string) ExpiryStatus {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	st := ExpiryStatus{Kind: "domain", Target: domain, CheckedAt: time.Now()}
	exp, reg, rerr := rdapExpiry(ctx, domain)
	if rerr == nil && !exp.IsZero() {
		st.Expires, st.Registrar, st.Source = exp, reg, "rdap"
	} else {
		exp, reg, werr := whoisExpiry(ctx, domain)
		if werr != nil {
			st.Error = werr.Error()
			if rerr != nil {
				st.Error = "RDAP: " + rerr.Error() + "; WHOIS: " + werr.Error()
			}
			return st
		}
		st.Expires, st.Registrar, st.Source = exp, reg, "whois"
	}
	st.DaysLeft = daysLeft(st.Expires, time.Now())
	return st
}

func rdapExpiry(ctx context.Context, domain string) (time.Time, string, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", rdapBase+domain, nil)
	req.Header.Set("Accept", "application/rdap+json")
	cl := &http.Client{Timeout: 20 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return time.Time{}, "", errors.New(shortNetErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return time.Time{}, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return parseRDAP(b)
}

func parseRDAP(b []byte) (time.Time, string, error) {
	var r struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles      []string        `json:"roles"`
			VCardArray json.RawMessage `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return time.Time{}, "", err
	}
	var exp time.Time
	for _, e := range r.Events {
		if strings.EqualFold(e.Action, "expiration") {
			exp, _ = time.Parse(time.RFC3339, e.Date)
		}
	}
	reg := ""
	for _, e := range r.Entities {
		for _, role := range e.Roles {
			if role == "registrar" {
				reg = vcardFN(e.VCardArray)
			}
		}
	}
	if exp.IsZero() {
		return exp, reg, errors.New("в ответе нет даты окончания")
	}
	return exp, reg, nil
}

// vcardFN extracts the "fn" property of a jCard.
func vcardFN(raw json.RawMessage) string {
	var v []interface{}
	if json.Unmarshal(raw, &v) != nil || len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]interface{})
	for _, p := range props {
		arr, _ := p.([]interface{})
		if len(arr) >= 4 {
			if name, _ := arr[0].(string); name == "fn" {
				s, _ := arr[3].(string)
				return s
			}
		}
	}
	return ""
}

// certIsLocal: имя указывает на локальный сервер — одиночное имя без точки
// (Server-1C), внутренний домен (*.local, *.lan, *.intra, *.internal, *.corp,
// *.home, *.localdomain) или приватный IP. Такие сертификаты просрочены
// сплошь и рядом и не влияют на пользователей — их можно не отслеживать
// (Настройки → «Не отслеживать SSL-сертификаты локальных серверов»).
func certIsLocal(target string) bool {
	host := strings.ToLower(strings.TrimSpace(target))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	if isPrivateHost(host) {
		return true
	}
	if !strings.Contains(host, ".") {
		return true
	}
	switch labels := strings.Split(host, "."); labels[len(labels)-1] {
	case "local", "lan", "intra", "internal", "corp", "home", "localdomain":
		return true
	}
	return false
}

// certCN extracts the common name of a distinguished name
// («CN=vpn.office.by, OU=…» → «vpn.office.by»); without CN — the whole DN.
func certCN(dn string) string {
	for _, p := range strings.Split(dn, ",") {
		p = strings.TrimSpace(p)
		if len(p) > 3 && strings.EqualFold(p[:3], "CN=") {
			return strings.TrimSpace(p[3:])
		}
	}
	return strings.TrimSpace(dn)
}

// whois servers for popular zones (avoids an extra query to IANA).
var whoisServers = map[string]string{
	"by": "whois.cctld.by", "бел": "whois.cctld.by", "xn--90ais": "whois.cctld.by",
	"ru": "whois.tcinet.ru", "su": "whois.tcinet.ru", "рф": "whois.tcinet.ru", "xn--p1ai": "whois.tcinet.ru",
	"com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
	"org": "whois.pir.org", "kz": "whois.nic.kz", "ua": "whois.ua", "eu": "whois.eu",
}

func whoisQuery(ctx context.Context, server, q string) (string, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "43"))
	if err != nil {
		return "", errors.New(shortNetErr(err))
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(conn, q+"\r\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if len(b) == 0 && err != nil {
		return "", err
	}
	return string(b), nil
}

func whoisExpiry(ctx context.Context, domain string) (time.Time, string, error) {
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	server := whoisServers[tld]
	if server == "" {
		txt, err := whoisQuery(ctx, "whois.iana.org", tld)
		if err != nil {
			return time.Time{}, "", err
		}
		sc := bufio.NewScanner(strings.NewReader(txt))
		for sc.Scan() {
			l := sc.Text()
			if strings.HasPrefix(strings.ToLower(l), "whois:") {
				server = strings.TrimSpace(l[6:])
			}
		}
		if server == "" {
			return time.Time{}, "", errors.New("для зоны ." + tld + " нет WHOIS-сервера")
		}
	}
	txt, err := whoisQuery(ctx, server, domain)
	if err != nil {
		return time.Time{}, "", err
	}
	// thin registries (.com/.net) refer to the registrar's server
	if exp, reg, err := parseWhois(txt); err == nil {
		return exp, reg, nil
	}
	if m := regexp.MustCompile(`(?im)^\s*Registrar WHOIS Server:\s*(\S+)`).FindStringSubmatch(txt); m != nil {
		if txt2, err := whoisQuery(ctx, m[1], domain); err == nil {
			return parseWhois(txt2)
		}
	}
	return parseWhois(txt)
}

var (
	whoisExpRe = regexp.MustCompile(`(?im)^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|Expiration Time|paid-till|expires|Expires On|Valid Until|free-date)\s*:\s*(.+?)\s*$`)
	whoisRegRe = regexp.MustCompile(`(?im)^\s*(?:Registrar|registrar)\s*:\s*(.+?)\s*$`)
)

var whoisLayouts = []string{
	time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02T15:04:05.0Z", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02",
	"2006.01.02", "02.01.2006", "02-Jan-2006", "2006-Jan-02", "January 2 2006", "2006/01/02", "02/01/2006",
	"Mon Jan 2 15:04:05 MST 2006", "2006-01-02 15:04:05 MST", "2006-01-02 15:04:05Z07:00",
}

func parseWhoisDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, l := range whoisLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
		if len(s) > len(l) {
			if t, err := time.Parse(l, s[:len(l)]); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func parseWhois(txt string) (time.Time, string, error) {
	var best time.Time
	for _, m := range whoisExpRe.FindAllStringSubmatch(txt, -1) {
		if t, ok := parseWhoisDate(m[1]); ok && (best.IsZero() || t.Before(best)) {
			best = t
		}
	}
	reg := ""
	if m := whoisRegRe.FindStringSubmatch(txt); m != nil {
		reg = m[1]
	}
	if best.IsZero() {
		low := strings.ToLower(txt)
		if strings.Contains(low, "no match") || strings.Contains(low, "not found") || strings.Contains(low, "no entries") || strings.Contains(low, "object does not exist") {
			return best, reg, errors.New("домен не найден в WHOIS")
		}
		return best, reg, errors.New("в ответе WHOIS нет даты окончания")
	}
	return best, reg, nil
}

// ---------------------------------------------------------------- loop

// certStages returns the notification thresholds in days, descending;
// the last stage is critical.
func certStages(s Settings) []int {
	st := []int{s.CertWarnDays}
	if s.CertWarnDays > 14 && s.CertCritDays < 14 {
		st = append(st, 14)
	}
	if s.CertCritDays > 0 && s.CertCritDays < s.CertWarnDays {
		st = append(st, s.CertCritDays)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(st)))
	return st
}

// expiryAlert raises/resolves the alert for one certificate or domain.
func (a *App) expiryAlertLocked(c *Client, st ExpiryStatus) {
	s := a.data.Settings
	base := st.Kind + ":" + c.ID + ":" + strings.ToLower(st.Target)
	what := "SSL-сертификат " + st.Target
	if st.Kind == "domain" {
		what = "Домен " + st.Target
	}
	if st.Kind == "esxi" {
		what = "Пробная лицензия ESXi " + st.Target
	}
	if st.Error != "" {
		// do not alarm on transient lookup errors; only certs that are
		// unreachable for a whole day get a warning (handled by the host checks)
		return
	}
	stages := certStages(s)
	stage := -1
	for i, d := range stages {
		if st.DaysLeft <= d {
			stage = i
		}
	}
	if stage < 0 {
		a.resolvePrefixLocked(base+":", nil)
		return
	}
	key := base + ":" + strconv.Itoa(stages[stage])
	// close the alert of the previous stage silently and raise a new one
	for _, al := range a.alerts {
		if al.Active && strings.HasPrefix(al.Key, base+":") && al.Key != key {
			a.resolveLocked(al.Key, "", true)
		}
	}
	sev := "warning"
	if stage == len(stages)-1 && len(stages) > 1 || st.DaysLeft < 0 {
		sev = "critical"
	}
	var title, msg string
	if st.DaysLeft < 0 {
		title = fmt.Sprintf("%s: %s ИСТЁК", c.Name, what)
		msg = "Срок действия закончился " + st.Expires.Local().Format("02.01.2006")
	} else {
		title = fmt.Sprintf("%s: %s истекает через %s", c.Name, what, pluralDays(st.DaysLeft))
		msg = "Действует до " + st.Expires.Local().Format("02.01.2006")
	}
	if st.Kind == "domain" && st.Registrar != "" {
		msg += ". Регистратор: " + st.Registrar
	}
	if st.Kind == "cert" && st.Issuer != "" {
		msg += ". Издатель: " + st.Issuer
	}
	a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, Severity: sev, Title: title, Message: msg})
}

// esxiLicenseMergeLocked: пробный режим ESXi (п.12 плана) — в a.expiry как
// expiry kind "esxi"; обновляется при каждом опросе оборудования, дата
// уходит в «Сроки» и в те же ступени тревог. Вызывается с удержанием a.mu.
func (a *App) esxiLicenseMergeLocked(c *Client, rec *AgentRec, x *report.Hardware, now time.Time) {
	eval := (*report.HWLicense)(nil)
	for i := range x.Licenses {
		if x.Licenses[i].Eval && !x.Licenses[i].Expires.IsZero() {
			eval = &x.Licenses[i]
			break
		}
	}
	if eval == nil {
		return
	}
	st := ExpiryStatus{Kind: "esxi", ClientID: c.ID, Target: rec.Hostname, Expires: eval.Expires,
		DaysLeft: daysLeft(eval.Expires, now), Source: "esxi", CheckedAt: now}
	k := "esxi|" + c.ID + "|" + rec.ID
	prev, existed := a.expiry[k]
	changed := !existed || !prev.Expires.Equal(st.Expires)
	a.expiry[k] = st
	if changed && !c.IsPaused(now) {
		a.expiryAlertLocked(c, st)
	}
}

func pluralDays(n int) string {
	m10, m100 := n%10, n%100
	switch {
	case m10 == 1 && m100 != 11:
		return fmt.Sprintf("%d день", n)
	case m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14):
		return fmt.Sprintf("%d дня", n)
	}
	return fmt.Sprintf("%d дней", n)
}

// expiryLoop periodically checks certificates and domains of all clients.
func (a *App) expiryLoop() {
	select {
	case <-a.quit:
		return
	case <-time.After(20 * time.Second):
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		a.runExpiryChecks(false)
		select {
		case <-a.quit:
			return
		case <-t.C:
		case <-a.expiryWake:
		}
	}
}

// runExpiryChecks checks what is due (or everything when force).
func (a *App) runExpiryChecks(force bool) {
	type job struct {
		c      *Client
		kind   string
		target string
	}
	now := time.Now()
	a.mu.Lock()
	if force || now.Sub(a.deadlineAt) >= 10*time.Minute {
		a.deadlineAt = now
		a.deadlineAlertsLocked(now)
	}
	s := a.data.Settings
	certEvery := time.Duration(s.CertCheckHours) * time.Hour
	var jobs []job
	keep := map[string]bool{}
	for _, c := range a.data.Clients {
		for _, t := range splitList(c.CertHosts) {
			if s.CertLocalOff && certIsLocal(t) {
				continue // локальный сертификат не отслеживаем: запись и тревога уйдут с чисткой
			}
			k := "cert|" + c.ID + "|" + strings.ToLower(t)
			keep[k] = true
			if st, ok := a.expiry[k]; force || !ok || now.Sub(st.CheckedAt) >= certEvery || (st.Error != "" && now.Sub(st.CheckedAt) > 30*time.Minute) {
				jobs = append(jobs, job{c, "cert", t})
			}
		}
		for _, d := range splitList(c.Domains) {
			k := "domain|" + c.ID + "|" + strings.ToLower(d)
			keep[k] = true
			if st, ok := a.expiry[k]; force || !ok || now.Sub(st.CheckedAt) >= 24*time.Hour || (st.Error != "" && now.Sub(st.CheckedAt) > 3*time.Hour) {
				jobs = append(jobs, job{c, "domain", d})
			}
		}
	}
	// Сертификаты с закрытым ключом из хранилищ Windows компьютеров клиента
	// (п.10 плана): их присылают агенты, сетевая проверка не нужна — статус
	// обновляется из отчёта и участвует в «Сроках» и тревогах как обычный.
	for _, ag := range a.agents {
		if ag.ClientID == "" || ag.Report == nil || len(ag.Report.Certs) == 0 {
			continue
		}
		c := a.findClient(ag.ClientID)
		if c == nil {
			continue
		}
		for _, sc := range ag.Report.Certs {
			if sc.NotAfter.IsZero() {
				continue
			}
			thumb := strings.ToLower(strings.TrimSpace(sc.Thumb))
			if thumb == "" {
				continue
			}
			name := certCN(sc.Subject)
			if name == "" {
				name = thumb[:8]
			}
			if s.CertLocalOff && certIsLocal(name) {
				continue
			}
			name += " (" + ag.Hostname + ")"
			k := "cert|" + c.ID + "|store:" + thumb
			keep[k] = true
			prev, existed := a.expiry[k]
			st := ExpiryStatus{Kind: "cert", ClientID: c.ID, Target: name, Expires: sc.NotAfter,
				DaysLeft: daysLeft(sc.NotAfter, now), Issuer: certCN(sc.Issuer), Source: "store", CheckedAt: now}
			changed := !existed || prev.CheckedAt.IsZero() || !prev.Expires.Equal(st.Expires)
			a.expiry[k] = st
			if changed && !c.IsPaused(now) {
				a.expiryAlertLocked(c, st)
			}
		}
	}
	// Пробный режим ESXi (п.12): пока монитор оборудования присылает
	// лицензию с датой, запись живёт; пропал — чистится, как убранные цели.
	for _, ag := range a.agents {
		if ag.ClientID == "" || ag.Report == nil || ag.Report.Hardware == nil {
			continue
		}
		for _, l := range ag.Report.Hardware.Licenses {
			if l.Eval && !l.Expires.IsZero() {
				keep["esxi|"+ag.ClientID+"|"+ag.ID] = true
			}
		}
	}
	for k, st := range a.expiry {
		if !keep[k] {
			delete(a.expiry, k)
			a.resolvePrefixLocked(st.Kind+":"+st.ClientID+":"+strings.ToLower(st.Target)+":", nil)
		}
	}
	for _, j := range jobs {
		// mark as being checked to avoid duplicates on the next tick
		k := j.kind + "|" + j.c.ID + "|" + strings.ToLower(j.target)
		st := a.expiry[k]
		st.CheckedAt = now
		st.Kind, st.ClientID, st.Target = j.kind, j.c.ID, j.target
		a.expiry[k] = st
	}
	a.mu.Unlock()
	for i, j := range jobs {
		if i > 0 {
			time.Sleep(300 * time.Millisecond)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		var st ExpiryStatus
		if j.kind == "cert" {
			st = checkCert(ctx, j.target)
		} else {
			st = checkDomain(ctx, j.target)
		}
		cancel()
		st.ClientID = j.c.ID
		a.mu.Lock()
		k := j.kind + "|" + j.c.ID + "|" + strings.ToLower(j.target)
		if _, ok := a.expiry[k]; ok {
			a.expiry[k] = st
			if c := a.findClient(j.c.ID); c != nil && !c.IsPaused(time.Now()) {
				a.expiryAlertLocked(c, st)
			}
		}
		a.mu.Unlock()
	}
}

// clientExpiryLocked returns the certificate/domain states of a client.
func (a *App) clientExpiryLocked(id string) []ExpiryStatus {
	out := []ExpiryStatus{}
	for _, st := range a.expiry {
		if st.ClientID == id && !st.CheckedAt.IsZero() {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Target < out[j].Target
	})
	return out
}
