package agent

// Автоматическое расследование находки (1.0.288).
//
// Раньше на тревогу «остановлены службы…» агент давал одну строку «последний
// вход до остановки», а остальное — какой это был сеанс, вышел ли пользователь,
// откуда адрес, были ли подбор пароля, новые учётные записи, службы, задания,
// очистка журналов, исчезли ли теневые копии, появились ли новые программы в
// общих папках — администратор (или ИИ) просил проверить вручную в
// eventvwr.msc. Теперь агент делает это сам сразу после серьёзной находки:
// скрипт только читает журналы и состояние системы (inquiry_windows.go), здесь
// — разбор вывода в факты и вывод «признаков взлома нет / требует проверки».
//
// Находка, которую расследуют, придерживается до готовности фактов (не дольше
// inqHold): иначе сервер успел бы поднять разовую тревогу без них.
//
// Личные службы пользователя (CDPUserSvc_1c707c2e9, OneSyncSvc_…, WpnUser-
// Service_…) Windows останавливает при выходе из сеанса; суффикс — номер
// сеанса входа (TargetLogonId события 4624 без «0x»). По нему агент находит,
// чей это был сеанс, откуда вход и когда пользователь вышел.

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	inqHold     = 4 * time.Minute // находка ждёт фактов не дольше
	inqPerHour  = 6               // расследований в час (защита от лавины находок)
	inqPerRound = 2               // за один проход цикла
	inqFactsMax = 20
)

// inqQuery: что расследовать.
type inqQuery struct {
	Key      string
	Kind     string
	At       time.Time // момент события (UTC)
	Services []string  // остановленные службы (как в событии 7036)
	LUIDs    []string  // суффиксы личных служб = номера сеансов входа
	IPs      []string  // адреса для проверки (последний вход до события)
}

type inqLine struct {
	Tag string
	M   map[string]string
}

// inqRaw: вывод скрипта расследования построчно.
type inqRaw struct {
	Lines []inqLine
	Done  bool // скрипт дошёл до конца (маркер END)
}

func parseInquiry(out string) *inqRaw {
	r := &inqRaw{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.Split(line, "\t")
		if len(f) == 0 || f[0] == "" {
			continue
		}
		if f[0] == "END" {
			r.Done = true
			continue
		}
		m := map[string]string{}
		for _, p := range f[1:] {
			if i := strings.IndexByte(p, '='); i > 0 {
				m[p[:i]] = strings.TrimSpace(p[i+1:])
			}
		}
		if len(r.Lines) < 2000 {
			r.Lines = append(r.Lines, inqLine{f[0], m})
		}
	}
	return r
}

// perUserSvcRe: личная служба пользователя — «Имя_<номер сеанса в hex>».
var perUserSvcRe = regexp.MustCompile(`(?i)^(.+?)_([0-9a-f]{5,10})$`)

// perUserSvc: имя службы без суффикса и номер сеанса; ok=false — обычная служба.
func perUserSvc(name string) (base, luid string, ok bool) {
	m := perUserSvcRe.FindStringSubmatch(strings.TrimSpace(name))
	if m == nil {
		return "", "", false
	}
	return m[1], strings.ToLower(m[2]), true
}

var (
	inqHexRe = regexp.MustCompile(`^[0-9a-f]{1,16}$`)
	inqIPRe  = regexp.MustCompile(`^[0-9A-Fa-f:.]{3,45}$`)
)

// inquiryWanted: какие находки расследовать — разовые события вмешательства,
// шифровальщика, кражи учётных данных, эксплойта, автозагрузки и любые
// критичные.
func inquiryWanted(f report.ThreatFinding) bool {
	if !f.Event || len(f.Facts) > 0 {
		return false
	}
	switch f.Kind {
	case "tamper", "ransomware", "credential", "exploit", "persist":
		return true
	}
	return f.Sev == "critical"
}

// queueInquiry ставит находку в очередь расследования (вызывает addEvent).
func (t *threatMonitor) queueInquiry(f report.ThreatFinding, now time.Time) {
	if t.inquire == nil || !inquiryWanted(f) {
		return
	}
	if t.inqPend == nil {
		t.inqPend = map[string]*inqPending{}
	}
	if _, ok := t.inqPend[f.Key]; ok {
		return
	}
	keep := t.inqTimes[:0]
	for _, x := range t.inqTimes {
		if now.Sub(x) < time.Hour {
			keep = append(keep, x)
		}
	}
	t.inqTimes = keep
	if len(t.inqTimes) >= inqPerHour {
		return // лавина: остальные находки уходят без расследования
	}
	t.inqTimes = append(t.inqTimes, now)
	at := f.Time
	if at.IsZero() {
		at = now
	}
	q := &inqQuery{Key: f.Key, Kind: f.Kind, At: at.UTC()}
	if t.logonBefore != nil {
		if e, ok := t.logonBefore(at); ok && e.IP != "" && inqIPRe.MatchString(e.IP) {
			q.IPs = append(q.IPs, e.IP)
		}
	}
	t.inqPend[f.Key] = &inqPending{q: q, since: now}
}

type inqPending struct {
	q       *inqQuery
	since   time.Time
	started bool
}

// inqStops дополняет запрос остановками служб (личные службы → сеансы).
func (t *threatMonitor) inqStops(key string, stops []rawEvent, at time.Time) {
	p := t.inqPend[key]
	if p == nil {
		return
	}
	seen := map[string]bool{}
	for _, e := range stops {
		if seen[strings.ToLower(e.Detail)] {
			continue
		}
		seen[strings.ToLower(e.Detail)] = true
		if _, luid, ok := perUserSvc(e.Detail); ok {
			if !containsStrA(p.q.LUIDs, luid) && len(p.q.LUIDs) < 8 {
				p.q.LUIDs = append(p.q.LUIDs, luid)
			}
			continue
		}
		if len(p.q.Services) < 20 {
			p.q.Services = append(p.q.Services, e.Detail)
		}
	}
	if !at.IsZero() {
		p.q.At = at.UTC()
	}
}

func containsStrA(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// inqHeld: находка ещё ждёт фактов (findings её пока не отдаёт).
func (t *threatMonitor) inqHeld(key string, now time.Time) bool {
	p := t.inqPend[key]
	return p != nil && now.Sub(p.since) < inqHold
}

// inquiryQueue: запросы, которые пора выполнить; помечает их начатыми.
func (t *threatMonitor) inquiryQueue(now time.Time) []inqQuery {
	var out []inqQuery
	var keys []string
	for k, p := range t.inqPend {
		if now.Sub(p.since) > 3*inqHold {
			delete(t.inqPend, k) // не дождались — находка уже ушла без фактов
			continue
		}
		if !p.started {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return t.inqPend[keys[i]].since.Before(t.inqPend[keys[j]].since) })
	for _, k := range keys {
		if len(out) >= inqPerRound {
			break
		}
		p := t.inqPend[k]
		p.started = true
		out = append(out, *p.q)
	}
	return out
}

// attachInquiry кладёт факты и вывод в находку и отпускает её.
func (t *threatMonitor) attachInquiry(q inqQuery, raw *inqRaw, hist []report.LogonEvent, now time.Time) {
	delete(t.inqPend, q.Key)
	for i := range t.events {
		e := &t.events[i]
		if e.Key != q.Key {
			continue
		}
		facts, verdict, esc := buildInquiry(q, raw, hist, &t.st, now)
		e.Facts, e.Verdict = facts, verdict
		if esc {
			e.Sev = "critical"
		}
		return
	}
}

// ---------------------------------------------------------------- разбор

type inqLogon struct {
	T                   time.Time
	User, LT, IP, WS, L string
}

func inqTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t.UTC()
}

func inqFmt(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("02.01 15:04")
}

func logonTypeRu(lt string) string {
	switch lt {
	case "2":
		return "консоль"
	case "3":
		return "по сети"
	case "7":
		return "разблокировка"
	case "10":
		return "RDP"
	case "11":
		return "кэшированный вход"
	}
	return "тип " + lt
}

// buildInquiry превращает вывод скрипта в факты, вывод и признак повышения
// важности (явные признаки взлома).
func buildInquiry(q inqQuery, raw *inqRaw, hist []report.LogonEvent, st *threatState, now time.Time) ([]string, string, bool) {
	if raw == nil || len(raw.Lines) == 0 {
		return []string{"Автоматическое расследование не удалось: журналы не прочитаны (нет ответа PowerShell)."}, "", false
	}
	var facts, red, benign []string
	esc := false
	add := func(s string) {
		if len(facts) < inqFactsMax {
			facts = append(facts, trimRunesA(s, 300))
		}
	}
	var logons []inqLogon
	type off struct {
		T       time.Time
		User, L string
		ID      string
	}
	var offs []off
	fails := map[string][3]string{} // ip → n, users, last
	var failOrder []string
	iph := map[string][2]string{} // ip → n за 30 дней, первый
	var logAge time.Time
	var svcLines, acc, tsk, nsv, clr, fil, notes, rdp []string
	vssN, vssLast := -2, ""
	def := ""
	for _, l := range raw.Lines {
		m := l.M
		switch l.Tag {
		case "LON":
			logons = append(logons, inqLogon{inqTime(m["t"]), m["u"], m["lt"], m["ip"], m["ws"], strings.ToLower(m["lid"])})
		case "LOFF":
			offs = append(offs, off{inqTime(m["t"]), m["u"], strings.ToLower(m["lid"]), m["id"]})
		case "RDP":
			if m["ip"] != "" {
				rdp = append(rdp, fmt.Sprintf("%s %s с %s", inqFmt(inqTime(m["t"])), orDashA(m["u"]), m["ip"]))
			}
		case "FAIL":
			if _, ok := fails[m["ip"]]; !ok {
				failOrder = append(failOrder, m["ip"])
			}
			fails[m["ip"]] = [3]string{m["n"], m["users"], m["last"]}
		case "IPH":
			iph[m["ip"]] = [2]string{m["n"], m["first"]}
		case "LOGAGE":
			logAge = inqTime(m["t"])
		case "SVC":
			s := m["n"] + " — "
			switch strings.ToLower(m["st"]) {
			case "running":
				s += "работает"
			case "stopped":
				s += "остановлена"
				if strings.EqualFold(m["sm"], "auto") {
					s += " (автозапуск)"
					red = append(red, "служба «"+m["n"]+"» с автозапуском до сих пор остановлена")
				}
			case "":
				s += "не найдена"
			default:
				s += m["st"]
			}
			svcLines = append(svcLines, s)
		case "VSS":
			vssN, vssLast = int(inum(m["n"])), m["last"]
		case "ACC":
			what := map[string]string{"4720": "создана учётная запись", "4722": "включена учётная запись", "4724": "сброшен пароль", "4728": "добавлен в глобальную группу", "4732": "добавлен в локальную группу", "4756": "добавлен в универсальную группу"}[m["id"]]
			if what == "" {
				what = "событие " + m["id"]
			}
			s := fmt.Sprintf("%s %s: %s", inqFmt(inqTime(m["t"])), what, orDashA(firstNonEmpty(m["m"], m["tg"])))
			if m["id"] == "4728" || m["id"] == "4732" || m["id"] == "4756" {
				s += " → «" + m["tg"] + "»"
				if regexp.MustCompile(`(?i)admin|администратор|remote desktop|удалённого рабочего`).MatchString(m["tg"]) {
					esc = true
				}
			}
			s += " (кем: " + orDashA(m["s"]) + ")"
			acc = append(acc, s)
		case "TSK":
			tsk = append(tsk, fmt.Sprintf("%s «%s» (кем: %s)", inqFmt(inqTime(m["t"])), m["n"], orDashA(m["u"])))
		case "NSV":
			s := fmt.Sprintf("%s «%s»: %s (учётная запись %s)", inqFmt(inqTime(m["t"])), m["n"], trimRunesA(m["p"], 160), orDashA(m["a"]))
			if regexp.MustCompile(`(?i)\\users\\|\\programdata\\|\\temp\\|\\appdata\\|powershell|cmd(\.exe)?\s*/c|%comspec%`).MatchString(m["p"]) {
				esc = true
			}
			nsv = append(nsv, s)
		case "CLR":
			clr = append(clr, inqFmt(inqTime(m["t"]))+" "+map[string]string{"1102": "журнал «Безопасность»", "104": "системный журнал"}[m["id"]])
		case "FIL":
			kb := inum(m["s"]) / 1024
			fil = append(fil, fmt.Sprintf("%s (%d КБ, %s)", m["p"], kb, inqFmt(inqTime(m["t"]))))
		case "NOTE":
			notes = append(notes, m["p"])
		case "DEF":
			if m["rtp"] == "0" {
				def = "Defender: защита в реальном времени выключена (это норма, если работает другой антивирус)."
			} else if m["rtp"] == "1" {
				def = "Defender: защита в реальном времени включена."
			}
		}
	}

	// сеансы личных служб: чей, откуда, когда вышел
	for _, luid := range q.LUIDs {
		var on *inqLogon
		for i := range logons {
			if logons[i].L == luid {
				on = &logons[i]
				break
			}
		}
		var out *off
		for i := range offs {
			if offs[i].L == luid && (out == nil || offs[i].ID == "4647") {
				out = &offs[i]
			}
		}
		s := "Сеанс _" + luid + " (личные службы пользователя): "
		user := ""
		if on != nil {
			user = on.User
			s += on.User + ", вход " + logonTypeRu(on.LT)
			if on.IP != "" {
				s += " с " + on.IP
			}
			s += " " + inqFmt(on.T)
		} else {
			s += "вход в журнале не найден"
		}
		if out != nil {
			if user == "" {
				user = out.User
			}
			how := "сеанс завершён (4634)"
			if out.ID == "4647" {
				how = "пользователь вышел сам (4647)"
			}
			s += ", " + how + " " + inqFmt(out.T)
			if d := out.T.Sub(q.At); d > -5*time.Minute && d < 5*time.Minute {
				benign = append(benign, "остановка совпала с выходом пользователя "+orDashA(user))
			}
		} else {
			s += ", выхода в журнале нет"
		}
		add(s + ".")
	}

	// входы в окне события
	var lines []string
	ips := map[string]bool{}
	var ipOrder []string
	addIP := func(ip string) {
		if ip == "" || ip == "-" || ip == "127.0.0.1" || ip == "::1" || ips[ip] || !inqIPRe.MatchString(ip) {
			return
		}
		ips[ip] = true
		ipOrder = append(ipOrder, ip)
	}
	for _, ip := range q.IPs {
		addIP(ip)
	}
	for _, l := range logons {
		if l.LT == "3" && !isPublicIP(l.IP) {
			continue
		}
		addIP(l.IP)
		if len(lines) < 8 {
			s := inqFmt(l.T) + " " + orDashA(l.User) + " — " + logonTypeRu(l.LT)
			if l.IP != "" && l.IP != "-" {
				s += " с " + l.IP
			}
			lines = append(lines, s)
		}
	}
	if len(lines) > 0 {
		add("Входы за 3 ч до события и после: " + strings.Join(lines, "; ") + ".")
	} else {
		add("Интерактивных входов за 3 ч до события в журнале нет.")
	}
	if len(rdp) > 0 {
		if len(rdp) > 5 {
			rdp = rdp[:5]
		}
		add("Подключения RDP: " + strings.Join(rdp, "; ") + ".")
	}

	// адреса: внешний ли, знаком ли (история агента + журнал за 30 дней), подбор
	for i, ip := range ipOrder {
		if i >= 4 {
			break
		}
		kind := "адрес локальной сети"
		if isPublicIP(ip) {
			kind = "внешний адрес (интернет)"
		}
		hn, hfirst := 0, time.Time{}
		for _, e := range hist {
			if e.IP == ip {
				hn++
				if hfirst.IsZero() || e.T.Before(hfirst) {
					hfirst = e.T
				}
			}
		}
		s := "Адрес " + ip + " — " + kind + "; входов с него в истории агента (90 дней): " + strconv.Itoa(hn)
		if hn > 0 {
			s += ", впервые " + hfirst.Local().Format("02.01.2006")
		}
		jn := -1
		if v, ok := iph[ip]; ok {
			jn = int(inum(v[0]))
			s += "; в журнале Security за 30 дней: " + v[0]
			if v[1] != "" {
				s += " (первый " + inqFmt(inqTime(v[1])) + ")"
			}
		}
		fn := 0
		if v, ok := fails[ip]; ok {
			fn = int(inum(v[0]))
		}
		s += "; неудачных входов за сутки: " + strconv.Itoa(fn) + "."
		add(s)
		if isPublicIP(ip) && hn <= 1 && jn <= 1 {
			red = append(red, "вход с нового внешнего адреса "+ip+" (раньше с него не входили)")
		}
		if fn >= 10 {
			red = append(red, fmt.Sprintf("подбор пароля с %s (%d неудачных входов) и вход с того же адреса", ip, fn))
			esc = true
		}
	}

	// неудачные входы с других адресов
	sort.SliceStable(failOrder, func(i, j int) bool { return inum(fails[failOrder[i]][0]) > inum(fails[failOrder[j]][0]) })
	var fl []string
	for _, ip := range failOrder {
		if ips[ip] || len(fl) >= 5 {
			continue
		}
		v := fails[ip]
		s := orDashA(ip) + " — " + v[0]
		if v[1] != "" {
			s += " (" + trimRunesA(v[1], 80) + ")"
		}
		fl = append(fl, s)
		if isPublicIP(ip) && inum(v[0]) >= 50 {
			red = append(red, fmt.Sprintf("подбор пароля из интернета: %s, %s попыток за сутки", ip, v[0]))
		}
	}
	if len(fl) > 0 {
		add("Неудачные входы за сутки (4625): " + strings.Join(fl, "; ") + ".")
	}

	if len(svcLines) > 0 {
		add("Остановленные службы сейчас: " + strings.Join(svcLines, "; ") + ".")
	}
	switch {
	case vssN == -1:
		add("Теневые копии тома: прочитать не удалось.")
	case vssN == 0:
		s := "Теневых копий тома нет."
		if st != nil && st.VSS > 0 {
			s = fmt.Sprintf("Теневых копий тома нет — а %s их было %d.", st.VSSAt.Local().Format("02.01 15:04"), st.VSS)
			red = append(red, fmt.Sprintf("исчезли теневые копии (было %d) — шифровальщики удаляют их первыми", st.VSS))
			esc = true
		}
		add(s)
	case vssN > 0:
		add(fmt.Sprintf("Теневые копии тома: %d, последняя %s.", vssN, inqFmt(inqTime(vssLast))))
	}
	if st != nil && vssN >= 0 {
		st.VSS, st.VSSAt = vssN, now.UTC()
	}
	if len(acc) > 0 {
		add("Учётные записи и группы за сутки: " + strings.Join(acc, "; ") + ".")
		red = append(red, "изменения учётных записей или групп ("+strconv.Itoa(len(acc))+")")
	} else {
		add("Новых учётных записей и добавлений в группы за сутки нет.")
	}
	if len(nsv) > 0 {
		add("Установлены службы за сутки (7045): " + strings.Join(nsv, "; ") + ".")
		red = append(red, "установлены новые службы ("+strconv.Itoa(len(nsv))+")")
	} else {
		add("Новых служб за сутки нет.")
	}
	if len(tsk) > 0 {
		add("Созданы задания планировщика за сутки: " + strings.Join(tsk, "; ") + ".")
		red = append(red, "созданы задания планировщика ("+strconv.Itoa(len(tsk))+")")
	} else {
		add("Новых заданий планировщика за сутки нет.")
	}
	if len(clr) > 0 {
		add("Очищены журналы: " + strings.Join(clr, "; ") + ".")
		red = append(red, "очистка журналов событий")
		esc = true
	}
	if len(notes) > 0 {
		add("Файлы, похожие на записку вымогателя: " + strings.Join(notes, "; ") + ".")
		red = append(red, "файлы, похожие на записку вымогателя")
		esc = true
	}
	if len(fil) > 0 {
		if len(fil) > 8 {
			fil = append(fil[:8], fmt.Sprintf("и ещё %d", len(fil)-8))
		}
		add("Новые программы и скрипты за сутки в общих и временных папках: " + strings.Join(fil, "; ") + ".")
		red = append(red, "новые исполняемые файлы в общих/временных папках")
	} else {
		add("Новых программ и скриптов за сутки в Public, ProgramData и временных папках нет.")
	}
	if def != "" {
		add(def)
	}
	if !logAge.IsZero() && logAge.After(q.At.Add(-24*time.Hour)) {
		add("Внимание: журнал «Безопасность» хранит события только с " + inqFmt(logAge) + " — более ранние уже перезаписаны.")
	}
	if !raw.Done {
		add("Скрипт расследования не завершился полностью — часть проверок могла не выполниться.")
	}

	verdict := ""
	if len(red) == 0 {
		verdict = "Признаков взлома не найдено"
		if len(benign) > 0 {
			verdict += ": " + strings.Join(uniqStringsA(benign), "; ") + " — штатное завершение сеанса"
		}
	} else {
		verdict = "Требует проверки: " + strings.Join(uniqStringsA(red), "; ")
	}
	return facts, trimRunesA(verdict, 700), esc
}

func uniqStringsA(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
