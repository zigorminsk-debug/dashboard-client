package admin

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Black list of the addresses that guessed passwords (1.0.33).
//
// Every agent reports the failed logons of the last hour grouped by address
// (agent/security*.go). The addresses classified as an attack
// (secAttackKind) are remembered per server in SecState.Attackers and kept
// Settings.SecBlacklistDays after the last attempt. From all servers (or the
// servers of one client) Zentrix CSL builds a ready RouterOS script: an
// address list plus one raw/prerouting drop rule, and a ZIP with the script,
// a plain list and an instruction in Russian.
//
// Only public addresses get into the list: local addresses are computers of
// the client (check them instead of blocking). Never in the list: addresses
// from «Не считать атакой», the addresses Zentrix CSL's agents connect from
// (the clients' own offices) and the addresses of monitored hosts.
//
// Security (A-21): the addresses come from agents, i.e. from computers of
// clients. Everything written into the script is rebuilt from net.ParseIP
// (an address cannot carry RouterOS commands), comments contain only
// [A-Za-z0-9 ._:/-].

const (
	defaultBlacklistDays = 30
	maxAttackersPerAgent = 2000
	mikrotikList         = "BL" // 1.0.36; before — netmonitor-bruteforce (mikrotikOldList)
	mikrotikOldList      = "netmonitor-bruteforce"
	mikrotikRuleComment  = "Zentrix CSL: drop bruteforce"
)

// SecAttacker is an address that guessed passwords on this server.
type SecAttacker struct {
	IP    string    `json:"ip"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Peak  int       `json:"peak"` // the most failed logons during an hour
	Users []string  `json:"users,omitempty"`
	Types []int     `json:"types,omitempty"`
}

func blacklistDays(s Settings) int {
	if s.SecBlacklistDays <= 0 {
		return defaultBlacklistDays
	}
	if s.SecBlacklistDays > 3650 {
		return 3650
	}
	return s.SecBlacklistDays
}

// canonIP returns the canonical form of a public address, "" for anything
// else (invalid, local, multicast, unspecified).
func canonIP(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || isPrivateIP(ip.String()) || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalMulticast() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 || v4[0] >= 224 || (v4[0] == 192 && v4[1] == 0 && v4[2] == 2) || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
			return ""
		}
		return v4.String()
	}
	return ip.String()
}

// trackAttackers remembers the attacking addresses of a report and forgets
// the ones without attempts for longer than days.
func (st *SecState) trackAttackers(attacks []report.SecFail, now time.Time, days int) {
	idx := map[string]int{}
	for i, x := range st.Attackers {
		idx[x.IP] = i
	}
	for _, f := range attacks {
		ip := canonIP(f.IP)
		if ip == "" {
			continue
		}
		first, last := f.First, f.Last
		if first.IsZero() {
			first = now
		}
		if last.IsZero() {
			last = now
		}
		i, ok := idx[ip]
		if !ok {
			st.Attackers = append(st.Attackers, SecAttacker{IP: ip, First: first, Last: last})
			i = len(st.Attackers) - 1
			idx[ip] = i
		}
		x := &st.Attackers[i]
		if first.Before(x.First) {
			x.First = first
		}
		if last.After(x.Last) {
			x.Last = last
		}
		if f.Count > x.Peak {
			x.Peak = f.Count
		}
		x.Users = mergeStrings(x.Users, f.Users, 8)
		x.Types = mergeInts(x.Types, f.Types)
	}
	st.pruneAttackers(now, days)
}

func (st *SecState) pruneAttackers(now time.Time, days int) {
	keep := st.Attackers[:0]
	for _, x := range st.Attackers {
		if now.Sub(x.Last) <= time.Duration(days)*24*time.Hour {
			keep = append(keep, x)
		}
	}
	st.Attackers = keep
	if len(st.Attackers) > maxAttackersPerAgent {
		sort.Slice(st.Attackers, func(i, j int) bool { return st.Attackers[i].Last.After(st.Attackers[j].Last) })
		st.Attackers = st.Attackers[:maxAttackersPerAgent]
	}
	if len(st.Attackers) == 0 {
		st.Attackers = nil
	}
}

func mergeStrings(a, b []string, max int) []string {
	seen := map[string]bool{}
	for _, s := range a {
		seen[strings.ToLower(s)] = true
	}
	for _, s := range b {
		if s = strings.TrimSpace(s); s != "" && !seen[strings.ToLower(s)] && len(a) < max {
			seen[strings.ToLower(s)] = true
			a = append(a, s)
		}
	}
	return a
}

func mergeInts(a, b []int) []int {
	for _, n := range b {
		found := false
		for _, m := range a {
			if m == n {
				found = true
			}
		}
		if !found {
			a = append(a, n)
		}
	}
	sort.Ints(a)
	return a
}

// BlackEntry is an address of the black list with the servers it attacked.
type BlackEntry struct {
	IP       string    `json:"ip"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Peak     int       `json:"peak"`
	Users    []string  `json:"users"`
	Types    []int     `json:"types"`
	Servers  []string  `json:"servers"` // "Клиент / сервер"
	Clients  []string  `json:"clients"`
	Excluded string    `json:"excluded,omitempty"` // why it is not in the file
}

// ownAddressesLocked: the addresses that must never be blocked — where the
// agents connect from and the monitored hosts.
func (a *App) ownAddressesLocked() map[string]string {
	own := map[string]string{}
	for _, rec := range a.agents {
		h := rec.RemoteAddr
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		if ip := canonIP(h); ip != "" {
			own[ip] = "с этого адреса подключается агент " + rec.Hostname
		}
	}
	for _, c := range a.data.Clients {
		for _, h := range c.Hosts {
			if h == nil {
				continue
			}
			if ip := canonIP(h.Address); ip != "" {
				own[ip] = "адрес узла «" + h.Name + "» клиента " + c.Name
			}
		}
	}
	return own
}

// blacklistLocked builds the list for one client ("" or "all" = all clients).
func (a *App) blacklistLocked(clientID string, now time.Time) (in, out []*BlackEntry) {
	s := a.data.Settings
	days := blacklistDays(s)
	own := a.ownAddressesLocked()
	by := map[string]*BlackEntry{}
	for _, rec := range a.agents {
		if rec.Sec == nil || len(rec.Sec.Attackers) == 0 {
			continue
		}
		if clientID != "" && clientID != "all" && rec.ClientID != clientID {
			continue
		}
		if a.secOffFor(rec.ClientID, s) {
			continue
		}
		title := a.agentTitle(rec)
		cname := a.clientName(rec.ClientID)
		for _, x := range rec.Sec.Attackers {
			if now.Sub(x.Last) > time.Duration(days)*24*time.Hour || canonIP(x.IP) == "" {
				continue
			}
			e := by[x.IP]
			if e == nil {
				e = &BlackEntry{IP: x.IP, First: x.First, Last: x.Last, Users: []string{}, Types: []int{}, Servers: []string{}, Clients: []string{}}
				by[x.IP] = e
			}
			if x.First.Before(e.First) {
				e.First = x.First
			}
			if x.Last.After(e.Last) {
				e.Last = x.Last
			}
			if x.Peak > e.Peak {
				e.Peak = x.Peak
			}
			e.Users = mergeStrings(e.Users, x.Users, 8)
			e.Types = mergeInts(e.Types, x.Types)
			e.Servers = mergeStrings(e.Servers, []string{title}, 50)
			if cname != "" {
				e.Clients = mergeStrings(e.Clients, []string{cname}, 50)
			}
		}
	}
	for ip, e := range by {
		switch {
		case matchIgnored(ip, s.SecIgnoreIPs):
			e.Excluded = "в списке «Не считать атакой»"
		case own[ip] != "":
			e.Excluded = own[ip]
		}
		if e.Excluded != "" {
			out = append(out, e)
		} else {
			in = append(in, e)
		}
	}
	order := func(l []*BlackEntry) {
		sort.Slice(l, func(i, j int) bool {
			if !l[i].Last.Equal(l[j].Last) {
				return l[i].Last.After(l[j].Last)
			}
			return l[i].IP < l[j].IP
		})
	}
	order(in)
	order(out)
	return in, out
}

// ------------------------------------------------------------ RouterOS

var translit = map[rune]string{'а': "a", 'б': "b", 'в': "v", 'г': "g", 'д': "d", 'е': "e", 'ё': "e", 'ж': "zh", 'з': "z", 'и': "i", 'й': "y",
	'к': "k", 'л': "l", 'м': "m", 'н': "n", 'о': "o", 'п': "p", 'р': "r", 'с': "s", 'т': "t", 'у': "u", 'ф': "f", 'х': "h", 'ц': "c",
	'ч': "ch", 'ш': "sh", 'щ': "sch", 'ъ': "", 'ы': "y", 'ь': "", 'э': "e", 'ю': "yu", 'я': "ya", 'і': "i", 'ў': "u"}

// rosSafe: text for a RouterOS comment — ASCII letters, digits and
// " ._:/-" only (no quotes, $, [, ], \, ; that the script language reads);
// Cyrillic is transliterated.
func rosSafe(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			break
		}
		if r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" ._:/-", r)) {
			b.WriteRune(r)
			continue
		}
		lower := unicode.ToLower(r)
		t, ok := translit[lower]
		if !ok {
			b.WriteByte('_')
			continue
		}
		if t != "" && lower != r {
			t = strings.ToUpper(t[:1]) + t[1:]
		}
		b.WriteString(t)
	}
	out := b.String()
	if len(out) > max {
		out = out[:max]
	}
	return strings.TrimSpace(out)
}

// mikrotikScript is a RouterOS script (v6.36+ and v7) for /import or for
// pasting into the terminal. Re-importing replaces the entries added by
// Zentrix CSL before; entries added by hand are kept.
func mikrotikScript(list []*BlackEntry, scope string, timeoutDays int, now time.Time) string {
	var b strings.Builder
	w := func(f string, args ...interface{}) { fmt.Fprintf(&b, f+"\n", args...) }
	var v4, v6 []*BlackEntry
	for _, e := range list {
		ip := net.ParseIP(e.IP)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	w("# Zentrix CSL: black list of addresses that tried to guess passwords on monitored servers")
	w("# Generated %s UTC, scope: %s, addresses: %d (IPv4 %d, IPv6 %d)", now.UTC().Format("2006-01-02 15:04"), rosSafe(scope, 60), len(v4)+len(v6), len(v4), len(v6))
	w("# How to apply: copy this file to the router (Winbox: Files, drag and drop) and run in New Terminal:")
	w("#   /import file-name=netmonitor-blacklist.rsc")
	w("# or paste the whole text into New Terminal. Check: /ip firewall address-list print where list=%s", mikrotikList)
	w("# Re-import after each update: old Zentrix CSL entries are replaced, entries added by hand are kept.")
	w("# The rule in /ip firewall raw (prerouting) drops all traffic from these addresses: to the router and to the")
	w("# servers behind it (RDP published by dst-nat included). It is added once, as the first raw rule.")
	timeout := ""
	if timeoutDays > 0 {
		timeout = fmt.Sprintf(" timeout=%dd", timeoutDays)
		w("# Entries expire on the router after %d days (timeout); on RouterOS 6 they are also lost on reboot.", timeoutDays)
	}
	// IPv6 lines are wrapped in :do/on-error: on RouterOS 6 the ipv6 package
	// may be disabled, and the IPv4 part must still be applied
	section := func(fam string, entries []*BlackEntry) {
		wrap := func(cmd string) string {
			if fam == "ipv6" {
				return ":do { " + cmd + " } on-error={ :put \"Zentrix CSL: IPv6 is not available, IPv6 addresses skipped\" }"
			}
			return cmd
		}
		w("")
		w("%s", wrap(fmt.Sprintf("/%s firewall address-list remove [find list=%s comment~\"^Zentrix CSL\"]", fam, mikrotikList)))
		// a router that imported an older file: its entries of the old list and
		// with the old comment (до 1.0.193 — «NetMonitor: …») go, its raw rule is
		// switched to the new list (no-op otherwise)
		w("%s", wrap(fmt.Sprintf("/%s firewall address-list remove [find list=%s comment~\"^Zentrix CSL\"]", fam, mikrotikOldList)))
		w("%s", wrap(fmt.Sprintf("/%s firewall address-list remove [find list=%s comment~\"^NetMonitor\"]", fam, mikrotikList)))
		w("%s", wrap(fmt.Sprintf("/%s firewall raw set [find comment=\"%s\"] src-address-list=%s", fam, mikrotikRuleComment, mikrotikList)))
		// правило, поставленное файлом до 1.0.193 (комментарий «NetMonitor: …»),
		// переключается на новый список и получает новый комментарий
		w("%s", wrap(fmt.Sprintf("/%s firewall raw set [find comment=\"NetMonitor: drop bruteforce\"] comment=\"%s\" src-address-list=%s", fam, mikrotikRuleComment, mikrotikList)))
		for _, e := range entries {
			ip := net.ParseIP(e.IP) // rebuilt: nothing from the agent goes into the script as is
			if ip == nil {
				continue
			}
			addr := ip.String()
			if v4 := ip.To4(); v4 != nil {
				addr = v4.String()
			}
			// the comment: only Zentrix CSL and the date the address was entered
			// (its first attack) — no server names, no counters
			added := e.First
			if added.IsZero() {
				added = e.Last
			}
			cm := "Zentrix CSL " + added.UTC().Format("2006-01-02")
			w(":do { /%s firewall address-list add list=%s address=%s%s comment=\"%s\" } on-error={}", fam, mikrotikList, addr, timeout, cm)
		}
		w("%s", wrap(fmt.Sprintf(":if ([:len [/%s firewall raw find comment=\"%s\"]] = 0) do={ :if ([:len [/%s firewall raw find]] > 0) do={ /%s firewall raw add chain=prerouting src-address-list=%s action=drop comment=\"%s\" place-before=[:pick [/%s firewall raw find] 0] } else={ /%s firewall raw add chain=prerouting src-address-list=%s action=drop comment=\"%s\" } }",
			fam, mikrotikRuleComment, fam, fam, mikrotikList, mikrotikRuleComment, fam, fam, mikrotikList, mikrotikRuleComment)))
	}
	section("ip", v4)
	if len(v6) > 0 {
		section("ipv6", v6)
	}
	w("")
	w(":put (\"Zentrix CSL: addresses in %s: \" . [:len [/ip firewall address-list find list=%s]])", mikrotikList, mikrotikList)
	return strings.ReplaceAll(b.String(), "\n", "\r\n")
}

func blacklistText(list []*BlackEntry) string {
	var b strings.Builder
	for _, e := range list {
		if ip := net.ParseIP(e.IP); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				b.WriteString(v4.String())
			} else {
				b.WriteString(ip.String())
			}
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

func blacklistInstruction(scope string, n, days, timeoutDays int, now time.Time) string {
	t := "Чёрный список для MikroTik — " + scope + "\r\n" +
		"Сформирован Zentrix CSL " + now.Local().Format("02.01.2006 15:04") + ", адресов: " + strconv.Itoa(n) + "\r\n\r\n" +
		"ЧТО ЭТО\r\n" +
		"Адреса из интернета, с которых подбирали пароли к серверам клиентов (RDP, вход по сети):\r\n" +
		"не меньше порога «Подбор паролей» неудачных входов за час с одного адреса. Адрес остаётся в списке\r\n" +
		strconv.Itoa(days) + " дн. после последней попытки. Локальные адреса, адреса из «Не считать атакой»,\r\n" +
		"адреса, с которых подключаются агенты, и адреса узлов в список не попадают.\r\n\r\n" +
		"ФАЙЛЫ\r\n" +
		"  netmonitor-blacklist.rsc  — скрипт для MikroTik (RouterOS 6.36+ и 7)\r\n" +
		"  blacklist.txt             — те же адреса списком, по одному в строке (для других межсетевых экранов)\r\n\r\n" +
		"КАК ДОБАВИТЬ В MIKROTIK (Winbox)\r\n" +
		"1. Подключитесь к роутеру в Winbox пользователем с полными правами.\r\n" +
		"2. Откройте Files и перетащите в окно файл netmonitor-blacklist.rsc.\r\n" +
		"3. Откройте New Terminal и выполните:\r\n" +
		"       /import file-name=netmonitor-blacklist.rsc\r\n" +
		"   В конце будет строка «Zentrix CSL: addresses in BL: N».\r\n" +
		"   Можно без файла: откройте .rsc в Блокноте, скопируйте весь текст и вставьте в New Terminal.\r\n" +
		"4. Проверьте:\r\n" +
		"       /ip firewall address-list print count-only where list=BL\r\n" +
		"       /ip firewall raw print where comment=\"Zentrix CSL: drop bruteforce\"\r\n" +
		"   Правило должно быть первым в IP → Firewall → Raw. В столбцах Bytes/Packets видно, что оно срабатывает.\r\n\r\n" +
		"ЧТО ДЕЛАЕТ СКРИПТ\r\n" +
		"- Удаляет записи списка BL, которые Zentrix CSL добавил раньше (комментарий начинается\r\n" +
		"  с «Zentrix CSL»), и добавляет текущие. Записи, добавленные вами вручную, не трогает.\r\n" +
		"  Если раньше импортировался файл со списком netmonitor-bruteforce (до 1.0.36), его записи Zentrix CSL\r\n" +
		"  удаляются, а правило Raw переключается на список BL.\r\n" +
		"- Один раз добавляет первым правилом в IP → Firewall → Raw (prerouting): action=drop для этого списка.\r\n" +
		"  Raw отбрасывает пакеты до NAT и отслеживания соединений, поэтому закрыт и сам роутер, и серверы за ним\r\n" +
		"  (в том числе RDP, проброшенный через dst-nat), и нагрузка на роутер минимальна.\r\n" +
		"- Если есть IPv6-адреса, то же самое в IPv6 → Firewall.\r\n"
	if timeoutDays > 0 {
		t += "- У записей задан срок " + strconv.Itoa(timeoutDays) + " дн. (timeout): роутер удалит их сам.\r\n" +
			"  На RouterOS 6 такие записи пропадают и после перезагрузки — импортируйте список заново.\r\n"
	}
	t += "\r\nОБНОВЛЕНИЕ\r\n" +
		"Новые атакующие адреса появляются постоянно. Скачивайте свежий файл в Zentrix CSL (меню «Безопасность» →\r\n" +
		"«Чёрный список для MikroTik») и импортируйте его заново, например раз в неделю — список заменится целиком.\r\n\r\n" +
		"КАК ОТМЕНИТЬ\r\n" +
		"       /ip firewall raw remove [find comment=\"Zentrix CSL: drop bruteforce\"]\r\n" +
		"       /ip firewall address-list remove [find list=BL comment~\"^Zentrix CSL\"]\r\n" +
		"(записи списка BL, добавленные вручную, останутся).\r\n" +
		"Чтобы адрес больше не попадал в список, нажмите «Исключить» у него в Zentrix CSL\r\n" +
		"(адрес добавится в «Не считать атакой»).\r\n\r\n" +
		"ВАЖНО\r\n" +
		"Блокировка адресов — дополнительная мера. Главное: не публикуйте RDP в интернет (только через VPN),\r\n" +
		"включите блокировку учётных записей после нескольких неудачных попыток, используйте сложные пароли.\r\n"
	return t
}

// ------------------------------------------------------------ API

// apiBlacklist: GET security/blacklist[.rsc|.txt|.zip]?client=&timeout=
func (a *App) apiBlacklist(w http.ResponseWriter, r *http.Request, format string) {
	q := r.URL.Query()
	clientID := q.Get("client")
	timeoutDays, _ := strconv.Atoi(q.Get("timeout"))
	if timeoutDays < 0 || timeoutDays > 3650 {
		timeoutDays = 0
	}
	now := time.Now()
	a.mu.RLock()
	in, out := a.blacklistLocked(clientID, now)
	days := blacklistDays(a.data.Settings)
	scope, file := "all clients", "netmonitor-blacklist-all"
	scopeRu := "все клиенты"
	if c := a.findClient(clientID); c != nil {
		scope, scopeRu = c.Name, "клиент "+c.Name
		file = "netmonitor-blacklist-" + strings.ToLower(strings.ReplaceAll(rosSafe(c.Name, 40), " ", "-"))
	}
	a.mu.RUnlock()
	if in == nil {
		in = []*BlackEntry{}
	}
	if out == nil {
		out = []*BlackEntry{}
	}
	attach := func(name, ctype string, data []byte) {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Write(data)
	}
	switch format {
	case "rsc":
		attach(file+".rsc", "text/plain; charset=us-ascii", []byte(mikrotikScript(in, scope, timeoutDays, now)))
	case "txt":
		attach(file+".txt", "text/plain; charset=us-ascii", []byte(blacklistText(in)))
	case "zip":
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		add := func(name, body string) {
			h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now}
			if f, err := zw.CreateHeader(h); err == nil {
				f.Write([]byte(body))
			}
		}
		// the script keeps one name inside the archive: the instruction
		// refers to /import file-name=netmonitor-blacklist.rsc
		add("netmonitor-blacklist.rsc", mikrotikScript(in, scope, timeoutDays, now))
		add("blacklist.txt", blacklistText(in))
		add("ИНСТРУКЦИЯ.txt", "\xef\xbb\xbf"+blacklistInstruction(scopeRu, len(in), days, timeoutDays, now))
		zw.Close()
		attach(file+".zip", "application/zip", buf.Bytes())
	default:
		writeJSON(w, map[string]interface{}{
			"items": in, "excluded": out, "days": days, "list": mikrotikList,
			"script": mikrotikScript(in, scope, timeoutDays, now),
		})
	}
}

// apiBlacklistExclude: POST security/blacklist/exclude {ip} — the address is
// added to «Не считать атакой» and forgotten on all servers.
func (a *App) apiBlacklistExclude(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.IP))
	if ip == nil {
		writeErr(w, 400, "неверный адрес")
		return
	}
	addr := ip.String()
	if v4 := ip.To4(); v4 != nil {
		addr = v4.String()
	}
	a.mu.Lock()
	s := &a.data.Settings
	if !matchIgnored(addr, s.SecIgnoreIPs) {
		if strings.TrimSpace(s.SecIgnoreIPs) != "" {
			s.SecIgnoreIPs = strings.TrimRight(strings.TrimSpace(s.SecIgnoreIPs), ",") + ", "
		}
		s.SecIgnoreIPs += addr
	}
	for _, rec := range a.agents {
		if rec.Sec == nil {
			continue
		}
		keep := rec.Sec.Attackers[:0]
		for _, x := range rec.Sec.Attackers {
			if x.IP != addr {
				keep = append(keep, x)
			}
		}
		rec.Sec.Attackers = keep
		if len(keep) == 0 {
			rec.Sec.Attackers = nil
		}
	}
	a.logLocked("info", "", "Чёрный список: адрес "+addr+" исключён (добавлен в «Не считать атакой»)", "")
	a.mu.Unlock()
	a.requestSave()
	a.requestAgentSave()
	writeJSON(w, map[string]bool{"ok": true})
}
