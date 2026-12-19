package agent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Local security log of the server (agents 1.0.33+).
//
// Every security notification the agent detects is written to
// %ProgramData%\NetMonitorAgent\seclog\YYYY-MM-DD.log — one file per day,
// one line per notification, readable in Notepad:
//
//	2026-12-02T19:47:16+03:00 <TAB> warning <TAB> brute <TAB> 185.1.2.3 <TAB> <hidden by> <TAB> text
//
// The files are kept SecSettings.LogDays days (set in Zentrix CSL for every
// server individually). The log is read on the server with
// «NetMonitorAgent.exe seclog» and from Zentrix CSL (Reply.SecLog →
// Report.SecLog). Notifications hidden by noise filters are written too
// (column 5 = the filter), so nothing is lost: hidden is not deleted.
//
// The folder inherits the protection of the agent folder (A-12): only SYSTEM
// and administrators.

const (
	secLogMaxEntries = 10000
	secLogDefaultMax = 3000
	secLogMaxText    = 1000 // runes per entry
)

type secLog struct {
	mu       sync.Mutex
	dir      string
	keepDays int
	prunedAt time.Time
}

func newSecLog(dir string) *secLog {
	return &secLog{dir: dir, keepDays: report.DefaultSecLogDays}
}

// SecLogDir is the folder of the local security log.
func SecLogDir() string { return filepath.Join(Dir(), "seclog") }

func (l *secLog) setKeep(days int) {
	if days <= 0 {
		days = report.DefaultSecLogDays
	}
	if days > 3650 {
		days = 3650
	}
	l.mu.Lock()
	changed := l.keepDays != days
	l.keepDays = days
	l.mu.Unlock()
	if changed {
		l.prune(time.Now(), true)
	}
}

func secLogField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' || r < 0x20 {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > secLogMaxText {
		s = string(r[:secLogMaxText]) + "…"
	}
	return s
}

func secLogLine(e report.SecLogEntry) string {
	return strings.Join([]string{e.Time.Local().Format(time.RFC3339), secLogField(e.Sev), secLogField(e.Kind),
		secLogField(e.Subj), secLogField(e.Hidden), secLogField(e.Text)}, "\t") + "\r\n"
}

func parseSecLogLine(line string) (report.SecLogEntry, bool) {
	f := strings.SplitN(strings.TrimRight(line, "\r\n"), "\t", 6)
	if len(f) != 6 {
		return report.SecLogEntry{}, false
	}
	t, err := time.Parse(time.RFC3339, f[0])
	if err != nil {
		return report.SecLogEntry{}, false
	}
	return report.SecLogEntry{Time: t.UTC(), Sev: f[1], Kind: f[2], Subj: f[3], Hidden: f[4], Text: f[5]}, true
}

// write appends entries to the files of their days.
func (l *secLog) write(entries []report.SecLogEntry) {
	if len(entries) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return
	}
	byDay := map[string][]string{}
	var days []string
	for _, e := range entries {
		d := e.Time.Local().Format("2006-01-02")
		if _, ok := byDay[d]; !ok {
			days = append(days, d)
		}
		byDay[d] = append(byDay[d], secLogLine(e))
	}
	for _, d := range days {
		f, err := os.OpenFile(filepath.Join(l.dir, d+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			continue
		}
		for _, ln := range byDay[d] {
			f.WriteString(ln)
		}
		f.Close()
	}
}

// prune removes the files of days older than the retention (once an hour).
func (l *secLog) prune(now time.Time, force bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !force && now.Sub(l.prunedAt) < time.Hour {
		return
	}
	l.prunedAt = now
	cutoff := now.AddDate(0, 0, -l.keepDays).Format("2006-01-02")
	ents, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".log") || len(n) != len("2006-01-02.log") {
			continue
		}
		if _, err := time.Parse("2006-01-02", strings.TrimSuffix(n, ".log")); err != nil {
			continue
		}
		if strings.TrimSuffix(n, ".log") < cutoff {
			os.Remove(filepath.Join(l.dir, n))
		}
	}
}

// read returns the entries of the last days, newest first.
func (l *secLog) read(days int, hidden bool, max int, now time.Time) *report.SecLogData {
	if days <= 0 {
		days = 7
	}
	if max <= 0 {
		max = secLogDefaultMax
	}
	if max > secLogMaxEntries {
		max = secLogMaxEntries
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	d := &report.SecLogData{Days: days, KeepDays: l.keepDays, Path: l.dir, Entries: []report.SecLogEntry{}}
	from := now.AddDate(0, 0, -days)
	ents, err := os.ReadDir(l.dir)
	if err != nil {
		if !os.IsNotExist(err) {
			d.Error = err.Error()
		}
		return d
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() && strings.HasSuffix(n, ".log") && strings.TrimSuffix(n, ".log") >= from.Local().Format("2006-01-02") {
			names = append(names, n)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, n := range names {
		f, err := os.Open(filepath.Join(l.dir, n))
		if err != nil {
			d.Error = err.Error()
			continue
		}
		var day []report.SecLogEntry
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			e, ok := parseSecLogLine(sc.Text())
			if !ok || e.Time.Before(from) {
				continue
			}
			if e.Hidden != "" {
				d.Hidden++
				if !hidden {
					continue
				}
			}
			day = append(day, e)
		}
		f.Close()
		for i := len(day) - 1; i >= 0; i-- {
			d.Total++
			if len(d.Entries) < max {
				d.Entries = append(d.Entries, day[i])
			} else {
				d.Truncated = true
			}
		}
	}
	return d
}

// ReadSecLog: «NetMonitorAgent.exe seclog» on the server.
func ReadSecLog(days int, hidden bool) *report.SecLogData {
	l := newSecLog(SecLogDir())
	if st, err := loadSecLogState(filepath.Join(Dir(), "seclog-state.json")); err == nil && st.KeepDays > 0 {
		l.keepDays = st.KeepDays
	}
	return l.read(days, hidden, secLogMaxEntries, time.Now())
}

// ---------------------------------------------------------------- notifications

// secLogState: what has already been written (survives restarts).
type secLogState struct {
	EventCursor  time.Time         `json:"eventCursor,omitempty"`
	LogonCursor  time.Time         `json:"logonCursor,omitempty"`
	CanaryCursor time.Time         `json:"canaryCursor,omitempty"`
	Brute        map[string]int64  `json:"brute,omitempty"` // address -> hour (unix) of the last entry
	Admins       []string          `json:"admins,omitempty"`
	AdminsBase   bool              `json:"adminsBase,omitempty"`
	Shadows      int               `json:"shadows"`
	ShadowsOld   int               `json:"shadowsOld,omitempty"` // of them older than 3 days (agents 1.0.48+)
	Ransom       map[string]string `json:"ransom,omitempty"`     // folder -> day of the last entry
	Threats      map[string]string `json:"threats,omitempty"`    // finding key -> day of the last entry
	KeepDays     int               `json:"keepDays,omitempty"`
}

func loadSecLogState(path string) (*secLogState, error) {
	st := &secLogState{Shadows: -1}
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(b, st)
	return st, err
}

func (st *secLogState) save(path string) {
	b, _ := json.MarshalIndent(st, "", "  ")
	os.MkdirAll(filepath.Dir(path), 0o700)
	writeFileAtomic(path, b, 0o600)
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) {
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, mode) == nil {
		if os.Rename(tmp, path) != nil {
			os.Remove(tmp)
		}
	}
}

func secIgnored(ip, list string) bool {
	n := strings.ToLower(strings.TrimSpace(ip))
	for _, p := range strings.Split(list, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || n == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(n, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if n == p {
			return true
		}
	}
	return false
}

func orDashA(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func logonKind(t int) string {
	switch t {
	case 10:
		return "RDP"
	case 3:
		return "по сети"
	case 8:
		return "открытым паролем"
	case 2:
		return "локально"
	}
	return fmt.Sprintf("тип %d", t)
}

// secNotes turns the OS part of a security report into log entries
// (each notification once) and updates st.
func secNotes(r *report.SecReport, o report.SecSettings, st *secLogState, now time.Time) []report.SecLogEntry {
	if r == nil {
		return nil
	}
	var out []report.SecLogEntry
	add := func(t time.Time, sev, kind, subj, text string, by *report.SecFilter) {
		if t.IsZero() {
			t = now
		}
		e := report.SecLogEntry{Time: t.UTC(), Sev: sev, Kind: kind, Subj: subj, Text: text}
		if by != nil {
			e.Hidden = filterLabel(by)
		}
		out = append(out, e)
	}
	thr := o.FailsPerHour
	if thr <= 0 {
		thr = 20
	}

	// 1. password guessing: an entry per address per hour
	if st.Brute == nil {
		st.Brute = map[string]int64{}
	}
	for _, f := range r.Attacks {
		if f.Count < thr || (f.IP != "" && secIgnored(f.IP, o.IgnoreIPs)) {
			continue
		}
		key := f.IP
		if key == "" {
			key = "ws:" + f.Workstation
		}
		last := f.Last
		if last.IsZero() {
			last = now
		}
		hour := last.Truncate(time.Hour).Unix()
		if st.Brute[key] == hour {
			continue
		}
		st.Brute[key] = hour
		rdp := false
		var types []string
		for _, t := range f.Types {
			rdp = rdp || t == 10
			types = append(types, logonKind(t))
		}
		src := f.IP
		if src == "" {
			src = "адрес не записан"
		}
		if f.Workstation != "" {
			src += " (" + f.Workstation + ")"
		}
		sev, what := "warning", "Подбор паролей"
		if f.Count >= 10*thr {
			sev = "critical"
		}
		local := f.IP == "" || isLocalIP(f.IP)
		if local && !rdp && len(f.Users) <= 2 {
			sev, what = "info", "Неудачные входы (вероятно, сохранён старый пароль)"
		}
		text := fmt.Sprintf("%s с %s: %d попыток за час (%s)", what, src, f.Count, strings.Join(types, ", "))
		if len(f.Users) > 0 {
			text += "; учётные записи: " + strings.Join(f.Users, ", ")
		}
		add(last, sev, "brute", f.IP, text, report.SecFailFilter(o.Filters, f))
	}
	for k, h := range st.Brute { // forget addresses quiet for a day
		if now.Unix()-h > 26*3600 {
			delete(st.Brute, k)
		}
	}

	// 2. remote logons (RDP; network logons from attacking addresses)
	newest := st.LogonCursor
	for _, l := range r.Logons {
		if !l.Time.After(st.LogonCursor) {
			continue
		}
		if l.Time.After(newest) {
			newest = l.Time
		}
		if l.AfterFails > 0 {
			add(l.Time, "critical", "logon", l.IP, fmt.Sprintf("Успешный вход %s с адреса %s (%s) после %d неудачных попыток с этого адреса за час. Возможно, пароль подобран: смените пароль, завершите сеансы, заблокируйте адрес.",
				l.User, l.IP, logonKind(l.Type), l.AfterFails), nil)
		} else {
			add(l.Time, "info", "logon", l.IP, fmt.Sprintf("Удалённый вход %s: %s с адреса %s", logonKind(l.Type), l.User, orDashA(l.IP)), report.SecLogonFilter(o.Filters, l))
		}
	}
	st.LogonCursor = newest

	// 3. discrete events of the Security / System / Defender logs and the
	// bait files (separate cursors: bait events arrive every minute)
	newestEv, newestCanary := st.EventCursor, st.CanaryCursor
	for _, e := range r.Events {
		if e.Kind == "canary" {
			if !e.Time.After(st.CanaryCursor) {
				continue
			}
			if e.Time.After(newestCanary) {
				newestCanary = e.Time
			}
		} else {
			if !e.Time.After(st.EventCursor) {
				continue
			}
			if e.Time.After(newestEv) {
				newestEv = e.Time
			}
		}
		by := report.SecEventFilter(o.Filters, e)
		switch e.Kind {
		case "canary":
			add(e.Time, "critical", e.Kind, e.FilterFields()[0], "Контрольный файл-приманка: "+e.Detail+". Так ведут себя программы-шифровальщики.", by)
		case "lockout":
			add(e.Time, "info", e.Kind, e.User, fmt.Sprintf("Заблокирована учётная запись %s (компьютер, откуда входили: %s)", e.User, orDashA(e.Detail)), by)
		case "user-created":
			add(e.Time, "warning", e.Kind, e.User, fmt.Sprintf("Создана учётная запись %s, кем: %s", e.User, orDashA(e.By)), by)
		case "group-add":
			sev := "info"
			if report.SecAdminSID(e.SID) {
				sev = "critical"
			} else if s := strings.ToUpper(e.SID); s == "S-1-5-32-555" || s == "S-1-5-32-578" {
				sev = "warning"
			}
			add(e.Time, sev, e.Kind, e.User, fmt.Sprintf("%s добавлен в группу %s, кем: %s", e.User, e.Group, orDashA(e.By)), by)
		case "log-cleared":
			sev := "warning"
			if e.ID == 1102 {
				sev = "critical"
			}
			add(e.Time, sev, e.Kind, e.Detail, fmt.Sprintf("Очищен журнал %s, кем: %s", orDashA(e.Detail), orDashA(e.By)), by)
		case "av":
			sev := "warning"
			txt := "Антивирус обнаружил угрозу: " + e.Detail
			if e.Sev >= 3 {
				sev = "critical"
				txt = "Антивирус обнаружил критическую угрозу: " + e.Detail
			}
			add(e.Time, sev, e.Kind, e.Detail, txt, by)
		case "service":
			name := e.Detail
			if i := strings.Index(name, ": "); i > 0 {
				name = name[:i]
			}
			add(e.Time, "info", e.Kind, name, fmt.Sprintf("Установлена служба %s (учётная запись %s)", e.Detail, orDashA(e.User)), by)
		default:
			add(e.Time, "info", e.Kind, e.User, fmt.Sprintf("Событие %s %d: %s %s", e.Kind, e.ID, e.User, e.Detail), by)
		}
	}
	st.EventCursor, st.CanaryCursor = newestEv, newestCanary

	// 4. administrators: compared with the previous list (cannot be hidden)
	if r.AdminsOK && len(r.Admins) > 0 {
		var cur []string
		for _, m := range r.Admins {
			cur = append(cur, m.Group+"|"+m.Name)
		}
		sort.Strings(cur)
		if !st.AdminsBase {
			st.Admins, st.AdminsBase = cur, true
			out = append(out, report.SecLogEntry{Time: now.UTC(), Sev: "info", Kind: "admins", Text: fmt.Sprintf("Запомнен список администраторов: %d (%s)", len(cur), strings.Join(adminNames(cur), ", "))})
		} else {
			old := map[string]bool{}
			for _, k := range st.Admins {
				old[strings.ToLower(k)] = true
			}
			now2 := map[string]bool{}
			for _, k := range cur {
				now2[strings.ToLower(k)] = true
				if !old[strings.ToLower(k)] {
					g, n := splitAdmin(k)
					out = append(out, report.SecLogEntry{Time: now.UTC(), Sev: "critical", Kind: "admins", Subj: n, Text: "Новый администратор: " + n + " (группа «" + g + "»)"})
				}
			}
			for _, k := range st.Admins {
				if !now2[strings.ToLower(k)] {
					g, n := splitAdmin(k)
					out = append(out, report.SecLogEntry{Time: now.UTC(), Sev: "info", Kind: "admins", Subj: n, Text: "Удалён из группы «" + g + "»: " + n})
				}
			}
			st.Admins = cur
		}
	}

	// 5. shadow copies and signs of ransomware (cannot be hidden)
	// Backup programs create shadow copies for the time of a backup and
	// delete them: critical only together with signs of ransomware (as in
	// Zentrix CSL, admin/security.go).
	if r.Shadows >= 0 {
		if st.Shadows > 0 && r.Shadows == 0 {
			e := report.SecLogEntry{Time: now.UTC(), Sev: "info", Kind: "shadows", Text: fmt.Sprintf("Теневые копии удалены: было %d, давних (старше 3 дней) среди них не было — так обычно работает программа резервного копирования. Признаков шифровальщика нет.", st.Shadows)}
			switch {
			case len(r.Ransom) > 0 || hasRansomThreat(r.Threats):
				e.Sev, e.Text = "critical", fmt.Sprintf("Удалены все теневые копии (было %d) — одновременно с признаками шифровальщика.", st.Shadows)
			case st.ShadowsOld > 0:
				e.Sev, e.Text = "warning", fmt.Sprintf("Удалены все теневые копии, в том числе созданные больше 3 дней назад (было %d, давних %d). Если это не вы — проверьте, кто входил на сервер.", st.Shadows, st.ShadowsOld)
			}
			out = append(out, e)
		}
		st.Shadows, st.ShadowsOld = r.Shadows, r.ShadowsOld
	}
	if st.Ransom == nil {
		st.Ransom = map[string]string{}
	}
	today := now.Local().Format("2006-01-02")
	for _, x := range r.Ransom {
		if st.Ransom[x.Folder] == today {
			continue
		}
		st.Ransom[x.Folder] = today
		text := "Признаки шифровальщика в папке " + x.Folder + ":"
		if len(x.Notes) > 0 {
			text += " записки о выкупе " + strings.Join(x.Notes, ", ") + ";"
		}
		if x.EncFiles > 0 {
			text += fmt.Sprintf(" файлов с расширениями шифровальщиков: %d (%s);", x.EncFiles, strings.Join(x.Samples, ", "))
		}
		if x.Garbled > 0 {
			text += fmt.Sprintf(" недавно изменённых документов с зашифрованным содержимым: %d (%s);", x.Garbled, strings.Join(x.GarbledSamples, ", "))
		}
		if x.NewExtFiles > 0 {
			text += fmt.Sprintf(" файлов с новым расширением .%s: %d", x.NewExt, x.NewExtFiles)
		}
		text = strings.TrimSuffix(text, ";")
		out = append(out, report.SecLogEntry{Time: now.UTC(), Sev: "critical", Kind: "ransom", Subj: x.Folder, Text: text})
	}
	for k, d := range st.Ransom {
		if d != today {
			delete(st.Ransom, k)
		}
	}

	// 6. behaviour and signs of malware (threat.go): an event once, a lasting
	// state once a day; signs of ransomware and credential theft cannot be
	// hidden by filters
	if st.Threats == nil {
		st.Threats = map[string]string{}
	}
	yesterday := now.Local().AddDate(0, 0, -1).Format("2006-01-02")
	for _, t := range r.Threats {
		if d, ok := st.Threats[t.Key]; ok && (t.Event || d == today) {
			continue
		}
		st.Threats[t.Key] = today
		text := ThreatText(t)
		when := now
		if t.Event {
			when = t.Time
		}
		add(when, t.Sev, "threat", firstNonEmpty(t.Path, t.Proc, t.Key), text, report.ThreatFilter(o.Filters, t))
	}
	for k, d := range st.Threats {
		if d != today && d != yesterday {
			delete(st.Threats, k)
		}
	}
	return out
}

// ThreatKindName: what the finding means, in words.
func ThreatKindName(kind string) string {
	switch kind {
	case "miner":
		return "Майнер"
	case "ransomware":
		return "Шифровальщик"
	case "ddos":
		return "DDoS-бот"
	case "scan":
		return "Сканирование сети / червь"
	case "spam":
		return "Спам-бот"
	case "masquerade":
		return "Маскировка под системный процесс"
	case "lolbin":
		return "Подозрительная команда"
	case "credential":
		return "Кража паролей"
	case "tamper":
		return "Отключение защиты"
	case "exploit":
		return "Эксплойт"
	case "persist":
		return "Автозагрузка"
	case "script":
		return "Неизвестный скрипт"
	case "access":
		return "Отказ в доступе"
	}
	return "Подозрительная активность"
}

// ThreatText is the log line of a finding.
func ThreatText(t report.ThreatFinding) string {
	s := ThreatKindName(t.Kind) + ": " + t.Title
	if t.Detail != "" {
		s += ". " + t.Detail
	}
	if t.PID > 0 && !strings.Contains(s, "PID") {
		s += fmt.Sprintf(" [PID %d]", t.PID)
	}
	return s
}

func splitAdmin(k string) (string, string) {
	if i := strings.Index(k, "|"); i >= 0 {
		return k[:i], k[i+1:]
	}
	return "", k
}

func adminNames(list []string) []string {
	var out []string
	for _, k := range list {
		_, n := splitAdmin(k)
		out = append(out, n)
	}
	return out
}

func filterLabel(f *report.SecFilter) string {
	if f.Note != "" {
		return f.Note
	}
	if f.Match == "" {
		return "фильтр: все «" + f.Kind + "»"
	}
	return "фильтр: " + f.Match
}

// isLocalIP: private, loopback, link-local and CGNAT addresses.
func isLocalIP(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xC0 == 64 {
		return true
	}
	return false
}

// hasRansomThreat: a ransomware finding (commands deleting copies, …).
func hasRansomThreat(l []report.ThreatFinding) bool {
	for _, t := range l {
		if t.Kind == "ransomware" {
			return true
		}
	}
	return false
}
