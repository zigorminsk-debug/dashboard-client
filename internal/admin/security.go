package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Security of the client servers (agents 1.0.10+, see agent/security*.go):
//   - password guessing: failed logons of the last hour grouped by address
//     (Security log 4625, RDP log 140); an address with at least
//     Settings.SecFailsPerHour failures is an attack, except addresses in
//     the local network that try one or two accounts over the network —
//     that is usually a saved old password (a mapped drive, a phone);
//   - a successful logon from an attacking address — critical;
//   - new administrators: the members of the administrator groups are
//     compared with the list of the previous report (the first report is
//     the baseline), plus the events "member added to a group";
//   - new accounts, cleared logs, antivirus detections, mass lockouts;
//   - ransomware: a tripped bait file, ransom notes / encrypted files in the
//     shared folders, all shadow copies deleted;
//   - new devices in the network (lan.go), optionally for all clients.

const defaultSecFails = 20

// SecState is the security state of an agent kept by the server.
type SecState struct {
	Last        *report.SecReport  `json:"last,omitempty"`
	Admins      []report.SecMember `json:"admins,omitempty"` // members of the admin groups seen last time
	AdminsBase  bool               `json:"adminsBase,omitempty"`
	EventCursor time.Time          `json:"eventCursor,omitempty"`
	LogonCursor time.Time          `json:"logonCursor,omitempty"`
	// CanaryCursor: bait file events arrive in seconds, the Security log
	// every few minutes — separate cursors, so that one does not skip the other.
	CanaryCursor time.Time `json:"canaryCursor,omitempty"`
	Shadows      int       `json:"shadows"`
	// ShadowsOld: of them created more than 3 days ago (agents 1.0.48+,
	// ShadowAges); ShadowDropAt: all copies disappeared; ShadowGone: the
	// deleted copies included long-lived ones and no copy has appeared
	// since — the «shadowsgone» check (shadowsGone).
	ShadowAges   bool      `json:"shadowAges,omitempty"`
	ShadowsOld   int       `json:"shadowsOld,omitempty"`
	ShadowDropAt time.Time `json:"shadowDropAt,omitempty"`
	ShadowGone   bool      `json:"shadowGone,omitempty"`
	Journal      []SecNote `json:"journal,omitempty"` // the last 30 days
	// Attackers: public addresses that guessed passwords on this server,
	// kept Settings.SecBlacklistDays after the last attempt (blacklist.go).
	Attackers []SecAttacker `json:"attackers,omitempty"`
	// ThreatSeen: findings of the agent already reported (threats.go);
	// ActAt: the time of the last activity stored in the history.
	ThreatSeen map[string]time.Time `json:"threatSeen,omitempty"`
	ActAt      time.Time            `json:"actAt,omitempty"`
	// AvSeen (1.0.151): антивирусные находки, уже отмеченные за сутки.
	// Defender повторяет детект при каждом запуске того же скрипта — раньше
	// каждая порция событий 1116 давала новую тревогу и запись журнала
	// (стена «За сутки: Антивирус обнаружил угрозы…» на странице агента).
	// Ключ — avThreatID (имя угрозы + путь), значение — день и счётчик
	// повторов за эти сутки (счётчик уходит в сообщение тревоги).
	AvSeen map[string]AvSeenDay `json:"avSeen,omitempty"`
	// Scripts (1.0.128): script executions seen on this server — the
	// «Скрипты» list of the card; the allowlist itself is Settings.ScriptAllow.
	Scripts map[string]*ScriptSeen `json:"scripts,omitempty"`
	// Access (1.0.129): повторные отказы в доступе к файлам и папкам,
	// агрегированные по пользователю и объекту; Shares/SharesAt — инвентарь
	// общих папок с пользователями, имеющими доступ.
	Access   map[string]*AccessSeen `json:"access,omitempty"`
	Shares   []report.SecShare      `json:"shares,omitempty"`
	SharesAt time.Time              `json:"sharesAt,omitempty"`
	// Tasks/TasksAt (1.0.132): инвентарь заданий планировщика (Windows —
	// Get-ScheduledTask, Linux — cron/systemd); diff даёт тревоги о новых и
	// изменённых заданиях (persistence шифровальщика).
	Tasks   []report.SecTask `json:"tasks,omitempty"`
	TasksAt time.Time        `json:"tasksAt,omitempty"`
	// TasksErr (41/2): текст ошибки сбора инвентаря (агент прислал TINF —
	// упали и cmdlet, и COM-фолбэк); вкладка «Шедулер» отвечает
	// reason=tasks-error с этим текстом вместо загадочного no-inventory.
	TasksErr string `json:"tasksErr,omitempty"`
}

// ScriptSeen: one script of the «Скрипты» list (kind=script findings).
type ScriptSeen struct {
	Path   string    `json:"path"`
	Hash   string    `json:"hash,omitempty"`
	Parent string    `json:"parent,omitempty"`
	Sev    string    `json:"sev"` // the most severe execution seen
	// Own: служебные скрипты самой панели (nm-ps-*, nm-psas-*; 1.0.230) —
	// одна строка «Скриптов», тревоги не поднимают.
	Own   bool      `json:"own,omitempty"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Count int       `json:"count"`
}

// ScriptView: a seen script with its allowlist state for the card.
type ScriptView struct {
	ScriptSeen
	Allowed bool   `json:"allowed"`
	AllowID string `json:"allowId,omitempty"`
}

// SecNote is an entry of the security journal of an agent.
type SecNote struct {
	Time time.Time `json:"time"`
	Sev  string    `json:"sev"` // info | warning | critical
	Kind string    `json:"kind"`
	Text string    `json:"text"`
}

// AvSeenDay: день последнего отмеченного детекта и число повторов за этот день.
type AvSeenDay struct {
	Day string `json:"day"` // 2006-01-02
	N   int    `json:"n"`
}

// avThreatID: стабильный идентификатор антивирусной находки для ключа тревоги —
// нормализованное «имя угрозы + путь» в коротком hex. Пока Defender повторяет
// один и тот же детект, ключ совпадает: тревога обновляется счётчиком, а не
// плодится новая, и журнал получает одну запись в сутки.
func avThreatID(detail string) string {
	s := strings.ToLower(strings.Join(strings.Fields(detail), " "))
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// avOwnScriptRe: служебный скрипт самой панели (nm-ps-*/nm-psas-* —
// уникальные имена с миллиардным UnixNano, совпадение с чужим файлом
// маловероятно). Касперский помечал такие файлы как вредоносный скрипт,
// пока панель не перестала писать их на диск (1.0.231: запуск PowerShell
// по stdin); старые агенты и уже сработавшие политики KES ещё встречаются.
var avOwnScriptRe = regexp.MustCompile(`(?i)nm-(ps|psas)-\d+(-run)?\.ps1`)

func avOwnScript(detail string) bool {
	return avOwnScriptRe.MatchString(detail)
}


func secFailThreshold(s Settings) int {
	if s.SecFailsPerHour <= 0 {
		return defaultSecFails
	}
	return s.SecFailsPerHour
}

// secPrivileged: SIDs of the groups whose new members get an alert;
// critical = full control of the server or domain.
func secPrivileged(sid, group string) (bool, bool) {
	sid = strings.ToUpper(strings.TrimSpace(sid))
	switch sid {
	case "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-551":
		return true, true // Administrators, Account/Server/Backup Operators
	case "S-1-5-32-555", "S-1-5-32-578":
		return true, false // Remote Desktop Users, Hyper-V Administrators
	}
	for _, rid := range []string{"-512", "-518", "-519", "-520"} {
		if strings.HasPrefix(sid, "S-1-5-21-") && strings.HasSuffix(sid, rid) {
			return true, true // Domain/Schema/Enterprise Admins, Group Policy Creator Owners
		}
	}
	if sid == "" { // older systems: by name
		g := strings.ToLower(group)
		for _, w := range []string{"administrators", "администраторы", "domain admins", "администраторы домена", "enterprise admins"} {
			if strings.HasSuffix(g, w) {
				return true, true
			}
		}
	}
	return false, false
}

// isPrivateIP: local network addresses (also link-local and CGNAT).
func isPrivateIP(s string) bool {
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

// secAttackKind classifies failures from one address: "" — below the
// threshold or ignored, "stale" — probably a saved old password, "attack".
func secAttackKind(f report.SecFail, thr int, ignore string) string {
	if f.Count < thr {
		return ""
	}
	if f.IP != "" && matchIgnored(f.IP, ignore) {
		return ""
	}
	rdp := false
	for _, t := range f.Types {
		if t == 10 {
			rdp = true
		}
	}
	local := f.IP == "" || isPrivateIP(f.IP)
	if local && !rdp && len(f.Users) <= 2 {
		return "stale"
	}
	return "attack"
}

func secTypes(types []int) string {
	var out []string
	for _, t := range types {
		switch t {
		case 10:
			out = append(out, "RDP")
		case 3:
			out = append(out, "сеть/NLA")
		case 8:
			out = append(out, "открытый пароль")
		}
	}
	return strings.Join(out, ", ")
}

func secSource(f report.SecFail) string {
	s := f.IP
	if s == "" {
		s = "адрес не записан"
	}
	if f.Workstation != "" {
		s += " (" + f.Workstation + ")"
	}
	return s
}

func (st *SecState) note(now time.Time, sev, kind, text string) {
	st.Journal = append(st.Journal, SecNote{Time: now, Sev: sev, Kind: kind, Text: text})
	keep := st.Journal[:0]
	for _, n := range st.Journal {
		if now.Sub(n.Time) < 30*24*time.Hour {
			keep = append(keep, n)
		}
	}
	st.Journal = keep
	if len(st.Journal) > 300 {
		st.Journal = st.Journal[len(st.Journal)-300:]
	}
}

func (a *App) secOffFor(clientID string, s Settings) bool {
	if s.SecOff {
		return true
	}
	c := a.findClient(clientID)
	return c != nil && c.SecOff
}

// splitWatchPaths: control paths from the settings textarea — one per line
// (also ';' as a separator; commas would break Windows paths). 1.0.168.
func splitWatchPaths(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// secSettingsFor are the options sent to the agent.
func (a *App) secSettingsFor(c *Client, s Settings, rec *AgentRec) *report.SecSettings {
	o := &report.SecSettings{Off: s.SecOff, CanaryOff: s.SecCanaryOff, ThreatOff: s.SecThreatOff, ProcAudit: s.SecProcAudit && !s.SecThreatOff,
		LogDays: secLogKeepFor(rec, s), FailsPerHour: secFailThreshold(s), IgnoreIPs: s.SecIgnoreIPs,
		Filters: secFiltersFor(rec, s), WatchPaths: splitWatchPaths(s.SecWatchPaths)}
	if c != nil {
		o.Off = o.Off || c.SecOff
		o.CanaryOff = o.CanaryOff || c.SecCanaryOff
	}
	return o
}

// analyzeSecurityLocked turns the security part of a report into alerts.
// Non-one-shot alert keys are added to keep (analyzeLocked resolves the rest).
func (a *App) analyzeSecurityLocked(rec *AgentRec, s Settings, prefix, title string, keep map[string]bool, now time.Time) {
	if a.secOffFor(rec.ClientID, s) {
		return
	}
	r := rec.Report.Security
	st := rec.Sec
	if r == nil {
		// a report without the security part (agent just started or old):
		// keep the alerts of the previous data for a while
		if st != nil && st.Last != nil && now.Sub(st.Last.At) < 20*time.Minute {
			keep[prefix+"brute"], keep[prefix+"ransom"] = true, true
			for _, t := range st.Last.Threats {
				if !t.Event {
					keep[prefix+"threat:"+t.Key] = true
				}
			}
		}
		return
	}
	rec.Report.Security = nil // kept in rec.Sec.Last
	// noise filters: agents 1.0.33+ have applied them, older ones not
	report.FilterSecReport(r, secFiltersFor(rec, s))
	if st == nil {
		st = &SecState{Shadows: -1}
		rec.Sec = st
	}
	first := st.Last == nil
	st.Last = r
	a.trafficJournalLocked(rec, r) // события трафика в журнал клиента (1.0.161)
	raise := func(key, sev, t, msg string, oneShot bool) {
		if !oneShot {
			keep[key] = true
		}
		a.raiseLocked(alertSpec{Key: key, ClientID: rec.ClientID, AgentID: rec.ID, Severity: sev, Title: title + ": " + t, Message: msg, OneShot: oneShot})
	}

	// 1. password guessing
	thr := secFailThreshold(s)
	var attacks []report.SecFail
	total := 0
	for _, f := range r.Attacks {
		if secAttackKind(f, thr, s.SecIgnoreIPs) == "attack" {
			attacks = append(attacks, f)
			total += f.Count
		}
	}
	st.trackAttackers(attacks, now, blacklistDays(s))
	if len(attacks) > 0 {
		sort.Slice(attacks, func(i, j int) bool { return attacks[i].Count > attacks[j].Count })
		var parts []string
		for i, f := range attacks {
			if i == 5 {
				parts = append(parts, fmt.Sprintf("и ещё адресов: %d", len(attacks)-5))
				break
			}
			p := fmt.Sprintf("%s — %d (%s", secSource(f), f.Count, secTypes(f.Types))
			if len(f.Users) > 0 {
				p += "; учётные записи: " + strings.Join(f.Users, ", ")
			}
			parts = append(parts, p+")")
		}
		sev := "warning"
		if total >= 10*thr {
			sev = "critical"
		}
		raise(prefix+"brute", sev, fmt.Sprintf("подбор паролей (%d попыток за час)", total),
			"Неудачные входы за последний час: "+strings.Join(parts, "; ")+
				". Что сделать: не публикуйте RDP в интернет (только через VPN), заблокируйте адреса на роутере (готовый файл для MikroTik — меню «Безопасность» → «Чёрный список для MikroTik»), включите политику блокировки учётных записей, проверьте сложность паролей.", false)
	}

	// 2. a successful logon from an attacking address
	attackIP := map[string]report.SecFail{}
	for _, f := range attacks {
		if f.IP != "" {
			attackIP[f.IP] = f
		}
	}
	newestLogon := st.LogonCursor
	for _, l := range r.Logons {
		if !l.Time.After(st.LogonCursor) {
			continue
		}
		if l.Time.After(newestLogon) {
			newestLogon = l.Time
		}
		f, ok := attackIP[l.IP]
		if !ok || l.AfterFails == 0 {
			continue
		}
		msg := fmt.Sprintf("%s: вход пользователя %s с адреса %s (%s) после %d неудачных попыток с этого адреса за час. Возможно, пароль подобран! Немедленно смените пароль %s, завершите его сеансы, заблокируйте адрес и проверьте сервер.",
			l.Time.Local().Format("02.01 15:04"), l.User, l.IP, logonTypeText(l.Type), f.Count, l.User)
		st.note(now, "critical", "breach", msg)
		raise(prefix+"breach:"+l.IP+":"+strings.ToLower(l.User), "critical", "успешный вход после подбора пароля", msg, true)
	}
	st.LogonCursor = newestLogon

	// 3. discrete events (once each)
	newest, newestCanary := st.EventCursor, st.CanaryCursor
	var canary, cleared, av, lockouts []report.SecEvent
	for _, e := range r.Events {
		if e.Kind == "canary" {
			if e.Time.After(st.CanaryCursor) {
				canary = append(canary, e)
				if e.Time.After(newestCanary) {
					newestCanary = e.Time
				}
			}
			continue
		}
		if !e.Time.After(st.EventCursor) {
			continue
		}
		if e.Time.After(newest) {
			newest = e.Time
		}
		when := e.Time.Local().Format("02.01 15:04")
		switch e.Kind {
		case "log-cleared":
			cleared = append(cleared, e)
		case "av":
			av = append(av, e)
		case "lockout":
			lockouts = append(lockouts, e)
			st.note(now, "info", e.Kind, fmt.Sprintf("%s: заблокирована учётная запись %s (компьютер, откуда входили: %s)", when, e.User, orDash(e.Detail)))
		case "service":
			st.note(now, "info", e.Kind, fmt.Sprintf("%s: установлена служба %s (учётная запись %s)", when, trimRunes(e.Detail, 200), orDash(e.User)))
		case "user-created":
			msg := fmt.Sprintf("%s: создана учётная запись %s, кем: %s", when, e.User, orDash(e.By))
			st.note(now, "warning", e.Kind, msg)
			if !first && !strings.HasSuffix(e.User, "$") {
				raise(prefix+"newuser:"+strings.ToLower(e.User), "warning", "создана учётная запись "+e.User, msg+". Если это не вы и не коллеги — учётную запись мог создать злоумышленник.", true)
			}
		case "group-add":
			priv, crit := secPrivileged(e.SID, e.Group)
			msg := fmt.Sprintf("%s: %s добавлен в группу %s, кем: %s", when, e.User, e.Group, orDash(e.By))
			sev := "info"
			if priv {
				sev = "warning"
				if crit {
					sev = "critical"
				}
			}
			st.note(now, sev, e.Kind, msg)
			if priv && !first {
				raise(prefix+"newadmin:"+strings.ToLower(e.User), sev, "новый член группы "+e.Group+": "+e.User, msg+". Если это не плановое изменение — немедленно проверьте сервер.", true)
			}
		}
	}
	st.EventCursor, st.CanaryCursor = newest, newestCanary
	if len(canary) > 0 {
		var files []string
		for _, e := range canary {
			files = append(files, e.Detail)
		}
		msg := "Контрольные файлы-приманки: " + strings.Join(files, "; ") +
			". Так ведут себя программы-шифровальщики. Немедленно отключите сервер от сети (или остановите общий доступ к папкам), найдите процесс/пользователя, изменяющего файлы, проверьте резервные копии."
		st.note(now, "critical", "canary", msg)
		raise(prefix+"canary:"+newestCanary.Format(time.RFC3339Nano), "critical", "ПРИЗНАКИ ШИФРОВАЛЬЩИКА — изменён контрольный файл", msg, true)
	}
	if len(cleared) > 0 && !first {
		var logs []string
		for _, e := range cleared {
			logs = append(logs, fmt.Sprintf("%s (%s, кем: %s)", orDash(e.Detail), e.Time.Local().Format("02.01 15:04"), orDash(e.By)))
		}
		msg := "Очищены журналы Windows: " + strings.Join(logs, "; ") + ". Злоумышленники стирают журналы, чтобы скрыть следы. Если это делал не администратор — проверьте сервер."
		sev := "warning"
		for _, e := range cleared {
			if e.ID == 1102 {
				sev = "critical"
			}
		}
		st.note(now, sev, "log-cleared", msg)
		raise(prefix+"logclear:"+newest.Format(time.RFC3339Nano), sev, "очищен журнал событий", msg, true)
	} else if len(cleared) > 0 {
		st.note(now, "warning", "log-cleared", fmt.Sprintf("За сутки до подключения очищались журналы: %d", len(cleared)))
	}
	if len(av) > 0 {
		// Defender повторяет детект при каждом запуске того же скрипта: раньше
		// каждая порция событий 1116 давала новую тревогу и запись журнала —
		// стена «За сутки: Антивирус обнаружил угрозы…» на странице агента.
		// Группируем порцию по идентичности (avThreatID): за сутки одна запись
		// журнала и одна тревога, повторы — счётчик в сообщении тревоги.
		today := now.Format("2006-01-02")
		if st.AvSeen == nil {
			st.AvSeen = map[string]AvSeenDay{}
		}
		if len(st.AvSeen) > 64 { // редкая чистка: угроза на диске не меняется каждый день
			if cutoff := now.AddDate(0, 0, -7).Format("2006-01-02"); cutoff != "" {
				for k, v := range st.AvSeen {
					if v.Day < cutoff {
						delete(st.AvSeen, k)
					}
				}
			}
		}
		type avHit struct {
			detail string
			sev    int
			time   time.Time
		}
		order := []string{}
		hits := map[string]*avHit{}
		for _, e := range av {
			id := avThreatID(e.Detail)
			h, ok := hits[id]
			if !ok {
				hits[id] = &avHit{detail: e.Detail, sev: e.Sev, time: e.Time}
				order = append(order, id)
				continue
			}
			if e.Sev > h.sev {
				h.sev = e.Sev
			}
			if e.Time.After(h.time) {
				h.time = e.Time
			}
		}
		for _, id := range order {
			h := hits[id]
			s := st.AvSeen[id]
			if s.Day != today {
				s.Day, s.N = today, 0
			}
			s.N++
			st.AvSeen[id] = s
			fresh := s.N == 1
			sev := "warning"
			if h.sev >= 3 { // High/Severe по Defender: критический уровень — звук и 🔴
				sev = "critical"
			}
			detail := trimRunes(h.detail, 160)
			if avOwnScript(h.detail) {
				// Служебный скрипт самой панели — не заражение: тревога и
				// «разбор угрозы» только пугают. Вместо них — заметка
				// журнала с готовым решением (одна за сутки на сервер).
				if fresh {
					st.note(now, "info", "av", "Антивирус пометил служебный скрипт Zentrix CSL («"+detail+"»). Это операция панели (сбор данных, «PowerShell от имени администратора»), не заражение: в Kaspersky добавьте NetMonitorAgent.exe в доверенные приложения (или исключение nm-ps-*.ps1). С версии 1.0.231 панель не создаёт временные файлы скриптов — срабатка уйдёт после обновления агентов.")
				}
				continue
			}
			msg := "Антивирус обнаружил угрозы: " + detail
			if s.N > 1 {
				msg += fmt.Sprintf(" (повторов за сутки: %d)", s.N)
			}
			if fresh {
				st.note(now, sev, "av", "Антивирус обнаружил угрозы: "+detail)
			}
			// На первом отчёте находки журналируются без тревоги (baseline), но свежая
			// (< 1 ч) находка — признак идущего заражения: поднимаем и на baseline.
			if !first || h.time.After(now.Add(-time.Hour)) {
				t := "антивирус обнаружил угрозу"
				if sev == "critical" {
					t = "антивирус обнаружил критическую угрозу"
				}
				avKey := prefix + "avthreat:" + id
				full := msg + ". Проверьте, удалена ли угроза, и откуда она появилась."
				// Сколько других клиентов уже видели ту же угрозу (тот же hash
				// в ключе) — «у всех» видно прямо в тревоге: общий триггер
				// (ПО/скрипт на всех машинах) или точечное заражение.
				suffix := "avthreat:" + id
				seenCl := map[string]bool{}
				var others []string
				for _, al := range a.alerts {
					if !al.Active || al.ClientID == "" || al.ClientID == rec.ClientID || !strings.HasSuffix(al.Key, suffix) {
						continue
					}
					if !seenCl[al.ClientID] {
						seenCl[al.ClientID] = true
						n := a.clientName(al.ClientID)
						if n == "" {
							n = al.ClientID
						}
						others = append(others, n)
					}
				}
				if len(others) > 0 {
					names := strings.Join(others, ", ")
					if len(others) > 5 {
						names = strings.Join(others[:5], ", ") + fmt.Sprintf(" и ещё %d", len(others)-5)
					}
					full += fmt.Sprintf(" ⚠ Обнаружена и у других клиентов (%d): %s — если это одно ПО или скрипт, это общий триггер, а не заражение.", len(others), names)
				}
				// Повторный подъём перезаписывает сообщение — сохраняем блок
				// разбора («🔍 Разбор угрозы:» из avdiag или строку psDiag
				// «🔍 Расположение скрипта»), дописанный в тревогу.
				for _, al := range a.alerts {
					if al.Key == avKey && al.Active {
						idx := -1
						for _, m := range []string{"🔍 Разбор угрозы:", "🔍 Расположение скрипта:"} {
							if i := strings.Index(al.Message, m); i >= 0 && (idx < 0 || i < idx) {
								idx = i
							}
						}
						if idx >= 0 {
							full += " " + strings.TrimSpace(al.Message[idx:])
						}
						break
					}
				}
				raise(avKey, sev, t, full, true)
				if fresh {
					a.avDiagQueueLocked(rec.ID, avKey) // разбор Defender: статус, процесс, скрипт (4104)
				}
				// Тревоги со старым ключом «avthreat:<метка времени>» (до 1.0.151)
				// — те же детекты, они никогда не закрывались и копились. Молча
				// закрываем дубликаты с тем же detail: их заменяет новая тревога
				// со счётом повторов.
				for _, al := range a.alerts {
					if al.Active && al.Key != avKey && strings.HasPrefix(al.Key, prefix+"avthreat:") &&
						strings.Contains(al.Message, detail) {
						a.resolveLocked(al.Key, "", true)
					}
				}
			}
		}
	}
	if users := uniqueUsers(lockouts); len(users) >= 3 && !first {
		raise(prefix+"lockouts:"+newest.Format(time.RFC3339Nano), "warning", fmt.Sprintf("массовая блокировка учётных записей (%d)", len(users)),
			"Заблокированы учётные записи: "+strings.Join(users, ", ")+". Так бывает при переборе паролей по многим учётным записям (password spraying).", true)
	}

	// 4. new administrators: compare with the previous list
	if r.AdminsOK && len(r.Admins) > 0 {
		if !st.AdminsBase {
			st.Admins, st.AdminsBase = r.Admins, true
			st.note(now, "info", "admins", fmt.Sprintf("Запомнен список администраторов: %d", len(r.Admins)))
		} else {
			key := func(m report.SecMember) string { return strings.ToLower(m.Group + "|" + m.Name) }
			old := map[string]bool{}
			for _, m := range st.Admins {
				old[key(m)] = true
			}
			cur := map[string]bool{}
			for _, m := range r.Admins {
				cur[key(m)] = true
				if old[key(m)] {
					continue
				}
				msg := fmt.Sprintf("В группе «%s» появился %s. Если это не вы и не коллеги — злоумышленник мог получить права администратора: удалите учётную запись из группы, смените пароли администраторов, проверьте сервер.", m.Group, m.Name)
				st.note(now, "critical", "admins", "Новый администратор: "+m.Name+" (группа «"+m.Group+"»)")
				raise(prefix+"newadmin:"+strings.ToLower(m.Name), "critical", "новый администратор "+m.Name, msg, true)
			}
			for _, m := range st.Admins {
				if !cur[key(m)] {
					st.note(now, "info", "admins", "Удалён из группы «"+m.Group+"»: "+m.Name)
					a.logLocked("info", rec.ClientID, title+": удалён из группы «"+m.Group+"» — "+m.Name, "")
				}
			}
			st.Admins = r.Admins
		}
	}

	// 5. ransomware: shadow copies, ransom notes, encrypted files.
	// Backup programs (Veeam, Acronis, Windows Server Backup, scripts with
	// diskshadow / vssadmin) create shadow copies for the time of a backup
	// and delete them, so «all copies disappeared» alone is not a sign of
	// ransomware (1.0.48): critical only together with other signs (shadowSigns);
	// long-lived copies (older than 3 days) deleted without signs — warning;
	// temporary ones — a journal entry. What is checked instead: whether the
	// protection works (shadowsGone) and the signs themselves — the commands
	// deleting copies (process audit), bait files, ransom notes, encrypted
	// documents.
	if r.Shadows >= 0 {
		if st.Shadows > 0 && r.Shadows == 0 {
			st.ShadowDropAt = now
			hadOld := st.ShadowAges && st.ShadowsOld > 0
			switch signs := a.shadowSignsLocked(rec, r, prefix, now); {
			case signs != "":
				msg := fmt.Sprintf("Было теневых копий (предыдущих версий файлов): %d, теперь — ни одной, и одновременно: %s. Шифровальщики удаляют копии перед шифрованием. Немедленно проверьте сервер.", st.Shadows, signs)
				st.note(now, "critical", "shadows", msg)
				raise(prefix+"shadows:"+now.Format(time.RFC3339), "critical", "удалены все теневые копии и есть признаки шифровальщика", msg, true)
			case hadOld:
				msg := fmt.Sprintf("Удалены все теневые копии, в том числе созданные больше 3 дней назад (было %d, давних — %d). Признаков шифровальщика (команд удаления копий, срабатывания файлов-приманок, записок о выкупе, зашифрованных документов) нет. Если копии удалили вы или программа резервного копирования — закройте тревогу; если нет — проверьте, кто входил на сервер.", st.Shadows, st.ShadowsOld)
				st.note(now, "warning", "shadows", msg)
				raise(prefix+"shadows:"+now.Format(time.RFC3339), "warning", "удалены давние теневые копии", msg, true)
				st.ShadowGone = true
			default:
				what := "все были созданы меньше 3 дней назад"
				if !st.ShadowAges {
					what = "возраст копий агент не сообщает (агент старше 1.0.48)"
				}
				st.note(now, "info", "shadows", fmt.Sprintf("Теневые копии удалены: было %d, %s. Так работают программы резервного копирования, которые создают копию на время бэкапа. Признаков шифровальщика нет.", st.Shadows, what))
			}
		} else if st.Shadows >= 6 && r.Shadows <= st.Shadows/3 {
			st.note(now, "warning", "shadows", fmt.Sprintf("Теневых копий стало меньше: было %d, теперь %d", st.Shadows, r.Shadows))
		}
		if r.Shadows > 0 {
			st.ShadowGone = false
		}
		st.Shadows, st.ShadowAges, st.ShadowsOld = r.Shadows, r.ShadowAges, r.ShadowsOld
	}
	if st.ShadowGone && now.Sub(st.ShadowDropAt) > shadowGoneAfter {
		st.ShadowGone = false // once per deletion
		raise(prefix+"shadowsgone:"+st.ShadowDropAt.Format(time.RFC3339), "warning", "теневые копии больше не создаются",
			"С "+fmtTime(st.ShadowDropAt)+" на сервере нет ни одной теневой копии, а раньше были давние (предыдущие версии файлов). Восстановить файл после ошибки пользователя или шифровальщика будет не из чего. Проверьте расписание теневых копий (свойства диска → «Теневые копии» → «Параметры») и место под них; если защита отключена намеренно — просто закройте тревогу, она больше не повторится.", true)
	}
	if len(r.Ransom) > 0 {
		var parts []string
		for _, x := range r.Ransom {
			var sub []string
			if len(x.Notes) > 0 {
				sub = append(sub, "записки с требованием выкупа "+strings.Join(baseNames(x.Notes), ", "))
			}
			if x.EncFiles > 0 {
				sub = append(sub, fmt.Sprintf("файлов с расширениями шифровальщиков: %d (%s)", x.EncFiles, strings.Join(baseNames(x.Samples), ", ")))
			}
			if x.Garbled > 0 {
				sub = append(sub, fmt.Sprintf("недавно изменённых документов с зашифрованным содержимым: %d (%s)", x.Garbled, strings.Join(baseNames(x.GarbledSamples), ", ")))
			}
			if x.NewExtFiles > 0 {
				sub = append(sub, fmt.Sprintf("файлов, к имени которых дописано новое расширение .%s: %d", x.NewExt, x.NewExtFiles))
			}
			parts = append(parts, x.Folder+": "+strings.Join(sub, "; "))
		}
		if !st.ShadowDropAt.IsZero() && now.Sub(st.ShadowDropAt) < 6*time.Hour {
			parts = append(parts, "до этого, "+fmtTime(st.ShadowDropAt)+", были удалены все теневые копии")
		}
		raise(prefix+"ransom", "critical", "ПРИЗНАКИ ШИФРОВАЛЬЩИКА в общих папках", strings.Join(parts, "; ")+
			". Немедленно отключите сервер от сети, не перезагружайте его, свяжитесь с ответственным за безопасность; восстановление — из резервной копии.", false)
	}

	// user activity control (1.0.129): отказы в доступе и общие папки
	a.analyzeUserActLocked(st, r, now)

	// scheduled tasks (1.0.132): инвентарь заданий планировщика — diff,
	// тревоги о новых/изменённых заданиях и заметки журнала
	a.analyzeTasksLocked(st, r, prefix, raise, now)

	// 6. signs of malware found by the agent's rules (threats.go)
	if !s.SecThreatOff {
		r.Threats = ownCmdThreats(rec, r.Threats, st, now) // av-off и RustDesk из панели — не тревога (1.0.163, 1.0.232)
		a.analyzeThreatsLocked(st, r, prefix, s.ScriptAllow, raise, now)
	}
}

func baseNames(paths []string) []string {
	var out []string
	for _, p := range paths {
		if i := strings.LastIndexAny(p, `\/`); i >= 0 {
			p = p[i+1:]
		}
		out = append(out, p)
	}
	return out
}

func uniqueUsers(ev []report.SecEvent) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range ev {
		k := strings.ToLower(e.User)
		if e.User != "" && !seen[k] {
			seen[k] = true
			out = append(out, e.User)
		}
	}
	return out
}

func logonTypeText(t int) string {
	switch t {
	case 10:
		return "RDP"
	case 3:
		return "по сети"
	case 2:
		return "локально"
	}
	return fmt.Sprintf("тип %d", t)
}

// ---------------------------------------------------------------- views

// SecFailView is a group of failed logons with its classification.
type SecFailView struct {
	report.SecFail
	Kind  string `json:"kind"` // attack | stale | ""
	Local bool   `json:"local"`
}

// SecView is the security summary of an agent (agent page, Reports).
type SecView struct {
	AgentID   string             `json:"agentId"`
	Host      string             `json:"host"`
	ClientID  string             `json:"clientId,omitempty"`
	Client    string             `json:"client,omitempty"`
	At        time.Time          `json:"at"`
	Off       bool               `json:"off,omitempty"`
	Status    string             `json:"status"` // ok | warn | bad | none
	Problems  []string           `json:"problems,omitempty"`
	Hints     []string           `json:"hints,omitempty"`
	Failed    int                `json:"failed"`
	Fails     []SecFailView      `json:"fails,omitempty"`
	Logons    []report.SecLogon  `json:"logons,omitempty"`
	Admins    []report.SecMember `json:"admins,omitempty"`
	AdminsOK  bool               `json:"adminsOk"`
	Shadows   int                `json:"shadows"`
	RDP       *report.SecRDP     `json:"rdp,omitempty"`
	Audit     *bool              `json:"audit,omitempty"`
	Canaries  []report.SecCanary `json:"canaries,omitempty"`
	Ransom    []report.SecRansom `json:"ransom,omitempty"`
	Journal   []SecNote          `json:"journal,omitempty"`
	Errors    []string           `json:"errors,omitempty"`
	Threshold int                `json:"threshold"`
	// Filtered: notifications of the last report hidden by noise filters;
	// Filters: the filters of this server; LogDays: the retention of its
	// local security log (seclog.go).
	Filtered int                `json:"filtered,omitempty"`
	Filters  []report.SecFilter `json:"filters"`
	LogDays  int                `json:"logDays"`
	LogOwn   bool               `json:"logOwn,omitempty"`
	// behaviour of the server (threats.go): the last activity, the findings
	// of the agent's rules and the comparison with the usual level
	Activity   *report.Activity       `json:"activity,omitempty"`
	Threats    []report.ThreatFinding `json:"threats,omitempty"`
	Anomalies  []AnomalyView          `json:"anomalies,omitempty"`
	Scripts    []ScriptView           `json:"scripts,omitempty"` // контроль исполнения скриптов (1.0.128)
	ThreatOff  bool                   `json:"threatOff,omitempty"`
	AnomalyOff bool                   `json:"anomalyOff,omitempty"`
}

// secViewLocked builds the summary; nil when the agent sent no security
// data (older agent).
func (a *App) secViewLocked(rec *AgentRec, s Settings, now time.Time) *SecView {
	v := &SecView{AgentID: rec.ID, Host: rec.Hostname, ClientID: rec.ClientID, Client: a.clientName(rec.ClientID), Threshold: secFailThreshold(s), Shadows: -1, Status: "none",
		LogDays: secLogKeepFor(rec, s), LogOwn: rec.SecLogDays > 0, Filters: []report.SecFilter{}}
	for _, f := range s.SecFilters {
		if secFilterApplies(f, rec) {
			v.Filters = append(v.Filters, f)
		}
	}
	if a.secOffFor(rec.ClientID, s) {
		v.Off = true
		return v
	}
	st := rec.Sec
	if st == nil || st.Last == nil {
		return v
	}
	r := st.Last
	v.At, v.Failed, v.Logons, v.Admins, v.AdminsOK, v.Shadows, v.RDP, v.Audit = r.At, r.FailedTotal, r.Logons, r.Admins, r.AdminsOK, r.Shadows, r.RDP, r.LogonAudit
	v.Canaries, v.Ransom, v.Errors, v.Filtered = r.Canaries, r.Ransom, r.Errors, r.Filtered
	v.Status = "ok"
	bad := func(p string) { v.Problems = append(v.Problems, p); v.Status = "bad" }
	warn := func(p string) {
		v.Problems = append(v.Problems, p)
		if v.Status == "ok" {
			v.Status = "warn"
		}
	}
	stale := now.Sub(r.At) > 30*time.Minute
	attackN, attackSum := 0, 0
	for _, f := range r.Attacks {
		k := secAttackKind(f, v.Threshold, s.SecIgnoreIPs)
		v.Fails = append(v.Fails, SecFailView{SecFail: f, Kind: k, Local: f.IP == "" || isPrivateIP(f.IP)})
		switch k {
		case "attack":
			attackN++
			attackSum += f.Count
		case "stale":
			v.Hints = append(v.Hints, fmt.Sprintf("С %s %d неудачных входов (%s) — вероятно, сохранён старый пароль (подключённый диск, телефон, служба).", secSource(f), f.Count, strings.Join(f.Users, ", ")))
		}
	}
	if attackN > 0 && !stale {
		bad(fmt.Sprintf("Подбор паролей: %d попыток за час с %d адр.", attackSum, attackN))
	}
	if len(r.Ransom) > 0 {
		bad("Признаки шифровальщика в общих папках")
	}
	tripped := 0
	for _, c := range r.Canaries {
		if c.State != "ok" && c.State != "error" {
			tripped++
		}
	}
	if tripped > 0 {
		bad(fmt.Sprintf("Сработали контрольные файлы: %d", tripped))
	}
	for _, l := range r.Logons {
		if l.AfterFails > 0 {
			for _, f := range v.Fails {
				if f.Kind == "attack" && f.IP == l.IP {
					bad("Успешный вход " + l.User + " с атакующего адреса " + l.IP)
				}
			}
		}
	}
	if r.Shadows == 0 && st.Shadows == 0 {
		v.Hints = append(v.Hints, "Нет теневых копий (предыдущих версий файлов): включите их на томах с данными — это быстрый способ восстановить файлы после ошибки или шифровальщика.")
	}
	if r.RDP != nil && r.RDP.Enabled && !r.RDP.NLA {
		warn("RDP без проверки подлинности на уровне сети (NLA)")
	}
	if r.LogonAudit != nil && !*r.LogonAudit {
		v.Hints = append(v.Hints, "Аудит неудачных входов выключен — подбор паролей виден только по журналу RDP. Включите: auditpol /set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /failure:enable")
	}
	if stale {
		warn("Данные безопасности устарели (" + humanDuration(now.Sub(r.At)) + ")")
	}
	// behaviour and signs of malware
	v.ThreatOff, v.AnomalyOff = s.SecThreatOff, s.AnomalyOff
	if r.Activity != nil && now.Sub(r.Activity.At) < 30*time.Minute {
		v.Activity = r.Activity
		if pa := r.Activity.ProcAudit; pa != nil && !s.SecThreatOff && !r.Activity.Sysmon && (!*pa || !r.Activity.CmdLineAudit) {
			h := "Команды шифровальщиков (vssadmin, wbadmin, bcdedit) выполняются за секунды — агент увидит их, только если включён аудит создания процессов с командной строкой (или установлен Sysmon). "
			if s.SecProcAudit {
				h += "Агент включает аудит сам (меню «Безопасность» → «Аудит создания процессов»); если он снова выключен — его выключает групповая политика домена: включите «Аудит создания процессов» и «Включать командную строку в события создания процессов» в политике."
			} else {
				h += "Включите «Аудит создания процессов» в меню «Безопасность» (слева, сразу под «Тревогами») — агенты включат его сами, либо: auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable и параметр реестра HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit\\ProcessCreationIncludeCmdLine_Enabled = 1. Увеличьте и размер журнала Security (например, до 256 МБ)."
			}
			v.Hints = append(v.Hints, h)
		}
	}
	if !s.SecThreatOff && !stale {
		v.Threats = r.Threats
		for _, t := range r.Threats {
			if t.Event && now.Sub(t.Time) > 24*time.Hour {
				continue
			}
			if t.Kind == "script" { // allowed scripts are inventory, not problems (1.0.128)
				if _, ok := report.ScriptAllowHit(s.ScriptAllow, t.Script, t.Hash); ok {
					continue
				}
			}
			p := threatTitle(t)
			if t.Sev == "critical" {
				bad(p)
			} else {
				warn(p)
			}
		}
	}
	// the «Скрипты» list (1.0.128): every execution counts, allowed or not
	for _, sc := range st.Scripts {
		if sc == nil || now.Sub(sc.Last) > 30*24*time.Hour {
			continue
		}
		id, allowed := report.ScriptAllowHit(s.ScriptAllow, sc.Path, sc.Hash)
		v.Scripts = append(v.Scripts, ScriptView{ScriptSeen: *sc, Allowed: allowed, AllowID: id})
	}
	// Порядок фиксированный (просьба 1.0.174): раньше сортировка по
	// последнему запуску перетасовывала строки при каждом запуске скрипта —
	// список невозможно было анализировать. Новые (без исключения) сверху,
	// внутри каждой группы — по алфавиту.
	sort.SliceStable(v.Scripts, func(i, j int) bool {
		ai, bi := v.Scripts[i].Allowed || v.Scripts[i].Own, v.Scripts[j].Allowed || v.Scripts[j].Own
		if ai != bi {
			return !ai // новые — сверху; разрешённые и свои — снизу (1.0.230)
		}
		return strings.ToLower(v.Scripts[i].Path) < strings.ToLower(v.Scripts[j].Path)
	})
	if len(v.Scripts) > 30 {
		v.Scripts = v.Scripts[:30]
	}
	if !s.AnomalyOff {
		v.Anomalies = a.agentAnomaliesLocked(rec, s, now)
		for _, x := range v.Anomalies {
			if x.Hit && a.alertActiveLocked("agent:"+rec.ID+":anomaly:"+x.Group) {
				warn("Необычно: " + anomPart(x))
			}
		}
	}
	// recent journal (7 days), newest first
	for i := len(st.Journal) - 1; i >= 0; i-- {
		n := st.Journal[i]
		if now.Sub(n.Time) > 7*24*time.Hour || len(v.Journal) >= 50 {
			break
		}
		if n.Kind == "threat" && ownScriptNoise(n.Text) {
			continue // служебные скрипты панели: мусорные записи до 1.0.230 не показываем
		}
		v.Journal = append(v.Journal, n)
		if n.Sev == "critical" && now.Sub(n.Time) < 24*time.Hour && v.Status != "bad" {
			warn("За сутки: " + trimRunes(n.Text, 140))
		}
	}
	return v
}

// LanNewView: unreviewed new devices of a client.
type LanNewView struct {
	ClientID string       `json:"clientId"`
	Client   string       `json:"client"`
	Devices  []*LanDevice `json:"devices"`
}

func (a *App) apiSecurity(w http.ResponseWriter) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s := a.data.Settings
	now := time.Now()
	items := []*SecView{}
	for _, rec := range a.agents {
		if rec.isVirtual() { // Zabbix, server hardware: no security data
			continue
		}
		items = append(items, a.secViewLocked(rec, s, now))
	}
	rank := map[string]int{"bad": 0, "warn": 1, "ok": 2, "none": 3}
	sort.Slice(items, func(i, j int) bool {
		if rank[items[i].Status] != rank[items[j].Status] {
			return rank[items[i].Status] < rank[items[j].Status]
		}
		if items[i].Client != items[j].Client {
			return items[i].Client < items[j].Client
		}
		return items[i].Host < items[j].Host
	})
	lan := []LanNewView{}
	for _, c := range a.sortedClients() {
		ls := a.lan[c.ID]
		if ls == nil {
			continue
		}
		v := LanNewView{ClientID: c.ID, Client: c.Name}
		for _, d := range ls.Devices {
			if d.New {
				v.Devices = append(v.Devices, d)
			}
		}
		if len(v.Devices) > 0 {
			lan = append(lan, v)
		}
	}
	writeJSON(w, map[string]interface{}{"items": items, "lan": lan, "threshold": secFailThreshold(s), "off": s.SecOff, "scriptAllow": s.ScriptAllow})
}

// securityText is the answer to /security in Telegram.
func (a *App) securityText() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s := a.data.Settings
	if s.SecOff {
		return "🛡 Проверки безопасности выключены в настройках"
	}
	now := time.Now()
	var bad, warn []string
	ok, none := 0, 0
	for _, rec := range a.agents {
		if rec.isVirtual() { // Zabbix, server hardware: no security data
			continue
		}
		v := a.secViewLocked(rec, s, now)
		line := html.EscapeString(a.agentTitle(rec)) + ": " + html.EscapeString(strings.Join(v.Problems, "; "))
		switch v.Status {
		case "bad":
			bad = append(bad, "🔴 "+line)
		case "warn":
			warn = append(warn, "🟡 "+line)
		case "ok":
			ok++
		default:
			none++
		}
	}
	sort.Strings(bad)
	sort.Strings(warn)
	var b strings.Builder
	b.WriteString("🛡 <b>Безопасность серверов</b>\n")
	if len(bad)+len(warn) == 0 {
		b.WriteString("🟢 Признаков атак нет")
	}
	for _, l := range append(bad, warn...) {
		b.WriteString(l + "\n")
	}
	fmt.Fprintf(&b, "\nБез замечаний: %d", ok)
	if none > 0 {
		fmt.Fprintf(&b, " · нет данных (старый агент или выключено): %d", none)
	}
	newDev := 0
	for _, ls := range a.lan {
		for _, d := range ls.Devices {
			if d.New {
				newDev++
			}
		}
	}
	if newDev > 0 {
		fmt.Fprintf(&b, "\nНовых устройств в сетях клиентов (не просмотрены): %d", newDev)
	}
	return b.String()
}

// secDailyLinesLocked: security events of the last 24 hours for the daily
// summary.
func (a *App) secDailyLinesLocked(now time.Time) []string {
	var out []string
	for _, rec := range a.agents {
		if rec.Sec == nil {
			continue
		}
		crit, brute := 0, false
		for _, n := range rec.Sec.Journal {
			if now.Sub(n.Time) < 24*time.Hour && n.Sev == "critical" {
				crit++
			}
		}
		for _, al := range a.alerts {
			if al.Active && al.Key == "agent:"+rec.ID+":brute" {
				brute = true
			}
		}
		if crit == 0 && !brute {
			continue
		}
		p := a.agentTitle(rec) + ":"
		if brute {
			p += " подбор паролей"
		}
		if crit > 0 {
			p += fmt.Sprintf(" критических событий %d", crit)
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// isRandomMAC: a locally administered address — phones and laptops use
// random addresses for Wi-Fi networks (privacy), they change regularly.
func isRandomMAC(mac string) bool {
	m := strings.TrimSpace(mac)
	if len(m) < 2 {
		return false
	}
	switch strings.ToUpper(m[1:2]) {
	case "2", "6", "A", "E":
		return true
	}
	return false
}

// shadowGoneAfter: no shadow copy for this long after long-lived copies
// were deleted — the protection does not work.
const shadowGoneAfter = 26 * time.Hour

// shadowSignsLocked: signs of ransomware next to the deletion of the shadow
// copies — in this report or in the alerts of the agent raised during the
// last 6 hours ("" — none).
func (a *App) shadowSignsLocked(rec *AgentRec, r *report.SecReport, prefix string, now time.Time) string {
	var out []string
	for _, t := range r.Threats {
		if t.Kind == "ransomware" {
			out = append(out, t.Title)
		}
	}
	if len(r.Ransom) > 0 {
		out = append(out, "записки о выкупе или зашифрованные файлы в общих папках")
	}
	for _, e := range r.Events {
		if e.Kind == "canary" && now.Sub(e.Time) < 6*time.Hour {
			out = append(out, "изменён файл-приманка")
			break
		}
	}
	for _, al := range a.alerts {
		if al.AgentID != rec.ID || now.Sub(al.Since) > 6*time.Hour || al.Severity != "critical" {
			continue
		}
		k := strings.TrimPrefix(al.Key, prefix)
		if k == "ransom" || strings.HasPrefix(k, "canary:") || strings.HasPrefix(k, "threat:") || strings.HasPrefix(k, "avthreat:") {
			t := al.Title
			if i := strings.Index(t, ": "); i >= 0 {
				t = t[i+2:]
			}
			out = append(out, t)
		}
	}
	seen := map[string]bool{}
	uniq := []string{}
	for _, x := range out {
		if !seen[x] {
			seen[x] = true
			uniq = append(uniq, x)
		}
	}
	if len(uniq) > 5 {
		uniq = uniq[:5]
	}
	return strings.Join(uniq, "; ")
}
