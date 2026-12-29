package admin

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Early detection of malware by behaviour (1.0.33):
//
//   - the agent's rules (agent/threat.go) find cryptominers, ransomware
//     preparation, credential theft, Defender tampering, scanning, floods and
//     spam bots directly — analyzeThreatsLocked turns them into alerts and
//     journal entries;
//   - anomalies: the agent sends its activity every 5 minutes (CPU of the
//     processes, outgoing traffic and packets, distinct remote addresses,
//     unanswered connection attempts, changed files in the shared folders);
//     Zentrix CSL keeps it in the history and compares the last 15 minutes
//     with what is usual for this server at this time of day (the 90th
//     percentile of the hourly averages within ±1 hour over 14 days). The
//     same is done for the traffic of router interfaces (SNMP), the CPU and
//     the connection-tracking table of MikroTik routers. A new server or
//     device learns for about 3 days (anomMinHours) before it is judged.

const (
	defaultAnomalyFactor = 4.0
	anomMinHours         = 8 // hourly averages at this time of day (±1 h) needed
	anomBaseDays         = 14
)

type anomMetric struct {
	ID, Group, Title, Unit string
	Series                 string // agent history key suffix
	Floor                  float64
	Add                    float64 // the current value must exceed the usual one by at least this much
	Ratio                  bool    // ... and be Settings.AnomalyFactor times the usual one
	Window                 time.Duration
	MinPts                 int
}

var agentAnomMetrics = []anomMetric{
	{"cpu", "cpu", "загрузка процессора", "%", "cpu", 75, 30, false, 15 * time.Minute, 3},
	{"netout", "net", "исходящий трафик", "Мбит/с", "act:outmbps", 5, 0, true, 15 * time.Minute, 3},
	{"pps", "net", "исходящие пакеты", "пак/с", "act:outpps", 3000, 0, true, 15 * time.Minute, 3},
	{"peers", "net", "внешние адреса в соединениях", "", "act:rips", 100, 0, true, 15 * time.Minute, 3},
	{"syn", "net", "безответные попытки соединения", "", "act:syn", 30, 0, true, 15 * time.Minute, 3},
	{"files", "files", "изменённые файлы в общих папках", "за 5 мин", "act:files", 300, 0, true, 15 * time.Minute, 3},
}

var (
	snmpAnomMetric  = anomMetric{"if", "router", "трафик интерфейса", "Мбит/с", "", 20, 0, true, 15 * time.Minute, 3}
	rcpuAnomMetric  = anomMetric{"rcpu", "router", "загрузка процессора роутера", "%", "", 80, 35, false, 35 * time.Minute, 2}
	rconnAnomMetric = anomMetric{"rconn", "router", "соединения через роутер (connection tracking)", "", "", 5000, 0, true, 35 * time.Minute, 2}
)

func anomalyFactor(s Settings) float64 {
	switch f := s.AnomalyFactor; {
	case f <= 0:
		return defaultAnomalyFactor
	case f < 2:
		return 2
	case f > 50:
		return 50
	default:
		return f
	}
}

// AnomalyView is a metric compared with its usual level (server page).
type AnomalyView struct {
	ID        string  `json:"id"`
	Group     string  `json:"group"`
	Title     string  `json:"title"`
	Unit      string  `json:"unit,omitempty"`
	Cur       float64 `json:"cur"`
	Base      float64 `json:"base"`
	Threshold float64 `json:"threshold"`
	Hours     int     `json:"hours"` // hourly averages the usual level is built from
	Learning  bool    `json:"learning,omitempty"`
	Hit       bool    `json:"hit,omitempty"`
	NoData    bool    `json:"noData,omitempty"`
}

// anomBaseline: the usual level of a series at this time of day.
func anomBaseline(h *History, key string, now time.Time) (float64, int) {
	pts := h.QueryRes(key, now.Add(-anomBaseDays*24*time.Hour), now.Add(-2*time.Hour), 1)
	hr := now.Hour()
	var vals []float64
	for _, p := range pts {
		if p.N == 0 {
			continue
		}
		d := time.Unix(p.T, 0).In(now.Location()).Hour() - hr
		if d < 0 {
			d = -d
		}
		if d > 12 {
			d = 24 - d
		}
		if d <= 1 {
			vals = append(vals, p.Avg)
		}
	}
	if len(vals) == 0 {
		return 0, 0
	}
	sort.Float64s(vals)
	i := int(math.Ceil(0.9*float64(len(vals)))) - 1
	if i < 0 {
		i = 0
	}
	return vals[i], len(vals)
}

// anomRecent: the average of the 5-minute buckets of the last window and the
// smallest of them; ok when there are at least min buckets.
func anomRecent(h *History, key string, now time.Time, window time.Duration, min int) (avg, low float64, ok bool) {
	from := bucketStart(now, 300) - int64(window/time.Second) + 300
	pts := h.QueryRes(key, now.Add(-window-5*time.Minute), now.Add(time.Minute), 0)
	low = math.MaxFloat64
	n := 0
	for _, p := range pts {
		if p.N == 0 || p.T < from {
			continue
		}
		n++
		avg += p.Avg
		if p.Avg < low {
			low = p.Avg
		}
	}
	if n < min {
		return 0, 0, false
	}
	return avg / float64(n), low, true
}

// evalAnomaly compares a series with its usual level; active: the alert is
// already raised (it is closed only below 70% of the threshold).
func (a *App) evalAnomaly(m anomMetric, key string, factor float64, active bool, now time.Time) AnomalyView {
	v := AnomalyView{ID: m.ID, Group: m.Group, Title: m.Title, Unit: m.Unit}
	base, hours := anomBaseline(a.history, key, now)
	v.Base, v.Hours = round2(base), hours
	cur, low, ok := anomRecent(a.history, key, now, m.Window, m.MinPts)
	thr := m.Floor
	if m.Ratio && factor*base > thr {
		thr = factor * base
	}
	if m.Add > 0 && base+m.Add > thr {
		thr = base + m.Add
	}
	v.Threshold = round2(thr)
	v.Learning = hours < anomMinHours
	if !ok {
		v.NoData = true
		return v
	}
	v.Cur = round2(cur)
	if v.Learning {
		return v
	}
	if active {
		v.Hit = cur >= 0.7*thr
	} else {
		v.Hit = low >= thr
	}
	return v
}

func (a *App) alertActiveLocked(key string) bool {
	for _, al := range a.alerts {
		if al.Key == key && al.Active {
			return true
		}
	}
	return false
}

func anomOff(s Settings) bool { return s.AnomalyOff }

// recordActivityLocked stores the activity of the last agent report.
func (a *App) recordActivityLocked(rec *AgentRec) {
	st := rec.Sec
	if st == nil || st.Last == nil || st.Last.Activity == nil {
		return
	}
	act := st.Last.Activity
	if act.Interval <= 0 || act.At.Equal(st.ActAt) {
		return
	}
	st.ActAt = act.At
	k := "agent:" + rec.ID + ":act:"
	t := act.At.Local()
	if act.NetOK {
		a.history.Add(k+"outmbps", t, act.OutMbps)
		a.history.Add(k+"outpps", t, act.OutPps)
	}
	a.history.Add(k+"rips", t, float64(act.RemoteIPs))
	a.history.Add(k+"syn", t, float64(act.SynSent))
	a.history.Add(k+"files", t, float64(act.FileChanges))
}

// agentAnomaliesLocked compares the metrics of a server with its usual level.
func (a *App) agentAnomaliesLocked(rec *AgentRec, s Settings, now time.Time) []AnomalyView {
	prefix := "agent:" + rec.ID + ":"
	factor := anomalyFactor(s)
	var out []AnomalyView
	for _, m := range agentAnomMetrics {
		active := a.alertActiveLocked(prefix + "anomaly:" + m.Group)
		v := a.evalAnomaly(m, prefix+m.Series, factor, active, now)
		if v.NoData && m.ID != "cpu" && (rec.Sec == nil || rec.Sec.ActAt.IsZero()) {
			continue // an agent without activity data (older than 1.0.33)
		}
		out = append(out, v)
	}
	return out
}

// analyzeAnomaliesLocked raises an alert per group of metrics (CPU, network,
// files) that is far above its usual level for 15 minutes.
func (a *App) analyzeAnomaliesLocked(rec *AgentRec, s Settings, prefix, title string, keep map[string]bool, now time.Time) {
	a.recordActivityLocked(rec)
	if anomOff(s) || a.secOffFor(rec.ClientID, s) {
		return
	}
	var act *report.Activity
	if rec.Sec != nil && rec.Sec.Last != nil && rec.Sec.Last.Activity != nil && now.Sub(rec.Sec.Last.Activity.At) < 20*time.Minute {
		act = rec.Sec.Last.Activity
	}
	hits := map[string][]AnomalyView{}
	for _, v := range a.agentAnomaliesLocked(rec, s, now) {
		if v.Hit {
			hits[v.Group] = append(hits[v.Group], v)
		}
	}
	filters := secFiltersFor(rec, s)
	for _, g := range []string{"cpu", "net", "files"} {
		vs := hits[g]
		if len(vs) == 0 {
			continue
		}
		var parts, fields []string
		fields = append(fields, g)
		for _, v := range vs {
			parts = append(parts, anomPart(v))
			fields = append(fields, v.ID, v.Title)
		}
		var top []report.ProcActivity
		if act != nil {
			if g == "cpu" {
				top = act.CPUTop
			} else if g == "net" {
				top = act.NetTop
			}
		}
		for _, p := range top {
			fields = append(fields, p.Name, p.Path)
			if g == "net" {
				// адреса назначения — чтобы фильтр «это бэкапы» (match по IP)
				// реально скрывал тревоги на этот адрес
				fields = append(fields, p.RemoteAddrs...)
			}
		}
		if report.SecFiltered(filters, "anomaly", fields...) != nil {
			continue
		}
		key := prefix + "anomaly:" + g
		keep[key] = true
		var t, msg string
		switch g {
		case "cpu":
			t = "необычно высокая загрузка процессора"
			msg = "Уже 15 минут " + strings.Join(parts, "; ") + "."
			if s := procList(top, true); s != "" {
				msg += " Больше всего: " + s + "."
			}
			msg += " Если это не объясняется работой (обновление Windows, отчёты 1С, резервное копирование, антивирус) — проверьте эти процессы: так проявляются скрытые майнеры криптовалюты."
		case "net":
			t = "необычная сетевая активность"
			msg = "Уже 15 минут " + strings.Join(parts, "; ") + "."
			if s := procList(top, false); s != "" {
				msg += " Больше всего соединений: " + s + "."
			}
			msg += " Похоже на участие в DDoS-атаке, рассылку спама, сканирование сети или выгрузку данных. Если это не резервное копирование и не обновление — найдите процесс, при подтверждении отключите сервер от сети и проверьте его антивирусом."
		case "files":
			t = "массовое изменение файлов в общих папках"
			msg = "Уже 15 минут " + strings.Join(parts, "; ") + ". Если это не копирование, синхронизация или архивация — возможна работа шифровальщика: проверьте, открываются ли недавно изменённые документы, найдите пользователя и процесс (Управление компьютером → Общие папки → Открытые файлы)."
		}
		if !a.alertActiveLocked(key) && rec.Sec != nil {
			rec.Sec.note(now, "warning", "anomaly", t+": "+msg)
		}
		a.raiseLocked(alertSpec{Key: key, ClientID: rec.ClientID, AgentID: rec.ID, Severity: "warning", Title: title + ": " + t, Message: msg})
	}
}

func anomPart(v AnomalyView) string {
	unit := ""
	if v.Unit != "" {
		unit = " " + v.Unit
	}
	return fmt.Sprintf("%s — %s%s (обычно в это время до %s%s)", v.Title, fmtNum(v.Cur), unit, fmtNum(v.Base), unit)
}

func fmtNum(f float64) string {
	switch {
	case f >= 100 || f == math.Trunc(f):
		return fmt.Sprintf("%.0f", f)
	case f >= 10:
		return fmt.Sprintf("%.1f", f)
	}
	return fmt.Sprintf("%.2f", f)
}

func procList(top []report.ProcActivity, cpu bool) string {
	var out []string
	for i, p := range top {
		if i == 3 {
			break
		}
		s := p.Name
		if cpu {
			s += fmt.Sprintf(" %.0f%%", p.CPU)
		} else {
			s += fmt.Sprintf(" — соединений %d, внешних адресов %d", p.Conns, p.RemoteIPs)
			if len(p.Ports) > 0 {
				var ps []string
				for _, x := range p.Ports {
					ps = append(ps, fmt.Sprint(x))
				}
				s += ", порты " + strings.Join(ps, ", ")
			}
			if len(p.RemoteAddrs) > 0 {
				addrs := p.RemoteAddrs
				if len(addrs) > 3 {
					addrs = addrs[:3] // the alert stays readable; the rest is in the «Соединения» table
				}
				s += ", адреса: " + strings.Join(addrs, ", ")
			}
		}
		var marks []string
		if p.UserDir {
			marks = append(marks, "из пользовательской папки")
		}
		if p.New {
			marks = append(marks, "появился менее суток назад")
		}
		if len(marks) > 0 {
			s += " ⚠ " + strings.Join(marks, ", ")
		}
		if p.Path != "" {
			s += " (" + p.Path + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// ---------------------------------------------------------------- findings of the agent

func threatHead(kind string) string {
	switch kind {
	case "miner":
		return "МАЙНЕР"
	case "ransomware":
		return "ПРИЗНАКИ ШИФРОВАЛЬЩИКА"
	case "credential":
		return "КРАЖА ПАРОЛЕЙ"
	case "ddos":
		return "DDoS-бот"
	case "scan":
		return "сканирование сети"
	case "spam":
		return "спам-бот"
	case "masquerade":
		return "маскировка вредоносной программы"
	case "lolbin":
		return "подозрительная команда"
	case "tamper":
		return "отключение защиты"
	case "exploit":
		return "эксплойт"
	case "persist":
		return "автозагрузка"
	case "script":
		return "запуск скрипта"
	case "access":
		return "отказ в доступе"
	case "healfail":
		return "ЛЕЧЕНИЕ НЕ ПОМОГЛО"
	case "watch":
		return "НАЙДЕН ПУТЬ КОНТРОЛЯ"
	}
	return "подозрительная активность"
}

func threatAdvice(kind string) string {
	switch kind {
	case "miner":
		return "Что сделать: завершите процесс, удалите файл и его автозапуск (службы, Планировщик заданий, раздел Run реестра), проверьте сервер антивирусом; выясните, как программа попала на сервер (слабый пароль RDP, уязвимость)."
	case "ransomware":
		return "Немедленно: отключите сервер от сети (или закройте общий доступ к папкам), не перезагружайте и не выключайте его, найдите процесс и учётную запись, сообщите ответственному за безопасность. Убедитесь, что резервные копии целы и недоступны с этого сервера."
	case "credential":
		return "Пароли с этого сервера могли быть украдены: смените пароли администраторов (и учётных записей домена, если это контроллер домена), найдите и удалите инструмент, проверьте входы на другие серверы."
	case "ddos", "scan", "spam":
		return "Сервер, вероятно, заражён ботом или червём: найдите процесс и его автозапуск, при подтверждении отключите сервер от сети, проверьте антивирусом, ограничьте исходящие соединения на роутере."
	case "masquerade":
		return "Проверьте файл (свойства → цифровая подпись, VirusTotal), завершите процесс и проверьте сервер антивирусом."
	case "lolbin":
		return "Если команду запускали не вы и не ваши скрипты — проверьте, что было загружено и запущено, и кто вошёл на сервер."
	case "tamper":
		return "Если это делал не администратор — злоумышленник отключает защиту перед атакой: верните настройки и проверьте сервер."
	case "exploit":
		return "Документ или страница запустила подозрительную программу — так работают эксплойты. Не открывайте этот файл повторно, проверьте его и почту/браузер антивирусом, обновите Office и браузер, посмотрите, что появилось во временной папке и в автозагрузке."
	case "persist":
		return "Программа прописалась в автозагрузку и будет запускаться при каждом входе. Найдите запись в списке (реестр Run/RunOnce или папка «Автозагрузка»), уберите её и проверьте файл, на который она ссылается; если запись поставила установка программы — подтвердите её."
	case "script":
		return "Если этот скрипт запускали не вы и не ваши скрипты — проверьте его содержимое и кто его создал; если запуск нужен и повторится — добавьте его в исключения карточки «Скрипты» (тогда новые запуски не будут тревожить)."
	case "access":
		return "Кто-то пытается открыть файл или папку, к которым доступ запрещён. Если это ваш пользователь — проверьте, не заблокирован ли он ошибочно (права на объект); если попытки повторяются от неизвестной учётной записи — посмотрите, к каким объектам лезут, и при необходимости закрите доступ или смените пароль учётной записи."
	case "healfail":
		return "Обработка командой «Лечение угрозы» не помогла — программа снова работает. Не откладывайте: изолируйте сервер от сети, проверьте файл другим антивирусом (VirusTotal), смените пароли администраторов и выясните, как программа попала на сервер."
	case "watch":
		return "Путь из списка путей контроля существует — индикатор прошлого заражения. Проверьте файл антивирусом и VirusTotal, удалите его вместе с автозагрузкой (задание или значение реестра), затем проверьте, не появился ли он снова: повторное появление — новое заражение."
	}
	return ""
}

func threatMessage(t report.ThreatFinding) string {
	var b strings.Builder
	b.WriteString(t.Detail)
	if t.PID > 0 || t.Path != "" {
		b.WriteString(" Процесс: ")
		b.WriteString(orDash(firstNonEmptyA(t.Path, t.Proc)))
		if t.PID > 0 {
			fmt.Fprintf(&b, " (PID %d)", t.PID)
		}
		b.WriteString(".")
	}
	if t.Cmd != "" && !strings.Contains(t.Detail, t.Cmd) {
		b.WriteString(" Командная строка: " + trimRunes(t.Cmd, 300) + ".")
	}
	if adv := threatAdvice(t.Kind); adv != "" {
		b.WriteString(" " + adv)
	}
	b.WriteString(threatInquiryText(t))
	return strings.TrimSpace(b.String())
}

// threatInquiryText (1.0.288): итог автоматического расследования агента —
// вывод и факты из журналов (сеанс и адрес входа, выход пользователя, подбор
// пароля, учётные записи, службы, задания, теневые копии, новые программы),
// отдельными строками под текстом тревоги; не длиннее ~2500 знаков.
func threatInquiryText(t report.ThreatFinding) string {
	if t.Verdict == "" && len(t.Facts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n🔎 Автоматическое расследование агента")
	if t.Verdict != "" {
		b.WriteString(": " + t.Verdict + ".")
	} else {
		b.WriteString(":")
	}
	n := 0
	for _, f := range t.Facts {
		if n+len([]rune(f)) > 2500 {
			b.WriteString("\n• …")
			break
		}
		n += len([]rune(f))
		b.WriteString("\n• " + f)
	}
	return b.String()
}

// threatNote: строка журнала безопасности по находке (с выводом расследования).
func threatNote(title string, t report.ThreatFinding) string {
	s := title + ". " + t.Detail
	if t.Verdict != "" {
		s += " Расследование агента: " + t.Verdict + "."
	}
	return s
}

func firstNonEmptyA(a ...string) string {
	for _, s := range a {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// ownCmdThreats (просьба 1.0.163): кнопка «Защита включена — выключить» в
// панели — это действие администратора, а не вторжение: находка av-off,
// время которой совпадает с командой av-off этого агента из журнала,
// подавляется. Сама команда остаётся в журнале команд (аудит); сторонние
// и случайные отключения защиты по-прежнему поднимают тревогу.
// 1.0.232: то же для RustDesk — «🟩 RustDesk» ставится командой панели
// (rustdesk-install), а сторож автозагрузки видит новую запись
// «RustDesk Tray.lnk» («так вирусы запускаются при каждом входе») и шумит
// на каждом установленном компьютере. Записи автозагрузки RustDesk в окне
// после своей команды подавляются с заметкой журнала; RustDesk, появившийся
// сам (не через панель), тревогу даёт как раньше — это и есть тот случай,
// который сторож должен ловить.
func ownCmdThreats(rec *AgentRec, in []report.ThreatFinding, st *SecState, now time.Time) []report.ThreatFinding {
	if rec == nil || len(in) == 0 {
		return in
	}
	var queued []time.Time
	var rdInstall []time.Time
	for _, cl := range rec.Commands {
		if cl.Status != "sent" && cl.Status != "done" {
			continue
		}
		switch cl.Action {
		case "av-off":
			queued = append(queued, cl.Created)
		case "rustdesk-install":
			rdInstall = append(rdInstall, cl.Created)
		}
	}
	if len(queued) == 0 && len(rdInstall) == 0 {
		return in
	}
	out := make([]report.ThreatFinding, 0, len(in))
	for _, t := range in {
		switch {
		case t.Kind == "tamper" && strings.HasPrefix(t.Key, "av-off:") && ownCmdHit(queued, t.Time):
			continue
		case t.Kind == "persist" && len(rdInstall) > 0 &&
			strings.Contains(strings.ToLower(t.Detail+t.Title), "rustdesk") &&
			ownCmdHitWin(rdInstall, t.Time, -2*time.Minute, 2*time.Hour):
			if st != nil {
				st.note(now, "info", "persist", "Автозагрузка RustDesk («"+trimRunes(t.Title, 140)+"») — штатная запись RustDesk, установленного командой панели, не заражение. Если RustDesk на этом компьютере никто не ставил — проверьте файл.")
			}
			continue
		}
		out = append(out, t)
	}
	return out
}

// ownCmdHit: время находки совпадает с постановкой команды — агент
// выполняет её через секунды после получения (в пределах жизни очереди
// 15 минут).
func ownCmdHit(queued []time.Time, at time.Time) bool {
	return ownCmdHitWin(queued, at, -2*time.Minute, 30*time.Minute)
}

// ownCmdHitWin: то же с окном (before до постановки команды, after после) —
// установке RustDesk нужно больше времени (скачивание, тихая установка).
func ownCmdHitWin(queued []time.Time, at time.Time, before, after time.Duration) bool {
	for _, c := range queued {
		if !at.Before(c.Add(before)) && !at.After(c.Add(after)) {
			return true
		}
	}
	return false
}

// ownRustdeskAlert: историческая тревога «новая запись автозагрузки» о
// RustDesk на агенте, где панель сама ставила RustDesk (команда
// rustdesk-install за последние 30 дней) — шум установки, не заражение; в
// ленте тревог не показывается. RustDesk, появившийся без команды панели,
// остаётся в ленте. Запись хранится в журнале событий (аудит).
func (a *App) ownRustdeskAlert(al *Alert, now time.Time) bool {
	if al == nil || !strings.Contains(al.Title, "новая запись") ||
		!strings.Contains(al.Title, "автозагрузка") ||
		!strings.Contains(al.Message, "RustDesk") {
		return false
	}
	rec := a.agents[al.AgentID]
	if rec == nil {
		return false
	}
	for _, cl := range rec.Commands {
		if cl.Action == "rustdesk-install" && (cl.Status == "sent" || cl.Status == "done") &&
			now.Sub(cl.Created) <= 30*24*time.Hour && !now.Add(-30*24*time.Hour).After(cl.Created) {
			return true
		}
	}
	return false
}

// ownScriptRe — как ownTempScriptRe на агенте (agent/threat.go): служебные
// временные скрипты панели. Паттерн повторён здесь нарочно: агенты до
// 1.0.230 присылают эти находки как тревоги (у них нет фильтра SystemTemp) —
// сервер гасит их сам при приёме отчёта, не дожидаясь обновления агентов.
var ownScriptRe = regexp.MustCompile(`^nm-ps-\d+\.ps1$|^nm-psas-\d+(-run)?\.ps1$`)

// ownScriptPathOwn: путь — наш временный скрипт (nm-ps-*, nm-psas-*) из
// temp/tmp/SystemTemp (SystemTemp — TEMP учётной записи SYSTEM на Windows
// Server 2022 / Windows 11+, агент-служба работает от SYSTEM).
func ownScriptPathOwn(sp string) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(sp), `\`, "/"))
	if !strings.Contains(p, "/temp/") && !strings.Contains(p, "/tmp/") && !strings.Contains(p, "/systemtemp/") {
		return false
	}
	return ownScriptRe.MatchString(p[strings.LastIndex(p, "/")+1:])
}

// ownScriptFinding: находка Kind=script о запуске нашего временного скрипта.
func ownScriptFinding(t report.ThreatFinding) bool {
	return t.Kind == "script" && ownScriptPathOwn(t.Script)
}

// ownScriptPath: строка-«ведро» для запусков служебных скриптов панели в
// карточке «Скрипты».
const ownScriptPath = "служебные скрипты панели (nm-ps-*, nm-psas-*)"

// ownScriptSeenLocked: все запуски служебных скриптов панели считаются одной
// строкой «Скриптов» — имя файла уникально на каждый запуск (nm-ps-
// <UnixNano>.ps1), отдельные записи заполнили бы список мусором за дни.
func ownScriptSeenLocked(st *SecState, now time.Time) {
	if st.Scripts == nil {
		st.Scripts = map[string]*ScriptSeen{}
	}
	s := st.Scripts[ownScriptPath]
	if s == nil {
		s = &ScriptSeen{Path: ownScriptPath, First: now, Sev: "ok", Own: true}
		st.Scripts[ownScriptPath] = s
	}
	s.Count++
	s.Last = now
}

// compactOwnScriptsLocked: записи отдельных запусков служебных скриптов,
// накопленные до 1.0.230 (каждый запуск давал свою строку с пометкой
// «критический»), собираются в одну строку «служебные скрипты панели»;
// остальные записи не трогаются.
func compactOwnScriptsLocked(st *SecState, now time.Time) {
	if len(st.Scripts) == 0 {
		return
	}
	count, first, last := 0, time.Time{}, time.Time{}
	found := false
	for k, s := range st.Scripts {
		if s == nil {
			delete(st.Scripts, k)
			continue
		}
		if k == ownScriptPath || !ownScriptPathOwn(s.Path) {
			continue
		}
		found = true
		count += s.Count
		if first.IsZero() || s.First.Before(first) {
			first = s.First
		}
		if s.Last.After(last) {
			last = s.Last
		}
		delete(st.Scripts, k)
	}
	if !found {
		return
	}
	s := st.Scripts[ownScriptPath]
	if s == nil {
		if first.IsZero() {
			first = now
		}
		s = &ScriptSeen{Path: ownScriptPath, First: first, Sev: "ok", Own: true}
		st.Scripts[ownScriptPath] = s
	}
	s.Count += count
	if last.After(s.Last) {
		s.Last = last
	}
}

// ownScriptNoise: строка журнала или тревога о запуске служебного скрипта
// панели (до 1.0.230 они попадали в журнал на каждый запуск — «запуск
// скрипта: запуск скрипта: nm-ps-…ps1»). Такие строки не показываются:
// исторические записи остаются в файле событий для аудита, лента чистая.
var ownScriptNoiseRe = regexp.MustCompile(`запуск скрипта: (?:[А-Яа-яЁёA-Za-z][^:]{0,40}: )?nm-(?:ps|psas)-\d+(-run)?\.ps1`)

func ownScriptNoise(title string) bool {
	return ownScriptNoiseRe.MatchString(title)
}

// threatTitle: заголовок находки без двоения вида находки — названия агента
// для скриптов уже начинается с «запуск скрипта: ».
func threatTitle(t report.ThreatFinding) string {
	if head := threatHead(t.Kind); head != "" && strings.HasPrefix(t.Title, head+": ") {
		return t.Title
	}
	return threatHead(t.Kind) + ": " + t.Title
}

// analyzeThreatsLocked: an event (a command that was run) gives a one-time
// alert; a lasting state (a running miner, a flood) an alert that is closed
// when the agent no longer finds it.
func (a *App) analyzeThreatsLocked(st *SecState, r *report.SecReport, prefix string, allow []report.ScriptAllow, raise func(key, sev, t, msg string, oneShot bool), now time.Time) {
	if st.ThreatSeen == nil {
		st.ThreatSeen = map[string]time.Time{}
	}
	r.Threats = limitThreats(r.Threats)
	compactOwnScriptsLocked(st, now)
	for _, t := range r.Threats {
		key := prefix + "threat:" + t.Key
		title := threatTitle(t)
		msg := threatMessage(t)
		_, seen := st.ThreatSeen[t.Key]
		if t.Kind == "script" { // контроль исполнения скриптов (1.0.128)
			t.Script = cleanScriptArg(t.Script) // старые отчёты: флаги перед путём
			if ownScriptFinding(t) {
				// Служебный скрипт самой панели (мониторинг служб, «PowerShell
				// от имени администратора», проверки обновлений и т.д.):
				// агент 1.0.230+ такие запуски уже не присылает (threat.go
				// ownTempScript), а старые агенты шлют по одному на каждый
				// запуск — имя файла уникально (nm-ps-<UnixNano>.ps1), дедуп
				// по ключу не помогает, и лента тревог засоряется (запрос
				// владельца после DC02). Запуск учитываем одной строкой в
				// «Скриптах» (аудит), без тревоги, без заметок журнала.
				ownScriptSeenLocked(st, now)
				st.ThreatSeen[t.Key] = now
				continue
			}
			scriptSeenLocked(st, t, now)
			if _, ok := report.ScriptAllowHit(allow, t.Script, t.Hash); ok {
				// разрешён списком исключений: учёт есть, тревоги нет
				if !seen {
					st.note(now, t.Sev, "threat", title+". "+t.Detail+" — разрешён списком исключений")
				}
				st.ThreatSeen[t.Key] = now
				continue
			}
		}
		if t.Event {
			if seen {
				continue
			}
			st.ThreatSeen[t.Key] = now
			st.note(now, t.Sev, "threat", threatNote(title, t))
			if now.Sub(t.Time) > 24*time.Hour {
				continue
			}
			raise(key, t.Sev, title, msg, true)
			continue
		}
		if !seen {
			st.note(now, t.Sev, "threat", title+". "+t.Detail)
		}
		st.ThreatSeen[t.Key] = now
		raise(key, t.Sev, title, msg, false)
	}
	for k, v := range st.ThreatSeen {
		if now.Sub(v) > 72*time.Hour {
			delete(st.ThreatSeen, k)
		}
	}
}

// scriptSeenLocked (1.0.128): the «Скрипты» list — every execution counts,
// allowed or not; 30 days, up to 300 entries per server.
func scriptSeenLocked(st *SecState, t report.ThreatFinding, now time.Time) {
	if t.Script == "" {
		return
	}
	t.Script = cleanScriptArg(t.Script) // старые отчёты: флаги перед путём
	k := strings.ToLower(t.Script)
	if st.Scripts == nil {
		st.Scripts = map[string]*ScriptSeen{}
	}
	s := st.Scripts[k]
	if s == nil {
		for kk, v := range st.Scripts { // сначала уходят записи старше месяца
			if now.Sub(v.Last) > 30*24*time.Hour {
				delete(st.Scripts, kk)
			}
		}
		if len(st.Scripts) >= 300 {
			return
		}
		s = &ScriptSeen{Path: t.Script, First: now}
		st.Scripts[k] = s
	}
	s.Count++
	s.Last = now
	if t.Hash != "" {
		s.Hash = t.Hash
	}
	if t.Parent != "" {
		s.Parent = t.Parent
	}
	if t.Sev == "critical" {
		s.Sev = "critical"
	} else if s.Sev == "" {
		s.Sev = "warning"
	}
}

// maxThreats: findings taken from one report; the texts come from the
// server being watched (process names, command lines) and are cut.
const maxThreats = 50

func limitThreats(in []report.ThreatFinding) []report.ThreatFinding {
	if len(in) > maxThreats {
		in = in[:maxThreats]
	}
	for i := range in {
		t := &in[i]
		t.Key, t.Kind, t.Sev = trimRunes(t.Key, 200), trimRunes(t.Kind, 20), trimRunes(t.Sev, 10)
		if t.Sev != "critical" {
			t.Sev = "warning"
		}
		t.Title, t.Detail, t.Cmd = trimRunes(t.Title, 200), trimRunes(t.Detail, 600), trimRunes(t.Cmd, 300)
		t.Proc, t.Path = trimRunes(t.Proc, 260), trimRunes(t.Path, 260)
		t.Script, t.Hash, t.Parent = trimRunes(t.Script, 300), trimRunes(t.Hash, 80), trimRunes(t.Parent, 260)
		// расследование агента (1.0.288): не больше 20 строк по 300 знаков
		if len(t.Facts) > 20 {
			t.Facts = t.Facts[:20]
		}
		for j := range t.Facts {
			t.Facts[j] = trimRunes(t.Facts[j], 300)
		}
		t.Verdict = trimRunes(t.Verdict, 700)
	}
	return in
}

// ---------------------------------------------------------------- devices

// secFiltersForClient: the filters of all servers and of the client
// (network devices have no server scope).
func secFiltersForClient(clientID string, s Settings) []report.SecFilter {
	var out []report.SecFilter
	for _, f := range s.SecFilters {
		if f.Scope == "" || f.Scope == "all" || f.Scope == "client:"+clientID {
			out = append(out, f)
		}
	}
	return out
}

// snmpAnomaliesLocked: the traffic of a router interface far above its
// usual level (both directions).
func (a *App) snmpAnomaliesLocked(c *Client, h *Host, res *SNMPStatus, s Settings, now time.Time) {
	prefix := "anom:snmp:" + h.ID + ":"
	keep := map[string]bool{}
	if !anomOff(s) && !a.secOffFor(c.ID, s) {
		factor := anomalyFactor(s)
		filters := secFiltersForClient(c.ID, s)
		for _, ifc := range res.Ifs {
			for _, dir := range []string{"in", "out"} {
				key := prefix + strings.ToLower(ifc.Name) + ":" + dir
				v := a.evalAnomaly(snmpAnomMetric, "snmp:"+h.ID+":"+ifc.Name+":"+dir, factor, a.alertActiveLocked(key), now)
				if !v.Hit {
					continue
				}
				label := ifc.Name
				if ifc.Alias != "" {
					label += " (" + ifc.Alias + ")"
				}
				dirText := "передача (исходящий)"
				if dir == "in" {
					dirText = "приём (входящий)"
				}
				if report.SecFiltered(filters, "anomaly", "router", h.Name, ifc.Name, ifc.Alias, dir, "if") != nil {
					continue
				}
				keep[key] = true
				msg := fmt.Sprintf("Интерфейс %s на %s, направление «%s»: уже 15 минут %s Мбит/с, обычно в это время до %s Мбит/с. ", label, h.Name, dirText, fmtNum(v.Cur), fmtNum(v.Base))
				if dir == "out" {
					msg += "Если это внешний (WAN) интерфейс, компьютеры сети массово что-то отправляют в интернет: заражение DDoS-ботом или спам-ботом, выгрузка данных, резервное копирование в облако. Найдите источник: Torch / IP → Firewall → Connections на MikroTik, отчёт по агентам серверов."
				} else {
					msg += "Если это внешний (WAN) интерфейс — возможна DDoS-атака на офис или массовая загрузка (обновления, облачный диск). Если внутренний — какой-то компьютер сети отправляет много данных через роутер."
				}
				if !a.alertActiveLocked(key) {
					a.logLocked("warning", c.ID, fmt.Sprintf("%s: аномальный трафик %s на %s", c.Name, label, h.Name), msg)
				}
				a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, HostID: h.ID, Severity: "warning",
					Title: fmt.Sprintf("%s: необычный трафик через %s (%s) — %s Мбит/с", c.Name, h.Name, label, fmtNum(v.Cur)), Message: msg})
			}
		}
	}
	a.resolveAnomaliesLocked(prefix, keep)
}

// routerAnomaliesLocked: the CPU and the connection-tracking table of a
// MikroTik router far above their usual level.
func (a *App) routerAnomaliesLocked(c *Client, h *Host, info *RouterInfo, s Settings, now time.Time) {
	prefix := "anom:router:" + h.ID + ":"
	if info.CPU >= 0 {
		a.history.Add("rcpu:"+h.ID, now, float64(info.CPU))
	}
	if info.Conns > 0 {
		a.history.Add("rconn:"+h.ID, now, float64(info.Conns))
	}
	keep := map[string]bool{}
	if !anomOff(s) && !a.secOffFor(c.ID, s) {
		factor := anomalyFactor(s)
		filters := secFiltersForClient(c.ID, s)
		for _, x := range []struct {
			m      anomMetric
			series string
		}{{rcpuAnomMetric, "rcpu:" + h.ID}, {rconnAnomMetric, "rconn:" + h.ID}} {
			key := prefix + x.m.ID
			v := a.evalAnomaly(x.m, x.series, factor, a.alertActiveLocked(key), now)
			if !v.Hit || report.SecFiltered(filters, "anomaly", "router", h.Name, x.m.ID, x.m.Title) != nil {
				continue
			}
			keep[key] = true
			var t, msg string
			if x.m.ID == "rcpu" {
				t = fmt.Sprintf("%s: %s — процессор загружен на %s%%", c.Name, h.Name, fmtNum(v.Cur))
				msg = fmt.Sprintf("Загрузка процессора роутера %s%% уже полчаса, обычно в это время до %s%%. Так бывает при DDoS-атаке, массовом сканировании или заражённом компьютере в сети (много соединений). Проверьте Tools → Profile и IP → Firewall → Connections.", fmtNum(v.Cur), fmtNum(v.Base))
			} else {
				t = fmt.Sprintf("%s: %s — резкий рост соединений (%s)", c.Name, h.Name, fmtNum(v.Cur))
				msg = fmt.Sprintf("В таблице соединений роутера %s записей, обычно в это время до %s. Так проявляется DDoS-атака на офис или компьютер сети, заражённый ботом (сканирование, флуд, спам). Найдите адрес с наибольшим числом соединений: IP → Firewall → Connections (сортировка по Src. Address).", fmtNum(v.Cur), fmtNum(v.Base))
			}
			if !a.alertActiveLocked(key) {
				a.logLocked("warning", c.ID, t, msg)
			}
			a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, HostID: h.ID, Severity: "warning", Title: t, Message: msg})
		}
	}
	a.resolveAnomaliesLocked(prefix, keep)
}

func (a *App) resolveAnomaliesLocked(prefix string, keep map[string]bool) {
	for _, al := range a.alerts {
		if al.Active && strings.HasPrefix(al.Key, prefix) && !keep[al.Key] {
			a.resolveLocked(al.Key, "Активность вернулась к обычной: "+al.Title, false)
		}
	}
}
