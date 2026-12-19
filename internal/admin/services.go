package admin

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Business services on client servers (1C, SQL, licences, Kerio ...), the
// memory of 1C worker processes and important Windows events.

func appTitle(kind string) string {
	switch kind {
	case "mssql":
		return "SQL Server"
	case "mssql-agent":
		return "агент SQL Server"
	case "postgres":
		return "PostgreSQL"
	case "1c-ras":
		return "сервер администрирования 1С (RAS)"
	case "1c-crserver":
		return "хранилище конфигураций 1С"
	case "1c-license":
		return "сервер лицензий 1С"
	case "hasp":
		return "менеджер ключей HASP (лицензии 1С)"
	case "kerio-connect":
		return "почтовый сервер Kerio Connect"
	case "kerio-vpn":
		return "VPN-клиент Kerio"
	case "kerio":
		return "служба Kerio"
	case "iis":
		return "веб-сервер IIS (веб-публикация 1С)"
	case "apache":
		return "веб-сервер Apache (веб-публикация 1С)"
	case "rds-license":
		return "лицензирование удалённых рабочих столов"
	case "rdgateway":
		return "шлюз удалённых рабочих столов"
	case "ad":
		return "контроллер домена (AD)"
	case "dns":
		return "DNS-сервер"
	case "dhcp":
		return "DHCP-сервер"
	case "custom":
		return "служба"
	}
	return "сервер 1С"
}

// appImpact explains what users notice when the service stops.
func appImpact(kind string) string {
	switch kind {
	case "1c", "mssql", "postgres":
		return "Пользователи не могут работать в 1С — перезапустите службу."
	case "mssql-agent":
		return "Не выполняются задания SQL Server, в том числе резервное копирование."
	case "1c-license", "hasp":
		return "Новые пользователи не смогут войти в 1С: «не обнаружена лицензия»."
	case "1c-ras":
		return "Не работает администрирование кластера 1С и мониторинг сеансов."
	case "1c-crserver":
		return "Программисты не могут работать с хранилищем конфигурации."
	case "kerio-connect":
		return "Почта не принимается и не отправляется."
	case "kerio-vpn":
		return "VPN-туннель до офиса не работает."
	case "iis", "apache":
		return "Не работают веб-клиент и мобильный доступ к 1С."
	case "rds-license":
		return "Через 120 дней льготного периода пользователи не смогут подключаться по RDP."
	case "rdgateway":
		return "Удалённые пользователи не могут подключиться через шлюз."
	case "ad":
		return "Не работают вход в домен, групповые политики и общие папки."
	case "dns":
		return "Компьютеры офиса не находят сервер и интернет-сайты."
	case "dhcp":
		return "Новые устройства не получают IP-адреса."
	}
	return "Перезапустите службу."
}

// watchedServices parses the client's list of extra services.
func watchedServices(c *Client) []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, n := range strings.FieldsFunc(c.WatchServices, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// analyzeAppsLocked raises alerts for stopped business services and 1C
// worker processes using too much memory. It returns the services handled
// here so that the generic "stopped services" alert does not repeat them.
func analyzeApps(r *report.Report, s Settings, raise func(kind, sev, t, msg string)) map[string]bool {
	handled := map[string]bool{}
	for _, ap := range r.Apps {
		if ap.Kind == "1c-rphost" {
			analyzeRphost(r, ap, s, raise)
			continue
		}
		handled[strings.ToLower(ap.Name)] = true
		if matchIgnored(ap.Name, s.IgnoredServices) || (ap.Display != "" && matchIgnored(ap.Display, s.IgnoredServices)) {
			continue
		}
		switch {
		case ap.State == "NotFound":
			raise("app:"+ap.Name, "warning", "служба «"+ap.Name+"» не найдена",
				"Служба из списка контроля (карточка клиента) не установлена на этом сервере. Проверьте имя службы или уберите её из списка.")
		case !strings.EqualFold(ap.State, "Running") && (strings.EqualFold(ap.StartMode, "Auto") || ap.Watched):
			sev := "critical"
			if ap.Kind == "custom" && !ap.Watched {
				sev = "warning"
			}
			name := appTitle(ap.Kind) + " остановлен(а)"
			if ap.Kind == "custom" {
				name = "служба «" + ap.Display + "» остановлена"
			}
			raise("app:"+ap.Name, sev, name,
				fmt.Sprintf("Служба «%s» (%s) в состоянии %s. %s", ap.Display, ap.Name, ap.State, appImpact(ap.Kind)))
		}
	}
	return handled
}

// rphostLimits returns the warning thresholds for 1C worker processes:
// the share of RAM taken by all of them and the size of the largest one.
func rphostLimits(s Settings) (pct float64, procMB float64) {
	pct = float64(s.RphostWarnPct)
	if pct == 0 {
		pct = 75
	}
	return pct, float64(s.RphostProcMB)
}

func analyzeRphost(r *report.Report, ap report.AppService, s Settings, raise func(kind, sev, t, msg string)) {
	pct, procMB := rphostLimits(s)
	if pct >= 100 && procMB <= 0 {
		return
	}
	total := float64(r.MemTotal) / (1 << 20)
	share := 0.0
	if total > 0 {
		share = ap.MemMB * 100 / total
	}
	big := procMB > 0 && ap.MaxMB > procMB
	if share < pct && !big {
		return
	}
	msg := fmt.Sprintf("Рабочие процессы 1С (rphost, %d шт.) занимают %.1f ГБ", ap.Count, ap.MemMB/1024)
	if total > 0 {
		msg += fmt.Sprintf(" — %.0f%% ОЗУ сервера", share)
	}
	if ap.MaxMB > 0 {
		msg += fmt.Sprintf("; самый большой процесс — %.1f ГБ", ap.MaxMB/1024)
	}
	msg += ". Похоже на утечку памяти: 1С начнёт тормозить, а затем пользователей будет выбрасывать. " +
		"Перезапустите рабочие процессы (консоль кластера → рабочие процессы) или службу «Агент сервера 1С» в нерабочее время; " +
		"в настройках кластера можно задать «Допустимый объём памяти» для автоматического перезапуска."
	raise("rphost", "warning", "рабочие процессы 1С занимают слишком много памяти", msg)
}

// ---------------------------------------------------------------- events

type eventRule struct {
	Key    string
	Sev    string
	Title  string
	Advice string
	Match  func(e report.Event) bool
}

func evIs(e report.Event, log string, providers []string, ids ...int) bool {
	if log != "" && !strings.EqualFold(e.Log, log) {
		return false
	}
	okID := false
	for _, id := range ids {
		if e.ID == id {
			okID = true
			break
		}
	}
	if !okID {
		return false
	}
	if len(providers) == 0 {
		return true
	}
	p := strings.ToLower(e.Source)
	for _, want := range providers {
		if strings.HasSuffix(want, "*") && strings.HasPrefix(p, strings.TrimSuffix(want, "*")) || p == want {
			return true
		}
	}
	return false
}

var (
	storageProvRe = regexp.MustCompile(`(?i)disk|ntfs|stor|sas|nvme|ahci|raid|megasas|perc|iastor|arcsas|hpsa|smartpqi`)
	crashExeRe    = regexp.MustCompile(`(?i)\b(rphost|ragent|rmngr|ras|crserver|1cv8c?|1cv8s|sqlservr|postgres|kerio\w*|w3wp|httpd)\.exe`)
	quotedRe      = regexp.MustCompile(`["«“]([^"»”]{2,80})["»”]`)
	// Часть русских Windows печатает сообщение SCM без кавычек: «Служба X
	// неожиданно завершилась/прервана…»; английский текст: «The X service
	// terminated unexpectedly» (1.0.50).
	svcNameRe   = regexp.MustCompile(`(?i)служба\s+(.+?)\s+неожиданно\s+(?:завершилась|завершена|прервана|прекратилась|прекращена)`)
	svcNameEnRe = regexp.MustCompile(`(?i)the\s+(.+?)\s+service\s+terminated\s+unexpectedly`)
)

var eventRules = []eventRule{
	{Key: "bsod", Sev: "critical", Title: "синий экран (BSOD)",
		Advice: "Сервер упал с критической ошибкой. Код ошибки — в сообщении. Если повторяется — проверьте память и диски, обновите драйверы.",
		Match: func(e report.Event) bool {
			return evIs(e, "System", []string{"microsoft-windows-wer-systemerrorreporting"}, 1001)
		}},
	{Key: "reboot", Sev: "warning", Title: "неожиданная перезагрузка или отключение питания",
		Advice: "Сервер выключился некорректно: пропало питание, нажали сброс или он завис. Проверьте ИБП и его батарею; базы 1С после такого стоит протестировать.",
		Match: func(e report.Event) bool {
			return evIs(e, "System", []string{"microsoft-windows-kernel-power"}, 41) || evIs(e, "System", []string{"eventlog"}, 6008)
		}},
	{Key: "disk", Sev: "warning", Title: "ошибки диска или контроллера",
		Advice: "Диск может выходить из строя: проверьте S.M.A.R.T., состояние RAID и кабели, убедитесь, что резервные копии свежие.",
		Match: func(e report.Event) bool {
			return e.Level >= 1 && e.Level <= 3 && evIs(e, "System", nil, 7, 11, 51, 55, 98, 129, 153) && storageProvRe.MatchString(e.Source)
		}},
	{Key: "sql-io", Sev: "critical", Title: "SQL Server: ошибки чтения/записи базы",
		Advice: "Возможно повреждение базы или диска: проверьте диск, выполните DBCC CHECKDB и убедитесь, что есть свежая резервная копия.",
		Match: func(e report.Event) bool {
			return evIs(e, "Application", []string{"mssql*"}, 823, 824, 825)
		}},
	{Key: "sql-space", Sev: "critical", Title: "SQL Server: закончилось место для базы или журнала",
		Advice: "Запись в базу остановлена. Освободите место на диске; при полной модели восстановления нужны регулярные копии журнала транзакций (или переключите базу на простую модель).",
		Match: func(e report.Event) bool {
			return evIs(e, "Application", []string{"mssql*"}, 9002, 1105)
		}},
	{Key: "app-crash", Sev: "warning", Title: "аварийное завершение процесса",
		Advice: "Пользователи могли потерять несохранённые данные. Если повторяется — смотрите технологический журнал 1С, обновите платформу и проверьте память сервера.",
		Match: func(e report.Event) bool {
			return evIs(e, "Application", []string{"application error"}, 1000) && crashExeRe.MatchString(e.Message)
		}},
	{Key: "svc-crash", Sev: "warning", Title: "служба неожиданно завершилась",
		Advice: "Windows перезапускает такие службы, если это настроено в их свойствах. Если повторяется — смотрите журнал приложения в то же время.",
		Match: func(e report.Event) bool {
			return evIs(e, "System", []string{"service control manager"}, 7031, 7034)
		}},
	// 25 — copies deleted because the storage could not grow in time, 36 —
	// a copy aborted; 33 (the oldest copy deleted to stay within the limit)
	// is normal rotation and not an alert (1.0.48).
	{Key: "shadow", Sev: "warning", Title: "теневые копии удалены из-за нехватки места",
		Advice: "Не хватает места для теневых копий (предыдущих версий файлов): восстановить файлы после удаления или шифровальщика будет нельзя. Увеличьте лимит или освободите место на томе.",
		Match: func(e report.Event) bool {
			return evIs(e, "System", []string{"volsnap"}, 25, 36)
		}},
}

// svcNameFromMessage: имя упавшей службы из сообщения SCM 7031/7034 —
// в кавычках или без них (1.0.50).
func svcNameFromMessage(msg string) string {
	if m := quotedRe.FindStringSubmatch(msg); m != nil {
		return strings.TrimSpace(m[1])
	}
	if m := svcNameRe.FindStringSubmatch(msg); m != nil {
		return strings.TrimSpace(m[1])
	}
	if m := svcNameEnRe.FindStringSubmatch(msg); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ownNMSvc: сообщение о падении службы самого Zentrix CSL. Автообновление агента
// перезапускает службу — 7031 приходит от всех клиентов после КАЖДОГО обновления
// и только шумит (просьба 1.0.162: «это мусорное уведомление не выводи»).
// Настоящее падение агента закрывают тревоги «агент не на связи», падение
// серверной службы — watchdog.
func ownNMSvc(e report.Event) bool {
	return strings.Contains(strings.ToLower(e.Message), "netmonitor")
}

// retitleSvcCrashLocked: алерты svc-crash, поднятые до 1.0.50 (имя службы не
// извлеклось из сообщения без кавычек), получают имя в названии — из текста
// последнего события, сохранённого в алерте. Идемпотентно: у алертов с именем
// суффикс не совпадает с голым названием правила.
func retitleSvcCrashLocked(a *App) {
	for _, al := range a.alerts {
		if !al.Active || !strings.Contains(al.Key, "evt:svc-crash:") {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(al.Title), "служба неожиданно завершилась") {
			continue // имя уже в названии
		}
		n := svcNameFromMessage(al.Message)
		if n == "" {
			continue
		}
		al.Title += ": " + n
		if in := a.findIncident(al.IncidentID); in != nil {
			in.Title = al.Title
		}
	}
}

// matchEventRule returns the rule an event belongs to.
func matchEventRule(e report.Event) *eventRule {
	for i := range eventRules {
		if eventRules[i].Match(e) {
			return &eventRules[i]
		}
	}
	return nil
}

// KeyEvent is an important event shown on the agent page.
type KeyEvent struct {
	report.Event
	Rule   string `json:"rule"`
	Sev    string `json:"sev"`
	Title  string `json:"title"`
	Advice string `json:"advice"`
}

// keyEvents lists the events matched by the rules, newest first.
func keyEvents(r *report.Report) []KeyEvent {
	out := []KeyEvent{}
	if r == nil {
		return out
	}
	for _, e := range r.Events {
		if ru := matchEventRule(e); ru != nil && !(ru.Key == "svc-crash" && ownNMSvc(e)) {
			out = append(out, KeyEvent{Event: e, Rule: ru.Key, Sev: ru.Sev, Title: eventTitle(ru, []report.Event{e}), Advice: ru.Advice})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out
}

// eventTitle adds the names of crashed services / processes to the title.
func eventTitle(ru *eventRule, evs []report.Event) string {
	var names []string
	seen := map[string]bool{}
	add := func(n string) {
		if n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			names = append(names, n)
		}
	}
	for _, e := range evs {
		switch ru.Key {
		case "svc-crash":
			if n := svcNameFromMessage(e.Message); n != "" {
				add(n)
			}
		case "app-crash":
			add(strings.ToLower(crashExeRe.FindString(e.Message)))
		}
	}
	if len(names) == 0 {
		return ru.Title
	}
	if len(names) > 3 {
		names = append(names[:3], "…")
	}
	return ru.Title + ": " + strings.Join(names, ", ")
}

// analyzeEventRulesLocked raises one-shot alerts for new important events,
// one per rule. Events older than the cursor were handled before.
func (a *App) analyzeEventRulesLocked(rec *AgentRec, s Settings, prefix, title string, now time.Time) {
	retitleSvcCrashLocked(a) // старым алертам без имени службы добавить имя (1.0.50)
	r := rec.Report
	since := rec.RuleEventTime
	if since.IsZero() { // first report or upgrade: do not dig up old history
		since = now.Add(-6 * time.Hour)
		if rec.LastEventTime.After(since) {
			since = rec.LastEventTime
		}
	}
	groups := map[string][]report.Event{}
	newest := since
	for _, e := range r.Events {
		if !e.Time.After(since) {
			continue
		}
		if e.Time.After(newest) {
			newest = e.Time
		}
		ru := matchEventRule(e)
		if ru == nil {
			continue
		}
		if ru.Key == "svc-crash" {
			if ownNMSvc(e) { // 7031 собственной службы после автообновления — не сигналить
				continue
			}
			if n := svcNameFromMessage(e.Message); n != "" && matchIgnored(n, s.IgnoredServices) {
				continue
			}
		}
		groups[ru.Key] = append(groups[ru.Key], e)
	}
	rec.RuleEventTime = newest
	if s.EventRulesOff {
		return
	}
	for i := range eventRules {
		ru := &eventRules[i]
		evs := groups[ru.Key]
		if len(evs) == 0 {
			continue
		}
		sort.Slice(evs, func(i, j int) bool { return evs[i].Time.After(evs[j].Time) })
		e := evs[0]
		msg := fmt.Sprintf("%s [%s %d]: %s", e.Time.Local().Format("02.01 15:04"), e.Source, e.ID, trimRunes(e.Message, 220))
		if len(evs) > 1 {
			msg = fmt.Sprintf("Событий: %d, последнее — %s", len(evs), msg)
		}
		msg += "\n" + ru.Advice
		a.raiseLocked(alertSpec{Key: prefix + "evt:" + ru.Key + ":" + e.Time.Format(time.RFC3339Nano), ClientID: rec.ClientID, AgentID: rec.ID,
			Severity: ru.Sev, Title: title + ": " + eventTitle(ru, evs), Message: msg, OneShot: true})
	}
}
