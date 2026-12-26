package admin

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// «Что мониторить» (1.0.18): the administrator picks with checkboxes which
// groups of checks raise alerts for a server and which of its Windows
// services are watched. Data is still collected and shown — only the alerts
// are switched off.
//
//   - Client.ChecksOff: default groups switched off for the client's servers
//     (client form, can be chosen when the client is created);
//   - AgentRec.ChecksSet/ChecksOff: the server's own choice (agent page →
//     «Что мониторить»; a new agent shows a banner until the choice is made);
//   - AgentRec.SvcOff + Client.IgnoreServices + Settings.IgnoredServices:
//     services that do not raise alerts (stopped / crashed).
//
// The filter works in raiseLocked by the alert key «agent:<id>:<kind>».

// checkCat is a group of checks; Kinds are the alert kinds (the part of the
// key after "agent:<id>:"): a kind ending with ':' is a prefix, otherwise it
// matches exactly. The first matching group wins (svc-crash events belong to
// «services», the other events to «events»).
type checkCat struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Hint  string   `json:"hint"`
	Kinds []string `json:"-"`
	// WinOnly: Linux-агент не производит эти данные (журнал Windows, службы
	// Windows, 1С/SQL, Defender, Windows Update, Hyper-V, ИБП по USB…) — в
	// «⚙ Что мониторить» на странице Linux-агента группы не показываются
	// (1.0.203: «ерунда от винды» на Vinchin и других Linux-серверах).
	WinOnly bool `json:"winOnly,omitempty"`
}

var checkCats = []checkCat{
	{"disks", "Место на дисках", "мало места, прогноз заполнения; хранилища и снимки VMware", []string{"disk:", "forecast:", "snapshot:"}, false},
	{"smart", "Здоровье дисков", "S.M.A.R.T., Storage Spaces, перегрев; RAID и датчики сервера (ESXi, iDRAC/iLO)", []string{"smart:", "temp:", "raid:", "hwsensor:", "hwblind:"}, true},
	{"hwhealth", "Оборудование сервера", "температура в серверной (рост и порог), исправленные ошибки памяти (ECC, WHEA), резервирование и пропажа блоков питания, обороты вентиляторов, журнал оборудования iDRAC/iLO", []string{"room:", "ecc:", "psu:", "fan:", "sel:"}, false},
	{"load", "Загрузка ЦП и памяти", "долгая высокая загрузка", []string{"cpu", "mem"}, false},
	{"services", "Службы Windows", "остановленные службы с автозапуском и падения служб (список служб — ниже)", []string{"services", "evt:svc-crash:"}, true},
	{"apps", "1С и SQL", "службы 1С, SQL, лицензий; базы, журналы; память rphost", []string{"app:", "rphost", "rphost:", "db:", "dblog:"}, true},
	{"events", "Журнал событий", "BSOD, внезапные перезагрузки, ошибки дисков, сбои программ", []string{"evt:", "events:", "reboot:"}, true},
	{"backups", "Резервные копии", "папки с копиями, Windows Server Backup, Veeam, задания", []string{"backup:"}, false},
	{"sqlbackup", "Свежесть копий SQL", "полная резервная копия баз MS SQL не старше порога в Настройках (дней; 0 — не проверять)", []string{"sqlbackup"}, true},
	{"av", "Антивирус", "защита в реальном времени выключена", []string{"av"}, true},
	{"updates", "Обновления Windows", "обновления давно не устанавливались, Центр обновления не работает, установка по заданию не удалась", []string{"wu", "wuerr", "wujob:"}, true},
	{"software", "Программы и активация", "запрещённые программы (AnyDesk, TeamViewer… — список в настройках и у клиента), Windows или Office не активированы", []string{"swban", "act:"}, true},
	{"security", "Безопасность", "подбор паролей, новые администраторы, шифровальщики, угрозы", []string{"brute", "breach:", "newuser:", "newadmin:", "canary:", "logclear:", "lockouts:", "shadows:", "shadowsgone:", "ransom", "avthreat:"}, true},
	{"threats", "Вредоносные программы и аномалии", "майнеры, шифровальщики, DDoS-боты, черви, кража паролей; нагрузка, трафик и соединения намного выше обычного для этого времени", []string{"threat:", "anomaly:"}, true},
	{"hyperv", "Hyper-V", "состояние виртуальных машин, репликация, контрольные точки", []string{"hv", "vm:"}, true},
	{"ups", "ИБП (USB)", "питание от батареи, батарея на исходе, замена батареи — ИБП, подключённый к серверу по USB", []string{"ups:"}, true},
	{"isp", "Качество интернета", "потери и обрывы канала", []string{"net:", "isploss"}, false},
	{"offline", "Агент на связи", "тревога, если агент перестал присылать отчёты (только для серверов: рабочий компьютер может быть выключен — см. «Тип компьютера»)", []string{"offline"}, false},
}

// checkCatsFor: группы проверок для агента с такой ОС — у Linux-агента
// Windows-only группы не показываются (watchsel.js фильтрует по winOnly тоже,
// но список приходит уже отфильтрованным).
func checkCatsFor(os string) []checkCat {
	if !strings.Contains(strings.ToLower(os), "linux") {
		return checkCats
	}
	out := make([]checkCat, 0, len(checkCats))
	for _, c := range checkCats {
		if !c.WinOnly {
			out = append(out, c)
		}
	}
	return out
}

// checkCatOf returns the group of an alert key of the agent id ("" = none).
func checkCatOf(key, id string) string {
	kind := strings.TrimPrefix(key, "agent:"+id+":")
	if kind == key {
		return ""
	}
	for _, c := range checkCats {
		for _, k := range c.Kinds {
			if strings.HasSuffix(k, ":") && strings.HasPrefix(kind, k) || kind == k {
				return c.ID
			}
		}
	}
	return ""
}

// checksOffLocked: the groups switched off for the agent — its own choice,
// else the client's defaults.
func (a *App) checksOffLocked(rec *AgentRec) []string {
	if rec.ChecksSet {
		return rec.ChecksOff
	}
	if c := a.findClient(rec.ClientID); c != nil {
		return c.ChecksOff
	}
	return nil
}

// alertOffLocked: the alert key belongs to a switched-off group of the agent.
func (a *App) alertOffLocked(agentID, key string) bool {
	rec := a.agents[agentID]
	if rec == nil {
		return false
	}
	off := a.checksOffLocked(rec)
	if len(off) == 0 {
		return false
	}
	cat := checkCatOf(key, agentID)
	if cat == "" {
		return false
	}
	for _, o := range off {
		if o == cat {
			return true
		}
	}
	return false
}

// svcIgnoreListLocked: the comma list of services not to alert about on this
// server — global settings, the client's list and the server's unchecked
// services (by name and display name: crash events quote the display name).
func (a *App) svcIgnoreListLocked(rec *AgentRec, global string) string {
	parts := []string{global}
	if c := a.findClient(rec.ClientID); c != nil && strings.TrimSpace(c.IgnoreServices) != "" {
		for _, n := range strings.FieldsFunc(c.IgnoreServices, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
			if n = strings.TrimSpace(n); n != "" {
				parts = append(parts, n)
			}
		}
	}
	if len(rec.SvcOff) > 0 {
		disp := map[string]string{}
		if r := rec.Report; r != nil {
			for _, s := range r.AutoSvcs {
				disp[strings.ToLower(s.Name)] = s.Display
			}
			for _, s := range r.StoppedSvcs {
				disp[strings.ToLower(s.Name)] = s.Display
			}
			for _, s := range r.Apps {
				disp[strings.ToLower(s.Name)] = s.Display
			}
		}
		for _, n := range rec.SvcOff {
			parts = append(parts, n)
			if d := disp[strings.ToLower(n)]; d != "" && !strings.Contains(d, ",") && !strings.EqualFold(d, n) {
				parts = append(parts, d)
			}
		}
	}
	return strings.Join(parts, ",")
}

// SvcChoice is a line of the services list in «Что мониторить».
type SvcChoice struct {
	Name    string `json:"name"`
	Display string `json:"display,omitempty"`
	State   string `json:"state,omitempty"`
	// Desc: описание службы (Win32_Service) — подсказка при наведении (1.0.174)
	Desc    string `json:"desc,omitempty"`
	Crashes int    `json:"crashes,omitempty"` // «неожиданно завершилась» in the last 24 h
	App     bool   `json:"app,omitempty"`     // a business service (1C, SQL ...)
	Global  bool   `json:"global,omitempty"`  // ignored for everybody (settings)
	Client  bool   `json:"client,omitempty"`  // ignored for the whole client
	Off     bool   `json:"off,omitempty"`     // unchecked for this server
}

// svcChoicesLocked lists the server's services: auto-start ones (agent
// 1.0.18+), stopped, business services, services from crash events and the
// unchecked ones — in a fixed alphabetical order (the noisy-first order of
// earlier versions reshuffled the list on every state change).
func (a *App) svcChoicesLocked(rec *AgentRec, s Settings) []SvcChoice {
	var out []*SvcChoice
	byKey := map[string]*SvcChoice{}
	add := func(name, display, state string) *SvcChoice {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil
		}
		if c := byKey[strings.ToLower(name)]; c != nil {
			if c.Display == "" {
				c.Display = display
			}
			if state != "" {
				c.State = state
			}
			return c
		}
		if display != "" {
			if c := byKey[strings.ToLower(display)]; c != nil {
				return c
			}
		}
		c := &SvcChoice{Name: name, Display: display, State: state}
		out = append(out, c)
		byKey[strings.ToLower(name)] = c
		if display != "" {
			byKey[strings.ToLower(display)] = c
		}
		return c
	}
	r := rec.Report
	if r == nil {
		r = &report.Report{}
	}
	for _, sv := range r.AutoSvcs {
		if c := add(sv.Name, sv.Display, sv.State); c != nil && c.Desc == "" {
			c.Desc = sv.Desc
		}
	}
	for _, sv := range r.StoppedSvcs {
		if c := add(sv.Name, sv.Display, sv.State); c != nil && c.Desc == "" {
			c.Desc = sv.Desc
		}
	}
	for _, ap := range r.Apps {
		if ap.Kind == "1c-rphost" || ap.State == "NotFound" {
			continue
		}
		if c := add(ap.Name, ap.Display, ap.State); c != nil {
			c.App = true
		}
	}
	for _, e := range r.Events {
		if !evIs(e, "System", []string{"service control manager"}, 7031, 7034) {
			continue
		}
		if ownNMSvc(e) { // служба самого Zentrix CSL: рестарт при автообновлении — не «сбой»
			continue
		}
		if n := svcNameFromMessage(e.Message); n != "" {
			if c := add(n, "", ""); c != nil {
				c.Crashes++
			}
		}
	}
	for _, n := range rec.SvcOff {
		add(n, "", "")
	}
	var clientList string
	if c := a.findClient(rec.ClientID); c != nil {
		clientList = strings.Join(strings.FieldsFunc(c.IgnoreServices, func(r rune) bool { return r == ';' || r == '\n' }), ",")
	}
	off := map[string]bool{}
	for _, n := range rec.SvcOff {
		off[strings.ToLower(n)] = true
	}
	res := make([]SvcChoice, 0, len(out))
	for _, c := range out {
		c.Global = matchIgnored(c.Name, s.IgnoredServices) || c.Display != "" && matchIgnored(c.Display, s.IgnoredServices)
		c.Client = clientList != "" && (matchIgnored(c.Name, clientList) || c.Display != "" && matchIgnored(c.Display, clientList))
		c.Off = off[strings.ToLower(c.Name)]
		res = append(res, *c)
	}
	// Порядок фиксированный — по алфавиту (просьба 1.0.174: раньше сортировка
	// «сначала падавшие и остановленные» перетасовывала строки при каждом
	// изменении состояния — список невозможно было анализировать). Падения и
	// остановки видны по значкам, а не по позиции.
	sort.SliceStable(res, func(i, j int) bool {
		return strings.ToLower(firstNonEmpty(res[i].Display, res[i].Name)) < strings.ToLower(firstNonEmpty(res[j].Display, res[j].Name))
	})
	return res
}

// cleanChecks keeps known group IDs only.
func cleanChecks(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, id := range in {
		for _, c := range checkCats {
			if c.ID == id && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

func cleanNames(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range in {
		n = strings.TrimSpace(strings.ReplaceAll(n, ",", " "))
		if n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// applyChecksLocked stores the choice of a server and closes its alerts that
// are switched off now.
func (a *App) applyChecksLocked(rec *AgentRec, off, svcOff []string) {
	rec.ChecksSet, rec.ChecksOff, rec.SvcOff = true, off, svcOff
	ign := a.svcIgnoreListLocked(rec, a.data.Settings.IgnoredServices)
	prefix := "agent:" + rec.ID + ":"
	var keys []string
	for _, al := range a.alerts {
		if !al.Active || al.AgentID != rec.ID {
			continue
		}
		if a.alertOffLocked(rec.ID, al.Key) || alertOfIgnoredService(al, prefix, ign) {
			keys = append(keys, al.Key)
		}
	}
	for _, k := range keys {
		a.resolveLocked(k, "Отключено в «Что мониторить»", true)
	}
	// the alerts listing several services (e.g. «остановлены службы») are
	// rebuilt at once instead of waiting for the next report
	if rec.Report != nil && rec.Source != "zabbix" {
		a.analyzeLocked(rec, a.data.Settings)
	}
}

// dropOffAlertsLocked closes active alerts of the agent whose group is
// switched off (e.g. by the client's defaults after the alert was raised).
func (a *App) dropOffAlertsLocked(rec *AgentRec) {
	if len(a.checksOffLocked(rec)) == 0 {
		return
	}
	var keys []string
	for _, al := range a.alerts {
		if al.Active && al.AgentID == rec.ID && a.alertOffLocked(rec.ID, al.Key) {
			keys = append(keys, al.Key)
		}
	}
	for _, k := range keys {
		a.resolveLocked(k, "Отключено в «Что мониторить»", true)
	}
}

// alertOfIgnoredService: an active alert about a service that is not watched
// any more (a stopped business service or a crash of this service).
func alertOfIgnoredService(al *Alert, prefix, ign string) bool {
	kind := strings.TrimPrefix(al.Key, prefix)
	switch {
	case strings.HasPrefix(kind, "app:"):
		return matchIgnored(strings.TrimPrefix(kind, "app:"), ign)
	case strings.HasPrefix(kind, "evt:svc-crash:"):
		if n := svcNameFromMessage(al.Message); n != "" {
			return matchIgnored(n, ign)
		}
	}
	return false
}

// describeChecks: the journal line about a choice.
func describeChecks(off, svcOff []string) string {
	var titles []string
	for _, c := range checkCats {
		for _, o := range off {
			if o == c.ID {
				titles = append(titles, c.Title)
			}
		}
	}
	msg := "Все группы проверок включены"
	if len(titles) > 0 {
		msg = "Не сообщать: " + strings.Join(titles, ", ")
	}
	if len(svcOff) > 0 {
		msg += ". Не следить за службами: " + strings.Join(svcOff, ", ")
	}
	return msg
}

// apiAgentChecks: POST /api/agents/{id}/checks {checksOff, svcOff, sameClient}.
func (a *App) apiAgentChecks(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		ChecksOff  []string `json:"checksOff"`
		SvcOff     []string `json:"svcOff"`
		SameClient bool     `json:"sameClient"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	off, svcOff := cleanChecks(req.ChecksOff), cleanNames(req.SvcOff)
	a.mu.Lock()
	rec := a.agents[id]
	if rec == nil || rec.Source == "zabbix" {
		a.mu.Unlock()
		writeErr(w, 404, "агент не найден")
		return
	}
	if rec.Source != "" {
		svcOff, req.SameClient = nil, false // a hardware record (ESXi, iDRAC / iLO): groups only
	}
	a.applyChecksLocked(rec, off, svcOff)
	n := 0
	if req.SameClient && rec.ClientID != "" {
		for _, o := range a.agents {
			if o == rec || o.ClientID != rec.ClientID || o.Source != "" {
				continue
			}
			a.applyChecksLocked(o, append([]string(nil), off...), cleanNames(append(append([]string(nil), o.SvcOff...), svcOff...)))
			n++
		}
	}
	msg := describeChecks(off, svcOff)
	if n > 0 {
		msg += ". Применено ещё к серверам клиента: " + strconv.Itoa(n)
	}
	a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": выбрано, что мониторить", msg)
	a.mu.Unlock()
	a.requestAgentSave()
	writeJSON(w, map[string]interface{}{"ok": true, "others": n})
}
