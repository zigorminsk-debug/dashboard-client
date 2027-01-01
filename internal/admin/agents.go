package admin

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// AgentRec is a client server running Zentrix CSL Agent.
// reportOS: строка ОС из последнего отчёта агента ("" — отчёта ещё нет);
// для фильтра «Что мониторить» (checkCatsFor) и Windows-only проверок.
func (r *AgentRec) reportOS() string {
	if r == nil || r.Report == nil {
		return ""
	}
	return r.Report.OS
}

type AgentRec struct {
	ID           string    `json:"id"`
	Hostname     string    `json:"hostname"`
	ClientID     string    `json:"clientId"`
	ViaGlobalKey bool      `json:"viaGlobalKey"`
	RemoteAddr   string    `json:"remoteAddr"`
	FirstSeen    time.Time `json:"firstSeen"`
	LastSeen     time.Time `json:"lastSeen"`
	// UpdateGrace: пауза тревоги «агент не выходит на связь» после команды
	// «⬆ Обновить» (grace.go, 1.0.66): агент перезапускается для установки
	// новой версии — не тревожим до его следующего отчёта (≤ 5 мин).
	UpdateGrace   time.Time      `json:"-"`
	LastEventTime time.Time      `json:"lastEventTime"`
	RuleEventTime time.Time      `json:"ruleEventTime,omitempty"` // cursor of the important-event rules
	Report        *report.Report `json:"report"`
	CPUHistory    []float64      `json:"cpuHistory"`
	MemHistory    []float64      `json:"memHistory"`
	Commands      []*CommandLog  `json:"commands,omitempty"`
	Forecasts     []DiskForecast `json:"forecasts,omitempty"`
	// DiskHist — разреженная история счётчиков ошибок и износа физических
	// дисков, DiskTrends — выводы по ней (disktrend.go, 1.0.271).
	DiskHist   map[string]*DiskHist `json:"diskHist,omitempty"`
	// VulnHist — находки «Контроля уязвимостей» по дням (vulns.go, 1.0.306).
	VulnHist []VulnPoint `json:"vulnHist,omitempty"`
	DiskTrends []DiskTrend          `json:"diskTrends,omitempty"`
	// Room — температура воздуха на входе сервера (в серверной) по часам;
	// PSUSeen — блоки питания, которые сервер сообщал (имя → когда видели
	// последний раз) — у записей оборудования (hwhealth.go, 1.0.272).
	Room    *RoomHist            `json:"room,omitempty"`
	PSUSeen map[string]time.Time `json:"psuSeen,omitempty"`
	// Fans — обороты вентиляторов, RaidTasks — проходы Patrol Read и
	// Consistency Check контроллеров (hwtrend.go, 1.0.273).
	Fans      map[string]*FanHist      `json:"fans,omitempty"`
	RaidTasks map[string]*RaidTaskSeen `json:"raidTasks,omitempty"`
	// Net is the internet channel measured by the agent (isp.go), NetOutages
	// the outages of the channel (the last 400 days).
	Net        *NetNow            `json:"net,omitempty"`
	NetOutages []report.NetOutage `json:"netOutages,omitempty"`
	// Source "zabbix": the data is polled from a Zabbix agent of the host
	// HostID (zabbix.go), not reported by Zentrix CSL Agent; "hardware": the
	// RAID / disks / sensors of the server HostID (hardware.go).
	Source string `json:"source,omitempty"`
	// NoAutoAssign: the admin chose «не назначен» by hand — autoAssignLocked
	// (agentfix.go) does not attach the agent to a client by its addresses.
	NoAutoAssign bool `json:"noAutoAssign,omitempty"`
	// MachineID: the identity sent by agents 1.0.18+ (agentid.go). DupAt:
	// the last time two different computers reported under this record.
	MachineID string `json:"machineId,omitempty"`
	// WUJobSeen: the job of Windows Update (ID:state) already written to the
	// journal (winupdate.go)
	WUJobSeen string `json:"wuJobSeen,omitempty"`
	// Kind: "" — detected automatically, "server" / "pc" — chosen by hand
	// (pcrole.go): a workstation raises no «не выходит на связь» alert.
	Kind      string    `json:"kind,omitempty"`
	DupAt     time.Time `json:"dupAt,omitempty"`
	DupInfo   string    `json:"dupInfo,omitempty"`
	peers     []*agentPeer
	peerSeq   uint64
	dupLogged time.Time
	// namesakeLogged: autoAssignLocked explained once why it did not attach
	namesakeLogged bool
	HostID         string `json:"hostId,omitempty"`
	PollErr        string `json:"pollErr,omitempty"`
	Via            string `json:"via,omitempty"` // who polls the Zabbix agent / hardware: "" = this computer, else agent name
	// HWPin: the certificate / SSH host key of the device of a hardware
	// record, remembered on the first poll for HWPinKey (hardware.go).
	HWPin    string `json:"hwPin,omitempty"`
	HWPinKey string `json:"hwPinKey,omitempty"`
	// Logons: the logon history of this computer (1.0.48, report.LogonEvent)
	// — merged by key, the newest 2000 entries of the last 90 days stay;
	// «История входов» on the agent page and the Ctrl+K search.
	Logons []report.LogonEvent `json:"logons,omitempty"`
	// Sec is the security state: the last data, baselines, journal (security.go).
	Sec *SecState `json:"sec,omitempty"`
	// VMExpect: Hyper-V virtual machines that must be running (seen running;
	// removed by «Выключена намеренно»), VM ID -> name (hyperv.go)
	VMExpect   map[string]string `json:"vmExpect,omitempty"`
	forecastAt time.Time
	diskTrendAt time.Time
	// «Что мониторить» (watchsel.go): ChecksSet — the administrator has made
	// the choice (until then the client's defaults apply and the agent page
	// asks for it); ChecksOff — switched-off groups; SvcOff — services of
	// this server that are not watched.
	ChecksSet bool     `json:"checksSet,omitempty"`
	ChecksOff []string `json:"checksOff,omitempty"`
	SvcOff    []string `json:"svcOff,omitempty"`
	// DiskRules: own free-space thresholds of volumes by mount (diskrules.go)
	DiskRules map[string]DiskRule `json:"diskRules,omitempty"`
	// InitChecksAt: the installer's choice (Report.InitChecks.At) already
	// applied — a new installation with a new choice is applied again.
	InitChecksAt int64 `json:"initChecksAt,omitempty"`
	// RelayPort: the administrator made this agent the main agent of its
	// network, accepting the other agents on this LAN port (relay.go).
	// RelayID: the main agent this one reports through (believed headers).
	RelayPort int    `json:"relayPort,omitempty"`
	RelayID   string `json:"relayId,omitempty"`
	// SecLogDays: retention of the local security log on this server
	// (0 = Settings.SecLogDays). secLog*: transient request/response state
	// for fetching the agent log; the received payload is currently memory-only.
	SecLogDays   int `json:"secLogDays,omitempty"`
	secLogReq    *report.SecLogRequest
	secLogReqAt  time.Time
	secLogSentAt time.Time
	secLog       *report.SecLogData
	secLogAt     time.Time
	secLogErr    string
}

// DiskForecast predicts when a volume will be full.
type DiskForecast struct {
	Mount     string  `json:"mount"`
	Days      float64 `json:"days"` // -1 = not growing
	GrowthGB  float64 `json:"growthGBPerDay"`
	FreeGB    float64 `json:"freeGB"`
	BasedDays float64 `json:"basedOnDays"`
}

func (a *App) loadAgents() {
	b, err := os.ReadFile(filepath.Join(a.dir, "agents.json"))
	if err != nil {
		return
	}
	var list []*AgentRec
	if json.Unmarshal(b, &list) == nil {
		for _, r := range list {
			a.agents[r.ID] = r
			a.loadSecLogSnapshot(r)
		}
	}
}

func (a *App) saveAgents() {
	a.saveLan()
	a.saveNetGuard()
	a.mu.RLock()
	list := make([]*AgentRec, 0, len(a.agents))
	for _, r := range a.agents {
		list = append(list, r)
	}
	b, err := json.Marshal(list)
	a.mu.RUnlock()
	if err == nil {
		writeFileAtomic(filepath.Join(a.dir, "agents.json"), b)
	}
}

func keyEq(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// handleReport stores an agent report and evaluates thresholds.
func (a *App) handleReport(key, remote string, r *report.Report) (report.Reply, error) {
	return a.handleReportVia(key, remote, "", "", r)
}

// handleReportVia: relayMID / relayPeer — the headers of a main agent that
// passed the report on (relay.go).
func (a *App) handleReportVia(key, remote, relayMID, relayPeer string, r *report.Report) (report.Reply, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.data.Settings
	var client *Client
	global := false
	for _, c := range a.data.Clients {
		if keyEq(key, c.AgentKey) {
			client = c
			break
		}
	}
	if client == nil {
		if !keyEq(key, s.AgentKey) {
			return report.Reply{}, fmt.Errorf("неверный ключ агента")
		}
		global = true
	}
	relayRec, peerIP := a.relayOfLocked(client, global, remote, relayMID, relayPeer)
	if relayRec != nil {
		remote = peerIP // the computer itself, not its main agent
	}
	host := strings.TrimSpace(r.Hostname)
	if host == "" {
		host = remote
	}
	scope := "global"
	if client != nil {
		scope = client.ID
	}
	now := time.Now()
	id, reset := a.agentIDLocked(scope, host, remote, r, now)
	if reset {
		return report.Reply{OK: true, ResetID: true, Interval: s.AgentInterval}, nil
	}
	rec := a.agents[id]
	if rec == nil {
		rec = &AgentRec{ID: id, Hostname: host, FirstSeen: now, LastEventTime: now.Add(-24 * time.Hour)}
		a.agents[id] = rec
		cname := "не назначен"
		if client != nil {
			cname = client.Name
			rec.ClientID = client.ID
		}
		a.logLocked("info", rec.ClientID, "Подключён новый агент: "+host, "Клиент: "+cname+", адрес "+remote)
	}
	if client != nil {
		if rec.ClientID != client.ID && rec.ClientID != "" {
			a.agentLeftClientLocked(rec, rec.ClientID, now) // reinstalled with another client's key
		}
		rec.ClientID = client.ID
	} else if rec.ClientID != "" {
		// an agent with the common key assigned to a client by hand ("Агенты"
		// → client): it works for that client — network scan, checks of local
		// devices, backup folders, services (before, these settings were only
		// sent to agents installed with the client's own key)
		client = a.findClient(rec.ClientID)
	} else if relayRec != nil && !rec.NoAutoAssign {
		// the common key behind a main agent: the computer is in the network
		// of the main agent's client
		if c := a.findClient(relayRec.ClientID); c != nil {
			client, rec.ClientID = c, c.ID
			a.logLocked("info", rec.ClientID, "Агент "+host+" привязан к клиенту "+c.Name+" автоматически", "Он передаёт данные через главного агента "+relayRec.Hostname+" этого клиента.")
		}
	}
	if mid := strings.TrimSpace(r.MachineID); mid != "" {
		rec.MachineID = mid
	}
	rec.ViaGlobalKey = global
	if relayRec != nil && relayRec != rec {
		if rec.RelayID != relayRec.ID {
			a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": передаёт данные через главного агента "+relayRec.Hostname, "Адрес в локальной сети: "+remote)
		}
		rec.RelayID = relayRec.ID
	} else {
		rec.RelayID = ""
	}
	rec.Hostname = host
	rec.RemoteAddr = remote
	rec.LastSeen = now
	rec.UpdateGrace = time.Time{} // агент на связи — пауза «обновляется» больше не нужна
	if r.Partial && rec.Report != nil {
		keepHeavy(r, rec.Report)
	}
	keepSoftware(r, rec.Report)
	oldVer := ""
	if rec.Report != nil {
		oldVer = rec.Report.AgentVersion
	}
	if r.AgentVersion == "" {
		r.AgentVersion = oldVer // частичный отчёт без версии не должен сбрасывать сравнение
	}
	if err := a.takeSecLogLocked(rec, r, now); err != nil {
		return report.Reply{}, err
	}
	rec.Report = r
	a.autoRustDeskLocked(rec, oldVer)
	if ic := r.InitChecks; ic != nil {
		if ic.At != rec.InitChecksAt && rec.Source == "" {
			rec.InitChecksAt = ic.At
			rec.ChecksSet, rec.ChecksOff, rec.SvcOff = true, cleanChecks(ic.Off), cleanNames(ic.SvcOff)
			a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": при установке агента выбрано, что мониторить", describeChecks(rec.ChecksOff, rec.SvcOff))
		}
		r.InitChecks = nil // applied; not kept in the stored report
	}
	if client == nil {
		client = a.autoAssignLocked(rec) // «IP агента указан в узле клиента»
	}
	rec.CPUHistory = appendCap(rec.CPUHistory, r.CPU, 120)
	rec.MemHistory = appendCap(rec.MemHistory, r.MemPct, 120)
	a.recordAgentHistoryLocked(rec, now)
	a.recordVMHistoryLocked(rec, now) // серии ВМ (HV/ESXi, 1.0.183)
	a.recordNetLocked(rec, r, now)
	if len(r.CommandResults) > 0 {
		a.storeResultsLocked(rec, r.CommandResults)
	}
	if len(r.ConsoleEvents) > 0 {
		a.consoleEventsLocked(rec, r.ConsoleEvents, now)
		r.ConsoleEvents = nil // in the journal; not kept in the stored report
	}
	if len(r.Calls) > 0 {
		a.assistCallsLocked(rec, r.Calls, now)
		r.Calls = nil // в журнале и тревоге; в сохранённом отчёте не хранится
	}
	if hr := r.Help; hr != nil {
		// remote support session stream (help.go, 1.0.67): screen, abort,
		// chat, terminal output. Applied here; not kept in the stored report.
		a.helpApplyReportLocked(rec, hr, now)
		r.Help = nil
	}
	a.mergeLogonsLocked(rec, r, now)
	if !r.OfflineSince.IsZero() && r.FailedSends > 0 && a.standby == nil {
		a.logLocked("warning", rec.ClientID, "Агент "+host+" не мог связаться с Zentrix CSL",
			fmt.Sprintf("С %s по %s, неудачных попыток: %d. Последняя ошибка: %s. Если так сообщают сразу несколько агентов — проблема была на стороне компьютера Zentrix CSL (выключен, нет интернета, отключён VPN).",
				r.OfflineSince.Local().Format("02.01 15:04"), now.Format("15:04"), r.FailedSends, trimRunes(r.LastSendErr, 200)))
	}
	if client != nil {
		if len(r.Probes) > 0 {
			a.applyProbeResultsLocked(client, rec, r.Probes, s, now)
		}
		if !r.LanScanAt.IsZero() {
			a.mergeLanLocked(client, rec, r, now)
		}
	}
	r.LanDevices = nil // kept in lan.json, not in every stored report
	a.netGuardReportLocked(client, rec, r, now) // контроль локальной сети (netguard.go)
	a.resolveLocked("agent:"+id+":offline", fmt.Sprintf("Агент %s снова на связи", host), false)
	a.analyzeLocked(rec, s)
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	reply := report.Reply{OK: true, Interval: s.AgentInterval, AgentLatest: a.agentLatestLocked()}
	if client != nil {
		reply.Client = client.Name
		reply.TasksSet = true
		// Vinchin rules are targeted by the stable agent ID when the rule was
		// created from the agent page. Keep the hostname fallback for old rules.
		reply.BackupTasks = backupTasksFor(client, host, rec.ID)
		reply.ServicesSet = true
		reply.Services = watchedServices(client)
		reply.ProbesSet = true
		reply.Probes = a.probesForLocked(client, rec, s, now)
		if !client.LanScanOff {
			reply.LanScanMin = defaultLanScanMin
		}
	}
	reply.SecuritySet, reply.Security = true, a.secSettingsFor(client, s, rec)
	reply.SecLog = a.secLogReplyLocked(rec, now)
	a.netGuardReplyLocked(client, rec, &reply, now)
	reply.RelaySet, reply.RelayPort = true, rec.RelayPort
	reply.RelayKeys = a.relayKeysLocked(rec)
	reply.CommandsSet, reply.AllowCommands = true, s.AgentCommands
	// Тип «ПК/сервер» (1.0.163): на серверах агент убирает ярлык
	// «Позвать администратора» — он нужен только на рабочих ПК.
	reply.WorkstationSet, reply.Workstation = true, agentIsPC(rec)
	reply.ConsoleAuth = a.consoleAuthReplyLocked(rec, r, relayRec != nil && relayRec != rec)
	reply.Commands = a.takeCommandsLocked(rec)
	reply.Help = a.helpConsumeLocked(rec) // remote support session control (help.go)
	reply.WatchSet, reply.Watch = true, a.watchForLocked(rec, now)
	reply.SoftwareSum = softwareSum(r)
	a.failoverForAgentLocked(rec, &reply)
	if a.standby != nil && a.standby.Returning {
		reply.GoPrimary = true
	}
	return reply, nil
}

// backupTasksFor returns the backup checks for an agent. agentID is optional
// for compatibility with older callers/tests; Vinchin rules created from an
// agent page use it because a display hostname can change or can differ from
// the name the agent reports. Old rules continue to use the hostname match.
func backupTasksFor(c *Client, host string, agentID ...string) []report.BackupTask {
	out := []report.BackupTask{}
	id := ""
	if len(agentID) > 0 {
		id = strings.TrimSpace(agentID[0])
	}
	for _, b := range c.Backups {
		isVinchin := strings.EqualFold(strings.TrimSpace(b.Kind), "vinchin")
		vinName := strings.TrimSpace(b.Name)
		if vinName == "" {
			vinName = "без названия (" + strings.TrimSpace(b.Path) + ")"
		}
		// правило Vinchin содержит логин и пароль консоли: без конкретного
		// сервера оно не уходит никому — иначе пароль уехал бы всем агентам
		// клиента. Для новых правил серверная страница сохраняет AgentID, а
		// старые правила используют точное имя агента.
		if isVinchin && strings.TrimSpace(b.Agent) == "" && strings.TrimSpace(b.AgentID) == "" {
			log.Printf("Vinchin: правило %q клиента %s НЕ доставлено: не выбран сервер-агент (привязка в правиле)", vinName, c.Name)
			continue
		}
		if strings.TrimSpace(b.Path) == "" {
			if isVinchin {
				log.Printf("Vinchin: правило %q клиента %s НЕ доставлено: пустой адрес консоли", vinName, c.Name)
			}
			continue
		}
		if b.AgentID != "" {
			if id == "" || !strings.EqualFold(strings.TrimSpace(b.AgentID), id) {
				continue
			}
		} else if b.Agent != "" && !strings.EqualFold(strings.TrimSpace(b.Agent), host) {
			continue
		}
		name := b.Name
		if name == "" {
			name = b.Path
		}
		out = append(out, report.BackupTask{Name: name, Path: b.Path, Mask: b.Mask, MaxAgeHours: b.MaxAgeHours, MinMB: b.MinMB,
			Kind: b.Kind, User: b.User, Pass: b.Pass, APIKey: b.APIKey})
	}
	return out
}

func (a *App) recordAgentHistoryLocked(rec *AgentRec, now time.Time) {
	r := rec.Report
	k := "agent:" + rec.ID + ":"
	a.history.Add(k+"cpu", now, r.CPU)
	a.history.Add(k+"mem", now, r.MemPct)
	for _, d := range r.Disks {
		if d.Total > 0 {
			a.history.Add(k+"diskused:"+d.Mount, now, float64(d.Total-d.Free)/(1<<30))
		}
	}
	for _, db := range r.Databases {
		a.history.Add(k+"db:"+db.Instance+"/"+db.Name, now, db.DataMB+db.LogMB)
	}
}

// diskForecastsLocked estimates when the volumes will be full (hourly).
func (a *App) diskForecastsLocked(rec *AgentRec, now time.Time) {
	if now.Sub(rec.forecastAt) < time.Hour && rec.Forecasts != nil {
		return
	}
	rec.forecastAt = now
	var out []DiskForecast
	for _, d := range rec.Report.Disks {
		if d.Total == 0 {
			continue
		}
		pts := a.history.QueryRes("agent:"+rec.ID+":diskused:"+d.Mount, now.AddDate(0, 0, -21), now.Add(time.Hour), 1)
		used := float64(d.Total-d.Free) / (1 << 30)
		total := float64(d.Total) / (1 << 30)
		eta, slope := Forecast(pts, used, total, now)
		f := DiskForecast{Mount: d.Mount, Days: -1, GrowthGB: round2(slope), FreeGB: round2(total - used)}
		if len(pts) > 1 {
			f.BasedDays = round2(float64(pts[len(pts)-1].T-pts[0].T) / 86400)
		}
		if eta >= 0 {
			f.Days = round2(eta.Hours() / 24)
		}
		out = append(out, f)
	}
	rec.Forecasts = out
}

func appendCap(h []float64, v float64, n int) []float64 {
	h = append(h, v)
	if len(h) > n {
		h = h[len(h)-n:]
	}
	return h
}

func (a *App) agentTitle(rec *AgentRec) string {
	if c := a.findClient(rec.ClientID); c != nil {
		return c.Name + " / " + rec.Hostname
	}
	return rec.Hostname
}

func gb(v uint64) string { return fmt.Sprintf("%.1f ГБ", float64(v)/(1<<30)) }

func matchIgnored(name, list string) bool {
	n := strings.ToLower(name)
	for _, p := range strings.Split(list, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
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

// analyzeLocked turns a report into alerts.
func (a *App) analyzeLocked(rec *AgentRec, s Settings) {
	r := rec.Report
	s.IgnoredServices = a.svcIgnoreListLocked(rec, s.IgnoredServices) // + client's and server's (watchsel.go)
	prefix := "agent:" + rec.ID + ":"
	title := a.agentTitle(rec)
	keep := map[string]bool{}
	raise := func(kind, sev, t, msg string) {
		k := prefix + kind
		keep[k] = true
		a.raiseLocked(alertSpec{Key: k, ClientID: rec.ClientID, AgentID: rec.ID, Severity: sev, Title: title + ": " + t, Message: msg})
	}
	for _, d := range r.Disks {
		rule := diskRuleOf(rec, d.Mount) // own thresholds of the volume (diskrules.go)
		msg := fmt.Sprintf("Свободно %s из %s (%.1f%%)", gb(d.Free), gb(d.Total), d.FreePct)
		if rule != nil {
			msg += ". Свой порог для " + d.Mount + ": " + diskRuleText(rule)
		}
		switch diskLevel(d, rule, s) {
		case "critical":
			raise("disk:"+d.Mount, "critical", "критически мало места на "+d.Mount, msg)
		case "warning":
			raise("disk:"+d.Mount, "warning", "мало места на "+d.Mount, msg)
		}
	}
	if n := rec.Net; n != nil && !n.Blocked && n.Min15 >= 10 {
		thr := ispLossThreshold(s)
		active := false
		for _, al := range a.alerts {
			if al.Key == prefix+"isploss" && al.Active {
				active = true
			}
		}
		if thr < 100 && (n.Loss15 >= thr || (active && n.Loss15 >= thr/2)) {
			raise("isploss", "warning", fmt.Sprintf("потери в интернет-канале %.0f%%", n.Loss15),
				fmt.Sprintf("За последние 15 минут не прошло %.1f%% соединений с контрольными адресами в интернете, средняя задержка %.0f мс. Проверьте канал провайдера и роутер; отчёт для провайдера — «Отчёты» → «Качество интернета».", n.Loss15, n.Ms15))
		}
	}
	for _, p := range r.PhysDisks {
		h := strings.ToLower(p.Health)
		if p.PredictFailure || (h != "" && h != "healthy" && h != "ok" && h != "0") {
			msg := fmt.Sprintf("Диск %s %s: состояние «%s»", p.Name, p.Serial, p.Health)
			if p.PredictFailure {
				msg += ", S.M.A.R.T. предсказывает отказ"
			}
			if p.OpStatus != "" && !strings.EqualFold(p.OpStatus, "OK") {
				msg += ", статус: " + p.OpStatus
			}
			raise("smart:"+p.Name+p.Serial, "critical", "проблема с диском", msg+". Срочно проверьте резервные копии!")
		} else if p.ReadErrors > 0 || p.WriteErrors > 0 {
			raise("smart:"+p.Name+p.Serial, "warning", "ошибки чтения/записи диска",
				fmt.Sprintf("Диск %s: неисправимых ошибок чтения %d, записи %d", p.Name, p.ReadErrors, p.WriteErrors))
		}
	}
	// CPU / memory: require the condition for several consecutive reports
	if s.CPUWarnPct > 0 && sustained(rec.CPUHistory, s.CPUWarnPct, 5) {
		raise("cpu", "warning", "высокая загрузка ЦП", fmt.Sprintf("Загрузка ЦП %.0f%% продолжительное время", r.CPU))
	}
	if s.MemWarnPct > 0 && sustained(rec.MemHistory, s.MemWarnPct, 5) {
		raise("mem", "warning", "не хватает памяти", fmt.Sprintf("Занято %.0f%% ОЗУ (свободно %s из %s)", r.MemPct, gb(r.MemFree), gb(r.MemTotal)))
	}
	appSvc := analyzeApps(r, s, raise)
	a.analyzeBackupsLocked(rec, s, raise)
	a.analyzeDatabasesLocked(rec, s, raise)
	a.diskForecastsLocked(rec, time.Now())
	a.diskTrendsLocked(rec, time.Now())
	raiseDiskTrends(rec, raise)
	a.hwHealthLocked(rec, s, time.Now(), raise) // серверная, ECC, блоки питания (hwhealth.go)
	if s.DiskForecastDays > 0 {
		for _, f := range rec.Forecasts {
			if f.Days >= 0 && f.Days <= float64(s.DiskForecastDays) && f.BasedDays >= 3 && !diskOff(rec, f.Mount) {
				raise("forecast:"+f.Mount, "warning", "диск "+f.Mount+" скоро заполнится",
					fmt.Sprintf("По текущему темпу (+%.1f ГБ/сутки) свободное место (%.1f ГБ) закончится примерно через %s", f.GrowthGB, f.FreeGB, pluralDays(int(f.Days+0.5))))
			}
		}
	}
	if s.AlertStoppedSvc {
		var names []string
		for _, sv := range r.StoppedSvcs {
			if !matchIgnored(sv.Name, s.IgnoredServices) && !appSvc[strings.ToLower(sv.Name)] {
				names = append(names, sv.Display)
			}
		}
		if len(names) > 0 {
			raise("services", "warning", "остановлены службы", "Автозапускаемые службы не работают: "+strings.Join(names, ", "))
		}
	}
	for _, p := range r.PhysDisks {
		if p.Temperature >= 60 {
			raise("temp:"+p.Name+p.Serial, "warning", "перегрев диска", fmt.Sprintf("Температура диска %s: %.0f °C", p.Name, p.Temperature))
		}
	}
	if r.Antivirus != nil && r.Antivirus.Name != "" && (!r.Antivirus.Enabled || !r.Antivirus.RealTime) {
		raise("av", "warning", "антивирус выключен", r.Antivirus.Name+": защита в реальном времени отключена. Включить: страница агента → «Удалённые действия» → «🛡 Включить защиту».")
	}
	if r.Antivirus != nil && r.Antivirus.Name != "" && r.Antivirus.Enabled && r.Antivirus.RealTime &&
		s.AVSigAgeDays > 0 && r.Antivirus.SigAgeDay > s.AVSigAgeDays {
		raise("av-sig", "warning", "базы антивируса устарели",
			fmt.Sprintf("%s: базы не обновлялись %d дн. (порог %d). Обновить: страница агента → «Удалённые действия» → «⬇ Обновить базы».", r.Antivirus.Name, r.Antivirus.SigAgeDay, s.AVSigAgeDays))
	}
	if r.RDP != nil && r.RDP.Enabled && !r.RDP.NLA {
		raise("rdp-nla", "warning", "RDP без NLA",
			"На компьютере включён удалённый рабочий стол, но NLA выключен: к окну входа можно обратиться подбором пароля ещё до сеанса. Включить: страница агента → «Удалённые действия» → «🔑 Включить NLA в RDP».")
	}
	analyzeHardwareLocked(r, s, raise)
	analyzeAgentUPS(r, raise, func(kind string) time.Time {
		for _, al := range a.alerts {
			if al.Active && al.Key == prefix+kind {
				return al.Since
			}
		}
		return time.Now()
	})
	a.analyzeHyperVLocked(rec, s, prefix, title, raise, keep, time.Now())
	a.analyzeWULocked(rec, s, raise, time.Now())
	a.analyzeSoftwareLocked(rec, raise)
	a.vulnTrackLocked(rec, s, time.Now()) // контроль уязвимостей: точка истории дня (vulns.go)
	a.analyzeSecurityLocked(rec, s, prefix, title, keep, time.Now())
	a.analyzeAnomaliesLocked(rec, s, prefix, title, keep, time.Now())
	analyzeDataDir(r, raise)
	a.analyzeExeHash(r, prefix, keep, raise)
	a.relayAlerts(rec, raise)
	a.resolvePrefixLocked(prefix, mergeKeep(keep, prefix+"offline"))
	a.dropOffAlertsLocked(rec) // groups switched off since (client defaults)

	// important events (reboot, BSOD, disk, crashes ...) -> one alert per rule;
	// before the generic block: it moves LastEventTime used as a start point
	a.analyzeEventRulesLocked(rec, s, prefix, title, time.Now())
	// other new critical events -> one-shot alert
	if s.AlertCritEvents {
		var fresh []report.Event
		newest := rec.LastEventTime
		for _, e := range r.Events {
			if e.Time.After(rec.LastEventTime) {
				if e.Level == 1 && (s.EventRulesOff || matchEventRule(e) == nil) { // rule events get their own alert
					fresh = append(fresh, e)
				}
				if e.Time.After(newest) {
					newest = e.Time
				}
			}
		}
		rec.LastEventTime = newest
		if len(fresh) > 0 {
			e := fresh[0]
			msg := fmt.Sprintf("%s [%s %d]: %s", e.Time.Local().Format("02.01 15:04"), e.Source, e.ID, trimRunes(e.Message, 180))
			if len(fresh) > 1 {
				msg = fmt.Sprintf("Новых критических событий: %d. Последнее — %s", len(fresh), msg)
			}
			a.raiseLocked(alertSpec{Key: prefix + "events:" + newest.Format(time.RFC3339Nano), ClientID: rec.ClientID, AgentID: rec.ID,
				Severity: "warning", Title: title + ": критические события в журнале", Message: msg, OneShot: true})
		}
	}
}

// autoRustDeskLocked (1.0.125, пересмотр 1.0.163): агент обновился (в отчёте
// другая версия). RustDesk — только на рабочих ПК (просьба владельца):
//   - ПК без RustDesk (нет ID) — ставим, как раньше (1.0.125);
//   - сервер со стоящим RustDesk — при обновлении снимаем командой
//     rustdesk-uninstall (нужен агент 1.0.163+);
//   - сервер без RustDesk — ничего не делаем.
//
// Одна попытка на обновление (при повторе той же версии — не трогаем);
// не-Windows пропускается.
func (a *App) autoRustDeskLocked(rec *AgentRec, oldVer string) {
	r := rec.Report
	if r == nil || oldVer == "" || r.AgentVersion == "" || oldVer == r.AgentVersion {
		return
	}
	if !strings.Contains(strings.ToLower(r.OS), "windows") {
		return
	}
	if !agentIsPC(rec) {
		// сервер: RustDesk не нужен — при обновлении удалить, если стоит
		if r.RustDeskID == "" || versionLess(r.AgentVersion, "1.0.163") {
			return
		}
		for _, c := range a.commands {
			if c.AgentID == rec.ID && c.Action == "rustdesk-uninstall" {
				return // уже в очереди
			}
		}
		if _, _, err := a.queueLocked(rec.ID, "rustdesk-uninstall", "", nil); err != nil {
			return
		}
		a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": агент обновлён до "+r.AgentVersion+" — это сервер, RustDesk не нужен, удаление запрошено автоматически",
			"RustDesk ставится и проверяется только на рабочих ПК. Служба и программа снимаются при ближайшем отчёте агента (1.0.163+).")
		return
	}
	// ПК: RustDesk не установлен → поставить
	if r.RustDeskID != "" {
		return
	}
	// 1.0.291: у клиента распространение RustDesk выключено — не ставим
	if a.rustDeskOffLocked(rec) {
		return
	}
	if versionLess(r.AgentVersion, "1.0.90") {
		return
	}
	for _, c := range a.commands {
		if c.AgentID == rec.ID && c.Action == "rustdesk-install" {
			return // уже в очереди
		}
	}
	if _, _, err := a.queueLocked(rec.ID, "rustdesk-install", "", nil); err != nil {
		return // нет разрешённых команд, сервер не настроен и т.п.
	}
	a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": агент обновлён до "+r.AgentVersion+", RustDesk не установлен — установка запрошена автоматически",
		"Ссылка MSI, сервер и ключ — из Настроек («Подключение агентов»). Установка тихая; после неё ID появится в карточке «Система».")
}

// rustDeskOffLocked (1.0.291): у клиента агента выключено распространение
// RustDesk (флажок в карточке клиента).
func (a *App) rustDeskOffLocked(rec *AgentRec) bool {
	if rec == nil || rec.ClientID == "" {
		return false
	}
	c := a.findClient(rec.ClientID)
	return c != nil && c.RustDeskOff
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("02.01.2006 15:04")
}

func (a *App) analyzeDatabasesLocked(rec *AgentRec, s Settings, raise func(kind, sev, t, msg string)) {
	now := time.Now()
	var noBackup []string
	for _, db := range rec.Report.Databases {
		name := db.Name
		if db.Instance != "." {
			name = db.Instance + "\\" + db.Name
		}
		if db.State != "" && !strings.EqualFold(db.State, "ONLINE") {
			raise("db:"+db.Instance+"/"+db.Name, "critical", "база данных "+db.Name+" недоступна", "Состояние базы «"+name+"»: "+db.State)
			continue
		}
		low := strings.ToLower(db.Name)
		if !db.BackupKnown || low == "tempdb" || low == "model" {
			continue
		}
		if s.SQLBackupDays > 0 && (db.LastFull.IsZero() || now.Sub(db.LastFull) > time.Duration(s.SQLBackupDays)*24*time.Hour) {
			if low != "master" && low != "msdb" {
				noBackup = append(noBackup, db.Name+" ("+fmtTime(db.LastFull)+")")
			}
		}
		if strings.EqualFold(db.Recovery, "FULL") && db.LogMB > 1024 && db.LogMB > db.DataMB &&
			(db.LastLog.IsZero() || now.Sub(db.LastLog) > 48*time.Hour) {
			raise("dblog:"+db.Instance+"/"+db.Name, "warning", "растёт журнал транзакций "+db.Name,
				fmt.Sprintf("Журнал %.1f ГБ больше данных (%.1f ГБ): модель FULL, но резервное копирование журнала не выполняется. Настройте бэкап журнала или переведите базу в SIMPLE.", db.LogMB/1024, db.DataMB/1024))
		}
	}
	if len(noBackup) > 0 {
		raise("sqlbackup", "warning", "нет свежих резервных копий SQL",
			fmt.Sprintf("Полной копии не было более %s: %s", pluralDays(s.SQLBackupDays), strings.Join(noBackup, ", ")))
	}
}

func mergeKeep(m map[string]bool, k string) map[string]bool { m[k] = true; return m }

func sustained(h []float64, limit float64, n int) bool {
	if len(h) < n {
		return false
	}
	for _, v := range h[len(h)-n:] {
		if v < limit {
			return false
		}
	}
	return true
}

func (a *App) checkAgentsOfflineLocked() {
	s := a.data.Settings
	limit := time.Duration(s.AgentOfflineMin) * time.Minute
	if a.standby != nil && time.Since(a.standby.From) < limit+foAgentGrace {
		limit += foAgentGrace // agents need a few failed sends before they switch to the standby
	}
	for _, rec := range a.agents {
		if rec.isZabbix() {
			a.checkZabbixOfflineLocked(rec, limit)
			continue
		}
		if rec.isHW() {
			a.checkHWOfflineLocked(rec, limit)
			continue
		}
		if agentIsPC(rec) {
			// a workstation may be switched off: the inventory shows
			// «давно не на связи» instead (pcrole.go)
			a.resolveLocked("agent:"+rec.ID+":offline", "", true)
			continue
		}
		if time.Since(rec.LastSeen) > limit && !wuRebooting(rec, time.Now()) {
			if rec.UpdateGrace.After(time.Now()) {
				continue // агент обновляется по команде «⬆ Обновить» (grace.go, 1.0.66)
			}
			why := "Сервер выключен, завис или пропала связь."
			if rec.Report != nil && rec.Report.Partial {
				// only the quick report of `check` / the installer arrived:
				// the service itself never reported
				why = "От агента пришёл только проверочный отчёт (установщик или команда «NetMonitorAgent.exe check»), а сама служба так и не прислала данные. " +
					"Проверьте на сервере, что служба «Zentrix CSL Agent» запущена (services.msc), и журнал %ProgramData%\\NetMonitorAgent\\agent.log."
			}
			sev := "critical"
			if rw, relayDown := a.relayOfflineWhy(rec, limit); rw != "" {
				why += " " + rw
				if relayDown {
					sev = "warning" // the main agent has its own critical alert
				}
			}
			a.raiseLocked(alertSpec{Key: "agent:" + rec.ID + ":offline", ClientID: rec.ClientID, AgentID: rec.ID, Severity: sev,
				Title:   a.agentTitle(rec) + ": агент не выходит на связь",
				Message: fmt.Sprintf("Последний отчёт: %s (%s назад). %s", rec.LastSeen.Local().Format("02.01.2006 15:04"), humanDuration(time.Since(rec.LastSeen)), why)})
		}
	}
}

// keepHeavy: a partial report (the first one of a new agent 1.0.17+, the
// installer's connection check) has no heavy part; the data of the previous
// report stays so that alerts based on it (services, disks' health, backups,
// Hyper-V) are not closed and reopened.
func keepHeavy(r, old *report.Report) {
	r.Domain, r.OS, r.OSVersion, r.Manufacturer, r.Model, r.Serial, r.CPUName =
		old.Domain, old.OS, old.OSVersion, old.Manufacturer, old.Model, old.Serial, old.CPUName
	r.PhysDisks, r.StoppedSvcs, r.PendingReboot, r.LastUpdate = old.PhysDisks, old.StoppedSvcs, old.PendingReboot, old.LastUpdate
	r.AutoSvcs = old.AutoSvcs
	r.Antivirus, r.TopProcs, r.Temps, r.Errors = old.Antivirus, old.TopProcs, old.Temps, old.Errors
	r.Backups, r.BackupsChecked, r.Apps, r.Databases, r.DBError, r.HyperV =
		old.Backups, old.BackupsChecked, old.Apps, old.Databases, old.DBError, old.HyperV
	// ID удалённого доступа собирает тяжёлый сбор — без этого частичный отчёт
	// (первый отчёт нового агента, check установщика) затирал бы их в панели
	r.RustDeskID, r.AnyDeskID = old.RustDeskID, old.AnyDeskID
	r.WHEA, r.WHEAChecked = old.WHEA, old.WHEAChecked // ошибки WHEA (hwhealth.go)
	r.Partial = old.Partial
}

// analyzeDataDir: the agent found and neutralised files planted in its
// folder by ordinary users, or could not protect the folder (A-12).
func analyzeDataDir(r *report.Report, raise func(kind, sev, t, msg string)) {
	d := r.DataDir
	if d == nil {
		return
	}
	if len(d.Foreign) > 0 {
		raise("datadir", "warning", "в папке агента были чужие файлы",
			"До исправления прав (1.0.25) обычные пользователи сервера могли читать ключ агента и подкладывать файлы в C:\\ProgramData\\NetMonitorAgent. "+
				"Агент закрыл папку и обезвредил найденное "+d.Fixed.Local().Format("02.01.2006 15:04")+": "+strings.Join(d.Foreign, "; ")+
				". Проверьте, кто работал на сервере; ключ клиента стоит заменить (карточка клиента → «Новый ключ»).")
		return
	}
	if d.Err != "" {
		raise("datadir", "warning", "не удалось защитить папку агента", d.Err+". Переустановите агента от имени администратора.")
	}
}

// consoleEventsLocked writes the actions made in the local console of an
// agent («NetMonitorAgent.exe console», 1.0.43) to the journal, once each.
func (a *App) consoleEventsLocked(rec *AgentRec, evs []report.ConsoleEvent, now time.Time) {
	if a.consoleSeen == nil {
		a.consoleSeen = map[string]time.Time{}
	}
	for id, t := range a.consoleSeen {
		if now.Sub(t) > 7*24*time.Hour {
			delete(a.consoleSeen, id)
		}
	}
	for i, e := range evs {
		if i >= 50 {
			break
		}
		key := rec.ID + "/" + trimRunes(e.ID, 40)
		if _, ok := a.consoleSeen[key]; ok || e.Text == "" {
			continue
		}
		a.consoleSeen[key] = now
		who := ""
		if e.User != "" {
			who = " (" + trimRunes(e.User, 100) + ")"
		}
		at := ""
		if !e.At.IsZero() {
			at = e.At.Local().Format("02.01 15:04") + ": "
		}
		a.logLocked("warning", rec.ClientID, "Локальная консоль на "+a.agentTitle(rec)+who, at+trimRunes(e.Text, 500))
	}
}
